use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// Coordinates foreground WAL `F_FULLFSYNC` barriers with background snapshot and cold-log I/O
/// so background disk traffic never contends with or stalls active consensus WAL flushes.
#[derive(Debug)]
pub struct IoPacer {
    wal_inflight: AtomicU64,
    wal_sync_seq: AtomicU64,
    last_wal_done_us: AtomicU64,
    origin: Instant,
}

impl Default for IoPacer {
    fn default() -> Self {
        Self::new()
    }
}

impl IoPacer {
    pub fn new() -> Self {
        Self {
            wal_inflight: AtomicU64::new(0),
            wal_sync_seq: AtomicU64::new(0),
            last_wal_done_us: AtomicU64::new(0),
            origin: Instant::now(),
        }
    }

    #[inline]
    fn now_us(&self) -> u64 {
        self.origin.elapsed().as_micros() as u64
    }

    /// Marks the start of a foreground WAL write+sync barrier.
    #[inline]
    pub fn begin_wal_sync(&self) {
        self.wal_inflight.fetch_add(1, Ordering::AcqRel);
    }

    /// Marks completion of a foreground WAL write+sync barrier.
    #[inline]
    pub fn end_wal_sync(&self) {
        self.last_wal_done_us
            .store(self.now_us(), Ordering::Release);
        self.wal_sync_seq.fetch_add(1, Ordering::Release);
        self.wal_inflight.fetch_sub(1, Ordering::AcqRel);
    }

    /// Returns true if a WAL sync is currently executing or completed within `quiet_us`.
    #[inline]
    pub fn is_wal_busy(&self, quiet_us: u64) -> bool {
        if self.wal_inflight.load(Ordering::Acquire) > 0 {
            return true;
        }
        let last = self.last_wal_done_us.load(Ordering::Acquire);
        if last == 0 {
            return false;
        }
        self.now_us().saturating_sub(last) < quiet_us
    }

    /// Yields briefly if a foreground WAL `F_FULLFSYNC` is actively running, returning
    /// immediately once the WAL barrier completes (or after `max_wait`).
    pub fn wait_for_wal_gap(&self, max_wait: Duration) {
        let start = Instant::now();
        while self.wal_inflight.load(Ordering::Acquire) > 0 && start.elapsed() < max_wait {
            thread::sleep(Duration::from_micros(400));
        }
    }

    /// Waits for a quiet window between WAL syncs (or at most `max_wait`) before issuing
    /// an expensive background `F_FULLFSYNC` (e.g. snapshot finalize).
    pub fn wait_for_background_sync_slot(&self, max_wait: Duration) {
        let start = Instant::now();
        let initial_seq = self.wal_sync_seq.load(Ordering::Acquire);
        while start.elapsed() < max_wait {
            let inflight = self.wal_inflight.load(Ordering::Acquire);
            if inflight == 0 {
                // If a WAL sync just finished or WAL is idle, take the slot right away!
                let cur_seq = self.wal_sync_seq.load(Ordering::Acquire);
                let last = self.last_wal_done_us.load(Ordering::Acquire);
                let since_last = self.now_us().saturating_sub(last);
                if cur_seq > initial_seq || last == 0 || since_last >= 12_000 {
                    return;
                }
            }
            thread::sleep(Duration::from_micros(500));
        }
    }
}

/// Writes `data` to `writer` in bounded chunks with a token-bucket byte rate cap and
/// foreground WAL pacing so background flushes never saturate the NVMe queue.
pub fn write_rate_limited<W: Write>(
    writer: &mut W,
    data: &[u8],
    rate_bytes_per_sec: u64,
    chunk_size: usize,
    pacer: Option<&IoPacer>,
) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let chunk_size = chunk_size.max(4096);
    if rate_bytes_per_sec == 0 {
        return writer.write_all(data);
    }

    let mut offset = 0usize;
    let start = Instant::now();
    let mut written_total = 0u64;

    while offset < data.len() {
        if let Some(p) = pacer {
            p.wait_for_wal_gap(Duration::from_millis(8));
        }
        let end = (offset + chunk_size).min(data.len());
        writer.write_all(&data[offset..end])?;
        let chunk_len = (end - offset) as u64;
        written_total += chunk_len;
        offset = end;

        if offset < data.len() {
            let expected_us = written_total.saturating_mul(1_000_000) / rate_bytes_per_sec;
            let actual_us = start.elapsed().as_micros() as u64;
            if expected_us > actual_us {
                let sleep_us = (expected_us - actual_us).min(20_000);
                thread::sleep(Duration::from_micros(sleep_us));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pacer_and_rate_limited_write() {
        let pacer = IoPacer::new();
        assert!(!pacer.is_wal_busy(1000));
        pacer.begin_wal_sync();
        assert!(pacer.is_wal_busy(1000));
        pacer.end_wal_sync();

        let mut sink = Vec::new();
        let data = vec![0xABu8; 32 * 1024];
        write_rate_limited(&mut sink, &data, 32 * 1024 * 1024, 8192, Some(&pacer)).expect("write");
        assert_eq!(sink, data);
    }
}
