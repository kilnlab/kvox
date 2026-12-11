//! Zero-config disk free-space guard (`statvfs` + emergency self-healing reserve)
//! and global in-flight request byte admission limiter.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use kvox_storage::{adaptive_disk_min_free_bytes, stat_disk_space};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const RESERVE_FILE_NAME: &str = ".kvox-emergency-reserve";
/// Target emergency reserve ballast size (16 MiB when ample free space exists) so
/// even if an external process fills the host disk, releasing this ballast guarantees
/// immediate scratch space for `Compact + Defragment + Snapshot` self-healing.
const MAX_EMERGENCY_RESERVE_BYTES: u64 = 16 * 1024 * 1024;
const RESERVE_WRITE_CHUNK: usize = 64 * 1024;

/// Monitors real filesystem free space via `statvfs` and manages an emergency reserve
/// ballast file so the node NEVER deadlocks in a "disk full, cannot Defragment" state.
pub struct DiskSpaceGuard {
    data_dir: PathBuf,
    reserve_path: PathBuf,
    /// Configured or auto-detected minimum safe free space threshold (bytes).
    min_free_bytes: u64,
    /// Whether the emergency reserve file is currently held on disk.
    reserve_bytes: AtomicU64,
    /// `true` when available disk space fell below `min_free_bytes` -> fail-closed `NOSPACE`.
    low_space: AtomicBool,
    last_avail_bytes: AtomicU64,
    last_total_bytes: AtomicU64,
    /// Guard preventing background monitor from recreating the reserve while Defragment runs.
    defrag_active: AtomicBool,
}

impl DiskSpaceGuard {
    /// Initializes disk monitoring on `data_dir`. When `configured_min_free_bytes == 0`,
    /// automatically chooses `min(10% of filesystem, 512 MiB)` via `statvfs`.
    pub fn init(data_dir: &Path, configured_min_free_bytes: u64) -> Self {
        let _ = fs::create_dir_all(data_dir);
        let reserve_path = data_dir.join(RESERVE_FILE_NAME);

        // Remove any leftover reserve file from a previous crash before measuring free space.
        let _ = fs::remove_file(&reserve_path);

        let info = stat_disk_space(data_dir).unwrap_or(kvox_storage::DiskSpaceInfo {
            total_bytes: 64 * 1024 * 1024 * 1024,
            avail_bytes: 32 * 1024 * 1024 * 1024,
        });
        let min_free_bytes = if configured_min_free_bytes > 0 {
            configured_min_free_bytes
        } else {
            adaptive_disk_min_free_bytes(info.total_bytes)
        };

        let guard = Self {
            data_dir: data_dir.to_path_buf(),
            reserve_path,
            min_free_bytes,
            reserve_bytes: AtomicU64::new(0),
            low_space: AtomicBool::new(info.avail_bytes < min_free_bytes),
            last_avail_bytes: AtomicU64::new(info.avail_bytes),
            last_total_bytes: AtomicU64::new(info.total_bytes),
            defrag_active: AtomicBool::new(false),
        };
        guard.maybe_allocate_reserve(info.avail_bytes);
        guard.refresh();
        guard
    }

    fn maybe_allocate_reserve(&self, avail_bytes: u64) {
        if self.defrag_active.load(Ordering::Acquire)
            || self.reserve_bytes.load(Ordering::Relaxed) > 0
        {
            return;
        }
        // Only hold emergency ballast if we have generous headroom above `min_free_bytes`
        // so creating the ballast itself NEVER pushes us into `low_space`!
        let headroom = avail_bytes.saturating_sub(self.min_free_bytes);
        if headroom < 64 * 1024 * 1024 {
            return;
        }
        let target = (headroom / 8).min(MAX_EMERGENCY_RESERVE_BYTES);
        if target < 1024 * 1024 {
            return;
        }
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.reserve_path)
        {
            let zeros = vec![0u8; RESERVE_WRITE_CHUNK];
            let mut written = 0u64;
            while written < target {
                let to_write = ((target - written) as usize).min(zeros.len());
                if f.write_all(&zeros[..to_write]).is_err() {
                    let _ = fs::remove_file(&self.reserve_path);
                    return;
                }
                written += to_write as u64;
            }
            let _ = f.flush();
            self.reserve_bytes.store(written, Ordering::Release);
        }
    }

    /// Probes real filesystem available space via `statvfs` and updates `low_space` with
    /// hysteresis so brief fluctuations do not flap the `NOSPACE` alarm.
    /// Returns `(is_low_space, avail_bytes, total_bytes)`.
    pub fn refresh(&self) -> (bool, u64, u64) {
        let Ok(info) = stat_disk_space(&self.data_dir) else {
            return (
                self.low_space.load(Ordering::Acquire),
                self.last_avail_bytes.load(Ordering::Relaxed),
                self.last_total_bytes.load(Ordering::Relaxed),
            );
        };
        self.last_avail_bytes
            .store(info.avail_bytes, Ordering::Relaxed);
        self.last_total_bytes
            .store(info.total_bytes, Ordering::Relaxed);

        let was_low = self.low_space.load(Ordering::Acquire);
        let hysteresis = 256 * 1024u64; // 256 KiB recovery margin above min_free_bytes
        let is_low = if was_low {
            info.avail_bytes < self.min_free_bytes.saturating_add(hysteresis)
        } else {
            info.avail_bytes < self.min_free_bytes
        };
        self.low_space.store(is_low, Ordering::Release);
        (is_low, info.avail_bytes, info.total_bytes)
    }

    #[inline]
    pub fn is_low_space(&self) -> bool {
        self.low_space.load(Ordering::Acquire)
    }

    #[inline]
    pub fn min_free_bytes(&self) -> u64 {
        self.min_free_bytes
    }

    #[inline]
    pub fn last_avail_bytes(&self) -> u64 {
        self.last_avail_bytes.load(Ordering::Relaxed)
    }

    /// Releases the emergency reserve ballast file before `Defragment` so real filesystem
    /// blocks are immediately available for rewriting live cold segments + local V3 snapshot.
    pub fn release_reserve_for_defrag(&self) {
        self.defrag_active.store(true, Ordering::Release);
        let prev = self.reserve_bytes.swap(0, Ordering::AcqRel);
        if prev > 0 {
            let _ = fs::remove_file(&self.reserve_path);
            tracing::info!(
                freed_bytes = prev,
                "released emergency disk reserve ballast for defragment self-healing"
            );
        }
        let _ = self.refresh();
    }

    /// Re-evaluates disk space after `Defragment` and re-acquires emergency reserve ballast
    /// when safe headroom exists.
    pub fn finish_defrag(&self) {
        self.defrag_active.store(false, Ordering::Release);
        let (_low, avail, _) = self.refresh();
        self.maybe_allocate_reserve(avail);
        let _ = self.refresh();
    }
}

impl Drop for DiskSpaceGuard {
    fn drop(&mut self) {
        if self.reserve_bytes.swap(0, Ordering::AcqRel) > 0 {
            let _ = fs::remove_file(&self.reserve_path);
        }
    }
}

/// Global byte-level in-flight admission limiter preventing concurrent large-request storms
/// from exhausting RAM across connections.
pub struct InFlightByteLimiter {
    sem: Arc<Semaphore>,
    max_bytes: usize,
    total_units: usize,
}

impl InFlightByteLimiter {
    pub fn new(memory_budget_bytes: usize) -> Self {
        let max_bytes = (memory_budget_bytes / 6).clamp(8 * 1024 * 1024, 256 * 1024 * 1024);
        let total_units = max_bytes.div_ceil(1024).max(1024);
        Self {
            sem: Arc::new(Semaphore::new(total_units)),
            max_bytes,
            total_units,
        }
    }

    #[inline]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Non-blocking byte admission check (1 KiB permit granularity).
    /// Returns `None` immediately if granting `bytes` would exceed the global in-flight ceiling.
    #[inline]
    pub fn try_acquire(&self, bytes: usize) -> Option<OwnedSemaphorePermit> {
        let units = bytes.div_ceil(1024).max(1);
        if units > self.total_units {
            return None;
        }
        Arc::clone(&self.sem)
            .try_acquire_many_owned(units as u32)
            .ok()
    }
}
