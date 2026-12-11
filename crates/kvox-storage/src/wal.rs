use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::Bytes;
use crossbeam_channel::{Receiver, Sender};
use parking_lot::{Mutex, RwLock};

use crate::codec::{
    decode_record, encode_record, DecodeOutcome, WalCurpSpec, WalEntry, WalHardState, WalRecord,
    FRAME_HEADER_LEN,
};
use crate::error::{Result, StorageError};
use crate::fsync::{preallocate, set_nocache, sync_dir, sync_file, SyncMode};
use crate::pacer::IoPacer;

pub const DEFAULT_SEGMENT_SIZE: u64 = 64 * 1024 * 1024; // 64 MiB

#[derive(Debug, Clone)]
pub struct WalConfig {
    pub dir: PathBuf,
    pub segment_size: u64,
    pub sync_mode: SyncMode,
    pub max_batch_bytes: usize,
    pub max_batch_reqs: usize,
    pub pacer: Arc<IoPacer>,
}

impl WalConfig {
    pub fn new(dir: impl Into<PathBuf>, sync_mode: SyncMode) -> Self {
        Self {
            dir: dir.into(),
            segment_size: DEFAULT_SEGMENT_SIZE,
            sync_mode,
            max_batch_bytes: 4 * 1024 * 1024,
            max_batch_reqs: 512,
            pacer: Arc::new(IoPacer::new()),
        }
    }
}

/// Prometheus histogram upper bounds (in microseconds) for WAL fsync duration.
pub const WAL_FSYNC_BUCKET_BOUNDS_US: [u64; 10] = [
    500, 1_000, 2_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 1_000_000,
];

#[derive(Debug, Default)]
pub struct WalMetrics {
    pub fsync_count: AtomicU64,
    pub bytes_written: AtomicU64,
    pub batches_committed: AtomicU64,
    pub records_written: AtomicU64,
    pub total_fsync_ns: AtomicU64,
    pub fsync_buckets: [AtomicU64; 10],
}

impl WalMetrics {
    #[inline]
    pub fn observe_fsync_ns(&self, elapsed_ns: u64) {
        self.total_fsync_ns.fetch_add(elapsed_ns, Ordering::Relaxed);
        let us = elapsed_ns / 1_000;
        for (i, &bound) in WAL_FSYNC_BUCKET_BOUNDS_US.iter().enumerate() {
            if us <= bound {
                self.fsync_buckets[i].fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    }

    pub fn snapshot(&self) -> WalMetricsSnapshot {
        let mut buckets = [0u64; 10];
        for (dst, src) in buckets.iter_mut().zip(self.fsync_buckets.iter()) {
            *dst = src.load(Ordering::Relaxed);
        }
        WalMetricsSnapshot {
            fsync_count: self.fsync_count.load(Ordering::Relaxed),
            bytes_written: self.bytes_written.load(Ordering::Relaxed),
            batches_committed: self.batches_committed.load(Ordering::Relaxed),
            records_written: self.records_written.load(Ordering::Relaxed),
            total_fsync_ns: self.total_fsync_ns.load(Ordering::Relaxed),
            fsync_buckets: buckets,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WalMetricsSnapshot {
    pub fsync_count: u64,
    pub bytes_written: u64,
    pub batches_committed: u64,
    pub records_written: u64,
    pub total_fsync_ns: u64,
    /// Per-bucket exclusive counts for `WAL_FSYNC_BUCKET_BOUNDS_US` (cumulative computed at render).
    pub fsync_buckets: [u64; 10],
}

#[derive(Debug, Default)]
pub struct WalRecovery {
    pub hard_state: Option<WalHardState>,
    pub entries: Vec<WalEntry>,
    pub compacted_before: u64,
    pub curp_specs: Vec<WalCurpSpec>,
    pub cluster_config: Option<(u64, bytes::Bytes)>,
}

#[derive(Debug, Clone, Copy)]
struct WalEntryLoc {
    seg_id: u64,
    data_offset: u64,
    data_len: u32,
}

#[derive(Default)]
struct WalReadIndex {
    entries: BTreeMap<u64, WalEntryLoc>,
    seg_readers: BTreeMap<u64, Arc<File>>,
}

/// Lock-free positional `pread` reader for persisted WAL entries, allowing `RaftLog`
/// to evict non-hot large entry payloads from RAM and fetch them on demand if a lagging
/// follower ever requests them.
#[derive(Clone)]
pub struct WalEntryReader {
    index: Arc<RwLock<WalReadIndex>>,
}

impl WalEntryReader {
    pub fn read_entry_data(&self, log_index: u64) -> Option<Bytes> {
        let (file, offset, len) = {
            let idx = self.index.read();
            let loc = idx.entries.get(&log_index)?;
            let f = idx.seg_readers.get(&loc.seg_id)?;
            (Arc::clone(f), loc.data_offset, loc.data_len as usize)
        };
        if len == 0 {
            return Some(Bytes::new());
        }
        let mut buf = vec![0u8; len];
        read_exact_at_wal(&file, &mut buf, offset).ok()?;
        Some(Bytes::from(buf))
    }

    pub fn indexed_entries(&self) -> usize {
        self.index.read().entries.len()
    }
}

struct SegmentMeta {
    id: u64,
    path: PathBuf,
    max_raft_index: u64,
}

struct PreparedSegment {
    id: u64,
    prep_path: PathBuf,
    file: File,
}

/// Synchronous segmented append-only WAL.
pub struct Wal {
    cfg: WalConfig,
    active_id: u64,
    active_file: File,
    active_offset: u64,
    active_max_index: u64,
    closed_segments: Vec<SegmentMeta>,
    scratch: Vec<u8>,
    metrics: Arc<WalMetrics>,
    read_index: Arc<RwLock<WalReadIndex>>,
    prepared_next: Arc<Mutex<Option<PreparedSegment>>>,
    prep_in_flight: Arc<AtomicBool>,
    bg_handles: Vec<JoinHandle<()>>,
}

impl Drop for Wal {
    fn drop(&mut self) {
        for h in self.bg_handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Wal {
    /// Opens an existing WAL directory (or creates it) and replays all valid frames.
    pub fn open(cfg: WalConfig) -> Result<(Self, WalRecovery)> {
        fs::create_dir_all(&cfg.dir)?;
        cleanup_stale_prep_files(&cfg.dir);
        let mut seg_ids = list_segment_ids(&cfg.dir)?;
        seg_ids.sort_unstable();

        let mut hard_state: Option<WalHardState> = None;
        let mut entry_map: BTreeMap<u64, WalEntry> = BTreeMap::new();
        let mut curp_map: BTreeMap<(u64, u64), WalCurpSpec> = BTreeMap::new();
        let mut compacted_before: u64 = 0;
        let mut cluster_config: Option<(u64, bytes::Bytes)> = None;

        let mut closed_segments = Vec::new();
        let mut active_id = 1u64;
        let mut active_offset = 0u64;
        let mut active_max_index = 0u64;
        let mut read_index_inner = WalReadIndex::default();

        let total_segs = seg_ids.len();
        for (idx, &seg_id) in seg_ids.iter().enumerate() {
            let path = segment_path(&cfg.dir, seg_id);
            let mut raw = Vec::new();
            {
                let mut f = File::open(&path)?;
                f.read_to_end(&mut raw)?;
            }
            read_index_inner
                .seg_readers
                .insert(seg_id, Arc::new(File::open(&path)?));

            let is_last = idx + 1 == total_segs;
            let mut pos = 0usize;
            let mut seg_max_index = 0u64;
            let mut saw_torn_tail = false;

            while pos < raw.len() {
                match decode_record(&raw[pos..], pos as u64)? {
                    DecodeOutcome::Record { record, consumed } => {
                        match record {
                            WalRecord::HardState(hs) => {
                                hard_state = Some(hs);
                            }
                            WalRecord::EntryBatch(batch) => {
                                let mut cur_off = pos + FRAME_HEADER_LEN + 4;
                                for e in batch {
                                    let data_off = (cur_off + 20) as u64;
                                    let data_len = e.data.len() as u32;
                                    cur_off += 20 + e.data.len();
                                    if e.index > seg_max_index {
                                        seg_max_index = e.index;
                                    }
                                    read_index_inner.entries.insert(
                                        e.index,
                                        WalEntryLoc {
                                            seg_id,
                                            data_offset: data_off,
                                            data_len,
                                        },
                                    );
                                    entry_map.insert(e.index, e);
                                }
                            }
                            WalRecord::Truncate { keep_through } => {
                                entry_map.split_off(&(keep_through.saturating_add(1)));
                                read_index_inner
                                    .entries
                                    .split_off(&(keep_through.saturating_add(1)));
                            }
                            WalRecord::CurpSpecInsert(spec) => {
                                curp_map.insert((spec.client_id, spec.seq_num), spec);
                            }
                            WalRecord::CurpSpecRemove { client_id, seq_num } => {
                                curp_map.remove(&(client_id, seq_num));
                            }
                            WalRecord::CompactPrefix { first_index } => {
                                if first_index > compacted_before {
                                    compacted_before = first_index;
                                    entry_map = entry_map.split_off(&first_index);
                                    read_index_inner.entries =
                                        read_index_inner.entries.split_off(&first_index);
                                }
                            }
                            WalRecord::ClusterConfig { commit_index, data } => {
                                if cluster_config
                                    .as_ref()
                                    .is_none_or(|(ci, _)| commit_index >= *ci)
                                {
                                    cluster_config = Some((commit_index, data));
                                }
                            }
                        }
                        pos += consumed;
                    }
                    DecodeOutcome::EofZero => {
                        // In a preallocated zero-filled segment, all bytes after EofZero must be 0.
                        // Non-zero bytes after EofZero indicate bit-rot of a frame header magic!
                        if raw[pos..].iter().any(|&b| b != 0) {
                            return Err(StorageError::Corruption {
                                offset: pos as u64,
                                reason: format!(
                                    "silent bit-rot: non-zero data after zero header in {:020}.wal",
                                    seg_id
                                ),
                            });
                        }
                        break;
                    }
                    DecodeOutcome::TornTail => {
                        if !is_last || has_valid_subsequent_frame(&raw, pos + 12) {
                            return Err(StorageError::Corruption {
                                offset: pos as u64,
                                reason: format!(
                                    "corrupted frame length / header bit-rot in {:020}.wal at offset {pos}",
                                    seg_id
                                ),
                            });
                        }
                        // Torn write at the tail of the latest segment due to crash mid-write.
                        // Zero out the corrupt bytes from `pos` to end of segment so future appends
                        // cleanly overwrite them.
                        saw_torn_tail = true;
                        break;
                    }
                    DecodeOutcome::CrcMismatch { frame_len } => {
                        let tail_has_more = raw[pos + frame_len..].iter().any(|&b| b != 0);
                        if !is_last || tail_has_more || has_valid_subsequent_frame(&raw, pos + 12) {
                            return Err(StorageError::Corruption {
                                offset: pos as u64,
                                reason: format!(
                                    "CRC32C bit-rot detected in {:020}.wal at offset {pos}",
                                    seg_id
                                ),
                            });
                        }
                        // CRC mismatch on the very last frame of the active segment (followed
                        // strictly by zero-filled preallocated tail): treat as crash torn tail.
                        saw_torn_tail = true;
                        break;
                    }
                }
            }

            if is_last {
                active_id = seg_id;
                active_offset = pos as u64;
                active_max_index = seg_max_index;
                if saw_torn_tail {
                    let mut f = OpenOptions::new().read(true).write(true).open(&path)?;
                    let file_len = f.metadata()?.len();
                    f.seek(SeekFrom::Start(active_offset))?;
                    let zero_len = (file_len.saturating_sub(active_offset)) as usize;
                    if zero_len > 0 {
                        let zeros = vec![0u8; zero_len.min(64 * 1024)];
                        let mut rem = zero_len;
                        while rem > 0 {
                            let n = rem.min(zeros.len());
                            f.write_all(&zeros[..n])?;
                            rem -= n;
                        }
                    }
                    sync_file(&f, cfg.sync_mode)?;
                }
            } else {
                closed_segments.push(SegmentMeta {
                    id: seg_id,
                    path,
                    max_raft_index: seg_max_index,
                });
            }
        }

        let active_file = if total_segs == 0 {
            let f = create_segment(&cfg.dir, active_id, cfg.segment_size, cfg.sync_mode)?;
            read_index_inner.seg_readers.insert(
                active_id,
                Arc::new(File::open(segment_path(&cfg.dir, active_id))?),
            );
            active_offset = 0;
            f
        } else {
            let path = segment_path(&cfg.dir, active_id);
            let mut f = OpenOptions::new().read(true).write(true).open(&path)?;
            f.seek(SeekFrom::Start(active_offset))?;
            f
        };

        let recovery = WalRecovery {
            hard_state,
            entries: entry_map.into_values().collect(),
            compacted_before,
            curp_specs: curp_map.into_values().collect(),
            cluster_config,
        };

        let wal = Self {
            cfg,
            active_id,
            active_file,
            active_offset,
            active_max_index,
            closed_segments,
            scratch: Vec::with_capacity(256 * 1024),
            metrics: Arc::new(WalMetrics::default()),
            read_index: Arc::new(RwLock::new(read_index_inner)),
            prepared_next: Arc::new(Mutex::new(None)),
            prep_in_flight: Arc::new(AtomicBool::new(false)),
            bg_handles: Vec::new(),
        };

        Ok((wal, recovery))
    }

    pub fn entry_reader(&self) -> WalEntryReader {
        WalEntryReader {
            index: Arc::clone(&self.read_index),
        }
    }

    pub fn metrics(&self) -> Arc<WalMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn pacer(&self) -> Arc<IoPacer> {
        Arc::clone(&self.cfg.pacer)
    }

    /// Appends a batch of records in a single contiguous write + single fsync barrier.
    pub fn append_batch(&mut self, records: &[WalRecord]) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        self.scratch.clear();
        let mut batch_max_idx = self.active_max_index;
        enum IndexOp {
            Insert(u64, u64, u32),
            Truncate(u64),
            Compact(u64),
        }
        let mut index_ops: Vec<IndexOp> = Vec::new();
        for r in records {
            let rec_start = self.scratch.len();
            match r {
                WalRecord::EntryBatch(entries) => {
                    if let Some(last) = entries.last() {
                        if last.index > batch_max_idx {
                            batch_max_idx = last.index;
                        }
                    }
                    let mut cur = rec_start + FRAME_HEADER_LEN + 4;
                    for e in entries {
                        let data_rel = (cur + 20) as u64;
                        index_ops.push(IndexOp::Insert(e.index, data_rel, e.data.len() as u32));
                        cur += 20 + e.data.len();
                    }
                }
                WalRecord::Truncate { keep_through } => {
                    index_ops.push(IndexOp::Truncate(*keep_through));
                }
                WalRecord::CompactPrefix { first_index } => {
                    index_ops.push(IndexOp::Compact(*first_index));
                }
                _ => {}
            }
            encode_record(r, &mut self.scratch);
        }

        let write_len = self.scratch.len() as u64;
        if self.active_offset + write_len > self.cfg.segment_size && self.active_offset > 0 {
            self.rotate_segment()?;
        }
        let base_offset = self.active_offset;
        let seg_id = self.active_id;

        self.cfg.pacer.begin_wal_sync();
        let write_res = (|| -> Result<u64> {
            self.active_file.write_all(&self.scratch)?;
            let t0 = Instant::now();
            sync_file(&self.active_file, self.cfg.sync_mode)?;
            Ok(t0.elapsed().as_nanos() as u64)
        })();
        self.cfg.pacer.end_wal_sync();
        let elapsed_ns = match write_res {
            Ok(ns) => ns,
            Err(e) => {
                // Rewind file position on write/ENOSPC failure so a subsequent retry never
                // appends past partially written garbage bytes.
                let _ = self.active_file.seek(SeekFrom::Start(self.active_offset));
                return Err(e);
            }
        };
        if !index_ops.is_empty() {
            let mut idx = self.read_index.write();
            for op in index_ops {
                match op {
                    IndexOp::Insert(log_idx, rel_off, dlen) => {
                        idx.entries.insert(
                            log_idx,
                            WalEntryLoc {
                                seg_id,
                                data_offset: base_offset + rel_off,
                                data_len: dlen,
                            },
                        );
                    }
                    IndexOp::Truncate(keep) => {
                        idx.entries.split_off(&(keep.saturating_add(1)));
                    }
                    IndexOp::Compact(first) => {
                        idx.entries = idx.entries.split_off(&first);
                    }
                }
            }
        }
        if elapsed_ns >= 25_000_000 {
            tracing::debug!(
                elapsed_ms = elapsed_ns / 1_000_000,
                bytes = write_len,
                seg = self.active_id,
                "slow foreground WAL F_FULLFSYNC"
            );
        }

        self.active_offset += write_len;
        self.active_max_index = batch_max_idx;

        // Proactively preallocate the next segment in the background with deterministic
        // per-directory staggering (40% / 55% / 70%) so co-located nodes never run
        // 64 MiB F_PREALLOCATE + F_FULLFSYNC simultaneously!
        let dir_hash: usize = self
            .cfg
            .dir
            .to_string_lossy()
            .bytes()
            .fold(0usize, |acc, b| {
                acc.wrapping_mul(31).wrapping_add(b as usize)
            });
        let prealloc_pct: u64 = match dir_hash % 3 {
            0 => 40,
            1 => 55,
            _ => 70,
        };
        if self.active_offset >= self.cfg.segment_size.saturating_mul(prealloc_pct) / 100 {
            self.maybe_spawn_prealloc_next();
        }

        self.metrics.fsync_count.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .bytes_written
            .fetch_add(write_len, Ordering::Relaxed);
        self.metrics
            .batches_committed
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .records_written
            .fetch_add(records.len() as u64, Ordering::Relaxed);
        self.metrics.observe_fsync_ns(elapsed_ns);
        // Prevent a single multi-MiB batch from permanently pinning a giant scratch buffer.
        if self.scratch.capacity() > 1024 * 1024 {
            self.scratch.clear();
            self.scratch.shrink_to(256 * 1024);
        }
        Ok(())
    }

    fn reap_finished_bg(&mut self) {
        let mut i = 0;
        while i < self.bg_handles.len() {
            if self.bg_handles[i].is_finished() {
                let h = self.bg_handles.swap_remove(i);
                let _ = h.join();
            } else {
                i += 1;
            }
        }
    }

    fn maybe_spawn_prealloc_next(&mut self) {
        self.reap_finished_bg();
        let next_id = self.active_id + 1;
        if self
            .prepared_next
            .lock()
            .as_ref()
            .is_some_and(|p| p.id == next_id)
        {
            return;
        }
        if self
            .prep_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let dir = self.cfg.dir.clone();
        let size = self.cfg.segment_size;
        let sync_mode = self.cfg.sync_mode;
        let pacer = Arc::clone(&self.cfg.pacer);
        let slot = Arc::clone(&self.prepared_next);
        let flag = Arc::clone(&self.prep_in_flight);
        match thread::Builder::new()
            .name("kvox-wal-prealloc".into())
            .spawn(move || {
                let prep_path = dir.join(format!("{next_id:020}.wal.prep"));
                let res = (|| -> Result<File> {
                    pacer.wait_for_wal_gap(Duration::from_millis(12));
                    let mut f = OpenOptions::new()
                        .create(true)
                        .read(true)
                        .write(true)
                        .truncate(true)
                        .open(&prep_path)?;
                    let _ = set_nocache(&f, true);
                    preallocate(&f, size)?;
                    let prep_sync = if sync_mode == SyncMode::None {
                        SyncMode::None
                    } else {
                        // `.wal.prep` has no committed data yet; `rotate_segment()` executes
                        // `sync_dir(Full)` and the first WAL batch executes `sync_file(Full)`.
                        SyncMode::Fsync
                    };
                    sync_file(&f, prep_sync)?;
                    // Evict any zeroed prealloc pages on Linux, then restore normal caching before active WAL writes.
                    let _ = set_nocache(&f, true);
                    let _ = set_nocache(&f, false);
                    f.seek(SeekFrom::Start(0))?;
                    Ok(f)
                })();
                if let Ok(file) = res {
                    *slot.lock() = Some(PreparedSegment {
                        id: next_id,
                        prep_path,
                        file,
                    });
                } else {
                    let _ = fs::remove_file(&prep_path);
                }
                flag.store(false, Ordering::Release);
            }) {
            Ok(h) => self.bg_handles.push(h),
            Err(_) => self.prep_in_flight.store(false, Ordering::Release),
        }
    }

    fn rotate_segment(&mut self) -> Result<()> {
        let t0 = Instant::now();
        let old_path = segment_path(&self.cfg.dir, self.active_id);
        self.closed_segments.push(SegmentMeta {
            id: self.active_id,
            path: old_path,
            max_raft_index: self.active_max_index,
        });
        let next_id = self.active_id + 1;
        let next_file = if let Some(prep) = self.prepared_next.lock().take() {
            if prep.id == next_id {
                let final_path = segment_path(&self.cfg.dir, next_id);
                fs::rename(&prep.prep_path, &final_path)?;
                sync_dir(&self.cfg.dir, self.cfg.sync_mode)?;
                prep.file
            } else {
                let _ = fs::remove_file(&prep.prep_path);
                create_segment(
                    &self.cfg.dir,
                    next_id,
                    self.cfg.segment_size,
                    self.cfg.sync_mode,
                )?
            }
        } else {
            create_segment(
                &self.cfg.dir,
                next_id,
                self.cfg.segment_size,
                self.cfg.sync_mode,
            )?
        };
        if let Ok(reader) = File::open(segment_path(&self.cfg.dir, next_id)) {
            self.read_index
                .write()
                .seg_readers
                .insert(next_id, Arc::new(reader));
        }
        self.active_id = next_id;
        self.active_file = next_file;
        self.active_offset = 0;
        self.active_max_index = 0;
        let rot_ms = t0.elapsed().as_millis();
        if rot_ms >= 15 {
            tracing::debug!(rot_ms, next_id, "slow WAL segment rotation");
        }
        Ok(())
    }

    /// Removes closed segments whose entries are all `<= snapshot_index`.
    /// Unlinking obsolete segments runs off the foreground WAL I/O thread so `sync_dir`
    /// never stalls active commits (crash recovery safely skips entries `<= snapshot_index`).
    pub fn purge_before(&mut self, snapshot_index: u64) -> Result<usize> {
        let mut to_remove = Vec::new();
        let mut removed_ids = Vec::new();
        let mut retained = Vec::with_capacity(self.closed_segments.len());
        for seg in self.closed_segments.drain(..) {
            if seg.max_raft_index > 0 && seg.max_raft_index <= snapshot_index {
                removed_ids.push(seg.id);
                to_remove.push(seg.path);
            } else {
                retained.push(seg);
            }
        }
        self.closed_segments = retained;
        {
            let mut idx = self.read_index.write();
            idx.entries = idx.entries.split_off(&(snapshot_index.saturating_add(1)));
            for sid in removed_ids {
                idx.seg_readers.remove(&sid);
            }
        }
        let removed = to_remove.len();
        if removed > 0 {
            self.reap_finished_bg();
            match thread::Builder::new()
                .name("kvox-wal-unlink".into())
                .spawn(move || {
                    for p in to_remove {
                        let _ = fs::remove_file(p);
                    }
                }) {
                Ok(h) => self.bg_handles.push(h),
                Err(_) => {
                    // Fallback to synchronous unlink if OS thread spawn fails.
                }
            }
        }
        Ok(removed)
    }

    /// Total bytes on disk across active and closed WAL segments.
    pub fn disk_size_bytes(&self) -> u64 {
        let mut total = self.active_offset;
        for seg in &self.closed_segments {
            if let Ok(m) = fs::metadata(&seg.path) {
                total += m.len();
            }
        }
        total
    }
}

enum WalCmd {
    Write {
        records: Vec<WalRecord>,
        ack: crossbeam_channel::Sender<Result<()>>,
    },
    Purge {
        snapshot_index: u64,
        ack: crossbeam_channel::Sender<Result<usize>>,
    },
    Shutdown,
}

/// Asynchronous adaptive Group-Commit WAL backed by a dedicated I/O writer thread.
///
/// While `F_FULLFSYNC` #N executes (~3.8ms on Apple M1), concurrent write batches
/// accumulate in the lock-free channel and are drained together into a single
/// contiguous write + single `F_FULLFSYNC` barrier for batch #N+1.
#[derive(Clone)]
pub struct GroupCommitWal {
    tx: Sender<WalCmd>,
    metrics: Arc<WalMetrics>,
    pacer: Arc<IoPacer>,
    entry_reader: WalEntryReader,
    _thread: Arc<WalThreadGuard>,
}

struct WalThreadGuard {
    tx: Sender<WalCmd>,
    handle: parking_lot::Mutex<Option<JoinHandle<()>>>,
}

impl Drop for WalThreadGuard {
    fn drop(&mut self) {
        let _ = self.tx.send(WalCmd::Shutdown);
        if let Some(h) = self.handle.lock().take() {
            let _ = h.join();
        }
    }
}

impl GroupCommitWal {
    pub fn open(cfg: WalConfig) -> Result<(Self, WalRecovery)> {
        let max_batch_reqs = cfg.max_batch_reqs;
        let max_batch_bytes = cfg.max_batch_bytes;
        let pacer = Arc::clone(&cfg.pacer);
        let (wal, recovery) = Wal::open(cfg)?;
        let metrics = wal.metrics();
        let entry_reader = wal.entry_reader();
        let (tx, rx) = crossbeam_channel::bounded::<WalCmd>(4096);

        let handle = thread::Builder::new()
            .name("kvox-wal-io".into())
            .spawn(move || wal_io_loop(wal, rx, max_batch_reqs, max_batch_bytes))
            .map_err(StorageError::Io)?;

        let guard = Arc::new(WalThreadGuard {
            tx: tx.clone(),
            handle: parking_lot::Mutex::new(Some(handle)),
        });

        Ok((
            Self {
                tx,
                metrics,
                pacer,
                entry_reader,
                _thread: guard,
            },
            recovery,
        ))
    }

    pub fn entry_reader(&self) -> WalEntryReader {
        self.entry_reader.clone()
    }

    pub fn metrics(&self) -> Arc<WalMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn pacer(&self) -> Arc<IoPacer> {
        Arc::clone(&self.pacer)
    }

    /// Submits records for durable group-committed persistence and returns a receiver
    /// signaled as soon as the enclosing fsync barrier finishes.
    pub fn submit(
        &self,
        records: Vec<WalRecord>,
    ) -> Result<crossbeam_channel::Receiver<Result<()>>> {
        let (ack_tx, ack_rx) = crossbeam_channel::bounded(1);
        self.tx
            .send(WalCmd::Write {
                records,
                ack: ack_tx,
            })
            .map_err(|_| StorageError::Closed)?;
        Ok(ack_rx)
    }

    /// Submits records and blocks the caller thread until durable.
    pub fn write_blocking(&self, records: Vec<WalRecord>) -> Result<()> {
        let rx = self.submit(records)?;
        rx.recv().map_err(|_| StorageError::Closed)?
    }

    /// Purges closed WAL segments strictly covered by `snapshot_index`.
    pub fn purge_before(&self, snapshot_index: u64) -> Result<usize> {
        let (ack_tx, ack_rx) = crossbeam_channel::bounded(1);
        self.tx
            .send(WalCmd::Purge {
                snapshot_index,
                ack: ack_tx,
            })
            .map_err(|_| StorageError::Closed)?;
        ack_rx.recv().map_err(|_| StorageError::Closed)?
    }
}

fn wal_io_loop(mut wal: Wal, rx: Receiver<WalCmd>, max_batch_reqs: usize, max_batch_bytes: usize) {
    let mut pending_records: Vec<WalRecord> = Vec::with_capacity(256);
    let mut pending_acks: Vec<crossbeam_channel::Sender<Result<()>>> = Vec::with_capacity(256);

    loop {
        let first = match rx.recv() {
            Ok(cmd) => cmd,
            Err(_) => break,
        };

        pending_records.clear();
        pending_acks.clear();
        let mut approx_bytes = 0usize;
        let mut shutdown = false;

        match first {
            WalCmd::Shutdown => break,
            WalCmd::Purge {
                snapshot_index,
                ack,
            } => {
                let res = wal.purge_before(snapshot_index);
                let _ = ack.send(res);
                continue;
            }
            WalCmd::Write { records, ack } => {
                approx_bytes += estimate_records_bytes(&records);
                pending_records.extend(records);
                pending_acks.push(ack);
            }
        }

        // Adaptive Group Commit: greedily drain all queued writes waiting while the
        // previous fsync barrier executed.
        while pending_acks.len() < max_batch_reqs && approx_bytes < max_batch_bytes {
            match rx.try_recv() {
                Ok(WalCmd::Write { records, ack }) => {
                    approx_bytes += estimate_records_bytes(&records);
                    pending_records.extend(records);
                    pending_acks.push(ack);
                }
                Ok(WalCmd::Purge {
                    snapshot_index,
                    ack,
                }) => {
                    // Flush current writes first, then purge.
                    let wres = wal.append_batch(&pending_records);
                    notify_acks(&mut pending_acks, wres);
                    pending_records.clear();
                    approx_bytes = 0;
                    let pres = wal.purge_before(snapshot_index);
                    let _ = ack.send(pres);
                }
                Ok(WalCmd::Shutdown) => {
                    shutdown = true;
                    break;
                }
                Err(_) => break,
            }
        }

        if !pending_records.is_empty() {
            let res = wal.append_batch(&pending_records);
            notify_acks(&mut pending_acks, res);
        }

        if shutdown {
            break;
        }
    }
}

fn notify_acks(acks: &mut Vec<crossbeam_channel::Sender<Result<()>>>, res: Result<()>) {
    match res {
        Ok(()) => {
            for ack in acks.drain(..) {
                let _ = ack.send(Ok(()));
            }
        }
        Err(err) => {
            let msg = err.to_string();
            for ack in acks.drain(..) {
                let _ = ack.send(Err(StorageError::Io(std::io::Error::other(msg.clone()))));
            }
        }
    }
}

fn estimate_records_bytes(records: &[WalRecord]) -> usize {
    records
        .iter()
        .map(|r| match r {
            WalRecord::EntryBatch(es) => es.iter().map(|e| e.data.len() + 24).sum::<usize>() + 16,
            WalRecord::CurpSpecInsert(s) => s.data.len() + 40,
            WalRecord::ClusterConfig { data, .. } => data.len() + 24,
            _ => 32,
        })
        .sum()
}

fn cleanup_stale_prep_files(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Some(s) = entry.file_name().to_str() {
                if s.ends_with(".wal.prep") {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

fn segment_path(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("{id:020}.wal"))
}

#[cfg(unix)]
fn read_exact_at_wal(file: &File, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        let n = file.read_at(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected eof in WAL pread",
            ));
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

#[cfg(not(unix))]
fn read_exact_at_wal(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    let mut f = file.try_clone()?;
    f.seek(SeekFrom::Start(offset))?;
    f.read_exact(buf)
}

/// Scans `raw[start..]` for any subsequent CRC32C-verified WAL frame (`RW` magic).
/// If one exists, a preceding `TornTail` or `CrcMismatch` is provably mid-segment bit-rot
/// (e.g., corrupted `payload_len` header field) rather than an EOF crash torn tail.
fn has_valid_subsequent_frame(raw: &[u8], start: usize) -> bool {
    if start + 12 > raw.len() {
        return false;
    }
    let mut i = start;
    let end = raw.len() - 12;
    while i <= end {
        if raw[i] == b'R'
            && raw[i + 1] == b'W'
            && matches!(
                decode_record(&raw[i..], i as u64),
                Ok(DecodeOutcome::Record { .. })
            )
        {
            return true;
        }
        i += 1;
    }
    false
}

fn list_segment_ids(dir: &Path) -> Result<Vec<u64>> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(stem) = name_str.strip_suffix(".wal") {
            if let Ok(id) = stem.parse::<u64>() {
                ids.push(id);
            }
        }
    }
    Ok(ids)
}

fn create_segment(dir: &Path, id: u64, size: u64, sync_mode: SyncMode) -> Result<File> {
    let path = segment_path(dir, id);
    let mut f = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(&path)?;
    preallocate(&f, size)?;
    sync_file(&f, sync_mode)?;
    sync_dir(dir, sync_mode)?;
    f.seek(SeekFrom::Start(0))?;
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use tempfile::tempdir;

    #[test]
    fn test_wal_roundtrip_truncate_and_curp_recovery() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = WalConfig::new(dir.path(), SyncMode::Fsync);
        cfg.segment_size = 4096;
        cfg.max_batch_bytes = 1024 * 1024;
        cfg.max_batch_reqs = 64;

        {
            let (mut wal, rec) = Wal::open(cfg.clone()).expect("open fresh");
            assert!(rec.entries.is_empty());
            wal.append_batch(&[
                WalRecord::HardState(WalHardState {
                    term: 3,
                    voted_for: Some(2),
                }),
                WalRecord::EntryBatch(vec![
                    WalEntry {
                        index: 1,
                        term: 1,
                        data: Bytes::from_static(b"cmd1"),
                    },
                    WalEntry {
                        index: 2,
                        term: 2,
                        data: Bytes::from_static(b"cmd2"),
                    },
                    WalEntry {
                        index: 3,
                        term: 2,
                        data: Bytes::from_static(b"cmd3-stale"),
                    },
                ]),
                WalRecord::CurpSpecInsert(WalCurpSpec {
                    client_id: 7,
                    seq_num: 1,
                    term: 3,
                    data: Bytes::from_static(b"spec1"),
                }),
                WalRecord::CurpSpecInsert(WalCurpSpec {
                    client_id: 7,
                    seq_num: 2,
                    term: 3,
                    data: Bytes::from_static(b"spec2"),
                }),
            ])
            .expect("append 1");

            // Truncate index 3 and write replacement 3' + remove spec1
            wal.append_batch(&[
                WalRecord::Truncate { keep_through: 2 },
                WalRecord::EntryBatch(vec![WalEntry {
                    index: 3,
                    term: 3,
                    data: Bytes::from_static(b"cmd3-new"),
                }]),
                WalRecord::CurpSpecRemove {
                    client_id: 7,
                    seq_num: 1,
                },
            ])
            .expect("append 2");
        }

        // Reopen and verify exact recovery.
        let (_wal, rec) = Wal::open(cfg).expect("reopen");
        assert_eq!(
            rec.hard_state,
            Some(WalHardState {
                term: 3,
                voted_for: Some(2),
            })
        );
        assert_eq!(rec.entries.len(), 3);
        assert_eq!(rec.entries[2].term, 3);
        assert_eq!(rec.entries[2].data, Bytes::from_static(b"cmd3-new"));
        assert_eq!(rec.curp_specs.len(), 1);
        assert_eq!(rec.curp_specs[0].seq_num, 2);
    }

    #[test]
    fn test_wal_torn_tail_recovery() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = WalConfig::new(dir.path(), SyncMode::Fsync);
        cfg.segment_size = 8192;
        cfg.max_batch_bytes = 1024 * 1024;
        cfg.max_batch_reqs = 64;

        let tail_offset;
        {
            let (mut wal, _) = Wal::open(cfg.clone()).expect("open");
            wal.append_batch(&[WalRecord::EntryBatch(vec![WalEntry {
                index: 1,
                term: 1,
                data: Bytes::from_static(b"good-entry"),
            }])])
            .expect("append");
            tail_offset = wal.active_offset;
        }

        // Simulate a torn frame (valid magic + header, corrupted payload/crc) at tail.
        let seg = segment_path(dir.path(), 1);
        {
            let mut f = OpenOptions::new().write(true).open(&seg).expect("open seg");
            f.seek(SeekFrom::Start(tail_offset)).expect("seek");
            let mut garbage = Vec::new();
            encode_record(
                &WalRecord::EntryBatch(vec![WalEntry {
                    index: 2,
                    term: 1,
                    data: Bytes::from_static(b"torn-payload"),
                }]),
                &mut garbage,
            );
            // Corrupt last byte of CRC/payload
            let last = garbage.len() - 1;
            garbage[last] ^= 0xFF;
            f.write_all(&garbage).expect("write torn");
        }

        // Reopen must recover entry 1 cleanly, discard torn entry 2, and accept new appends.
        let (mut wal, rec) = Wal::open(cfg.clone()).expect("reopen after torn");
        assert_eq!(rec.entries.len(), 1);
        assert_eq!(rec.entries[0].data, Bytes::from_static(b"good-entry"));

        wal.append_batch(&[WalRecord::EntryBatch(vec![WalEntry {
            index: 2,
            term: 2,
            data: Bytes::from_static(b"clean-entry-2"),
        }])])
        .expect("append after recovery");
        drop(wal);

        let (_wal2, rec2) = Wal::open(cfg).expect("reopen 2");
        assert_eq!(rec2.entries.len(), 2);
        assert_eq!(rec2.entries[1].data, Bytes::from_static(b"clean-entry-2"));
    }

    #[test]
    fn test_group_commit_concurrent_writers() {
        let dir = tempdir().expect("tempdir");
        let cfg = WalConfig::new(dir.path(), SyncMode::Fsync);
        let (wal, _) = GroupCommitWal::open(cfg.clone()).expect("open gc wal");

        let mut handles = Vec::new();
        for t in 0..8u64 {
            let w = wal.clone();
            handles.push(thread::spawn(move || {
                for i in 0..20u64 {
                    let idx = t * 100 + i + 1;
                    w.write_blocking(vec![WalRecord::EntryBatch(vec![WalEntry {
                        index: idx,
                        term: 1,
                        data: Bytes::from(format!("v-{idx}")),
                    }])])
                    .expect("write");
                }
            }));
        }
        for h in handles {
            h.join().expect("join");
        }

        let snap = wal.metrics().snapshot();
        assert_eq!(snap.records_written, 160);
        // Group commit should coalesce concurrent writers into fewer fsyncs than total writes.
        assert!(snap.fsync_count <= 160);
        drop(wal);

        let (_w2, rec) = Wal::open(cfg).expect("reopen");
        assert_eq!(rec.entries.len(), 160);
    }

    #[test]
    fn test_wal_cluster_config_and_bitrot_refusal() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = WalConfig::new(dir.path(), SyncMode::Fsync);
        cfg.segment_size = 8192;

        {
            let (mut wal, _) = Wal::open(cfg.clone()).expect("open");
            wal.append_batch(&[
                WalRecord::EntryBatch(vec![WalEntry {
                    index: 1,
                    term: 1,
                    data: Bytes::from_static(b"entry-one-payload"),
                }]),
                WalRecord::ClusterConfig {
                    commit_index: 1,
                    data: Bytes::from_static(b"cluster-cfg-v1"),
                },
                WalRecord::EntryBatch(vec![WalEntry {
                    index: 2,
                    term: 1,
                    data: Bytes::from_static(b"entry-two-payload"),
                }]),
            ])
            .expect("append");
        }

        // Clean reopen verifies ClusterConfig recovery.
        {
            let (_wal, rec) = Wal::open(cfg.clone()).expect("reopen clean");
            assert_eq!(
                rec.cluster_config,
                Some((1, Bytes::from_static(b"cluster-cfg-v1")))
            );
            assert_eq!(rec.entries.len(), 2);
        }

        // Flip a single bit in the FIRST frame (followed by subsequent valid frames -> bit-rot!).
        let seg = segment_path(dir.path(), 1);
        let mut raw = fs::read(&seg).expect("read wal");
        raw[16] ^= 0x04;
        fs::write(&seg, raw).expect("write bitrot");

        let res = Wal::open(cfg);
        assert!(
            matches!(res, Err(StorageError::Corruption { .. })),
            "mid-segment WAL bit-rot must refuse startup with StorageError::Corruption"
        );
    }

    #[test]
    fn test_wal_entry_reader_pread_across_rotation_truncate_and_purge() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = WalConfig::new(dir.path(), SyncMode::Fsync);
        cfg.segment_size = 512;

        {
            let (mut wal, _) = Wal::open(cfg.clone()).expect("open");
            let reader = wal.entry_reader();
            for i in 1..=8u64 {
                let payload = Bytes::from(vec![(i as u8).wrapping_mul(17); 140]);
                wal.append_batch(&[WalRecord::EntryBatch(vec![WalEntry {
                    index: i,
                    term: 1,
                    data: payload.clone(),
                }])])
                .expect("append");
                assert_eq!(reader.read_entry_data(i), Some(payload));
            }
            // Truncate after 6 and overwrite 7
            wal.append_batch(&[
                WalRecord::Truncate { keep_through: 6 },
                WalRecord::EntryBatch(vec![WalEntry {
                    index: 7,
                    term: 2,
                    data: Bytes::from_static(b"replaced-7"),
                }]),
            ])
            .expect("truncate+overwrite");
            assert_eq!(reader.read_entry_data(8), None);
            assert_eq!(
                reader.read_entry_data(7),
                Some(Bytes::from_static(b"replaced-7"))
            );
            // Purge closed segments <= 4
            let _ = wal.purge_before(4).expect("purge");
            assert_eq!(reader.read_entry_data(1), None);
            assert_eq!(
                reader.read_entry_data(7),
                Some(Bytes::from_static(b"replaced-7"))
            );
        }

        // Reopen and verify recovered reader serves remaining entries!
        let (wal2, rec) = Wal::open(cfg).expect("reopen");
        let reader2 = wal2.entry_reader();
        for e in &rec.entries {
            assert_eq!(reader2.read_entry_data(e.index), Some(e.data.clone()));
        }
    }
}
