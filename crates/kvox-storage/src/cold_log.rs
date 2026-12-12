//! Segmented append-only Cold Value & History Log (`ColdLog`) with hardware CRC32C,
//! bounded LRU block cache, safe segment GC, and online defragmentation.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bytes::Bytes;
use crossbeam_channel::{bounded, Receiver, Sender};
use parking_lot::{Mutex, RwLock};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::crypto::{
    peek_envelope_key_id, EncryptionProvider, AEAD_NONCE_LEN, AEAD_TAG_LEN, MAX_KEY_ID_LEN,
};
use crate::error::{Result, StorageError};
use crate::fsync::{set_nocache, sync_dir, sync_file, SyncMode};
use crate::pacer::IoPacer;

const COLD_MAGIC: [u8; 2] = *b"CL";
const COLD_ENC_MAGIC: [u8; 2] = *b"CE";
const COLD_HEADER_LEN: usize = 10; // magic(2) + len(4) + crc32c(4)
const COLD_AAD_DOMAIN: &[u8] = b"kvox-cold-v1";
const COLD_ENC_MAX_OVERHEAD: usize = 1 + MAX_KEY_ID_LEN + AEAD_NONCE_LEN + AEAD_TAG_LEN;

pub const DEFAULT_COLD_SEGMENT_BYTES: u32 = 16 * 1024 * 1024; // 16 MiB
pub const DEFAULT_COLD_CACHE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const WRITE_BUF_FLUSH_THRESHOLD: usize = 256 * 1024; // 256 KiB

/// Compact 12-byte pointer to a CRC32C-protected record inside a `ColdBackend` segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ColdPtr {
    pub seg_id: u32,
    pub offset: u32,
    pub len: u32,
}

/// Abstract cold-tier storage backend implemented by [`DiskColdLog`] (production) and
/// [`MemColdLog`] (deterministic simulation & unit tests).
pub trait ColdBackend: Send + Sync {
    /// Appends a payload to the cold tier and returns its compact pointer.
    fn append(&self, payload: &[u8]) -> Result<ColdPtr>;

    /// Reads and CRC32C-verifies a cold record by pointer (consulting the bounded cache first).
    fn read(&self, ptr: ColdPtr) -> Result<Bytes>;

    /// Reads and CRC32C-verifies a cold record WITHOUT inserting into the LRU cache
    /// (used during `Compact` / `Defragment` so dead history never bloats RSS).
    fn read_uncached(&self, ptr: ColdPtr) -> Result<Bytes> {
        self.read(ptr)
    }

    /// Evicts all entries from the read cache (called after `Compact` to release RAM promptly).
    fn clear_cache(&self) {}

    /// Flushes buffered writes and durably syncs dirty cold segments (called before snapshot commit).
    fn sync(&self) -> Result<()>;

    /// Deletes closed segments whose `seg_id` is NOT in `referenced_segs`.
    /// Returns the number of physical bytes reclaimed.
    fn reclaim_unreferenced(&self, referenced_segs: &FxHashSet<u32>) -> Result<u64>;

    /// Returns the current active segment ID (any segment `< active_segment_id()` is sealed).
    fn active_segment_id(&self) -> u32 {
        u32::MAX
    }

    /// Deletes closed segments whose `seg_id < max_seg_exclusive` AND `seg_id` is NOT in
    /// `referenced_segs`, eliminating TOCTOU races against segments sealed concurrently after
    /// the caller released its metadata read lock.
    fn reclaim_unreferenced_below(
        &self,
        referenced_segs: &FxHashSet<u32>,
        max_seg_exclusive: u32,
    ) -> Result<u64> {
        let _ = max_seg_exclusive;
        self.reclaim_unreferenced(referenced_segs)
    }

    /// Rotates to a fresh cold segment strictly separated from existing segments and returns
    /// its `seg_id`, enabling streaming low-memory defragmentation with rollback cleanup.
    fn begin_defrag_session(&self) -> Result<u32> {
        Ok(self.active_segment_id().saturating_add(1))
    }

    /// Cleans up any half-written segments with `seg_id >= start_seg_id` created during a
    /// failed defragmentation attempt so disk space is immediately restored.
    fn abort_defrag_session(&self, start_seg_id: u32) {
        let _ = start_seg_id;
    }

    /// Rewrites every record in `live_ptrs` into fresh synced segment(s) and returns the
    /// exact `old_ptr -> new_ptr` remapping WITHOUT deleting old segments yet (caller deletes
    /// old segments via `reclaim_unreferenced` AFTER committing a fresh snapshot pointing to
    /// the new segments, making defragmentation 100% crash-atomic!).
    fn defragment_rewrite(&self, live_ptrs: &[ColdPtr]) -> Result<FxHashMap<ColdPtr, ColdPtr>>;

    /// Rewrites every record in `live_ptrs` into fresh segment(s), syncs them, deletes old
    /// segments, and returns the exact `old_ptr -> new_ptr` remapping.
    fn defragment(&self, live_ptrs: &[ColdPtr]) -> Result<FxHashMap<ColdPtr, ColdPtr>> {
        let remap = self.defragment_rewrite(live_ptrs)?;
        let keep: FxHashSet<u32> = remap.values().map(|p| p.seg_id).collect();
        let _ = self.reclaim_unreferenced(&keep)?;
        Ok(remap)
    }

    /// Total physical bytes currently occupied across all cold segments.
    fn disk_bytes(&self) -> u64;

    /// Drops all cold segments and resets the store (used when installing a full remote snapshot).
    fn clear(&self) -> Result<()>;

    /// Current cache memory usage in bytes (for observability).
    fn cache_bytes(&self) -> usize {
        0
    }
}

/// Bounded approximate-LRU cache with an exact byte ceiling.
struct BoundedCache {
    max_bytes: usize,
    cur_bytes: usize,
    entries: FxHashMap<ColdPtr, Bytes>,
    order: VecDeque<ColdPtr>,
}

impl BoundedCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            cur_bytes: 0,
            entries: FxHashMap::default(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, ptr: &ColdPtr) -> Option<Bytes> {
        self.entries.get(ptr).cloned()
    }

    fn insert(&mut self, ptr: ColdPtr, val: Bytes) {
        if self.max_bytes == 0 || val.len() > self.max_bytes / 4 {
            return;
        }
        if self.entries.contains_key(&ptr) {
            return;
        }
        let sz = val.len() + 64;
        while self.cur_bytes + sz > self.max_bytes {
            let Some(evict) = self.order.pop_front() else {
                break;
            };
            if let Some(old) = self.entries.remove(&evict) {
                self.cur_bytes = self.cur_bytes.saturating_sub(old.len() + 64);
            }
        }
        self.cur_bytes += sz;
        self.entries.insert(ptr, val);
        self.order.push_back(ptr);
    }

    fn evict_segment(&mut self, seg_id: u32) {
        self.entries.retain(|k, v| {
            if k.seg_id == seg_id {
                self.cur_bytes = self.cur_bytes.saturating_sub(v.len() + 64);
                false
            } else {
                true
            }
        });
        self.order.retain(|k| k.seg_id != seg_id);
        if self.entries.is_empty() {
            self.cur_bytes = 0;
            self.order.shrink_to_fit();
            self.entries.shrink_to_fit();
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.cur_bytes = 0;
        self.entries.shrink_to_fit();
        self.order.shrink_to_fit();
    }
}

#[derive(Debug, Clone)]
pub struct ColdLogConfig {
    pub dir: PathBuf,
    pub segment_bytes: u32,
    pub cache_bytes: usize,
    pub sync_mode: SyncMode,
    pub pacer: Option<Arc<IoPacer>>,
    /// Optional AES-256-GCM Encryption-at-Rest provider (`None` = zero-overhead plaintext).
    pub encryption: Option<Arc<EncryptionProvider>>,
}

impl ColdLogConfig {
    pub fn new(dir: impl Into<PathBuf>, sync_mode: SyncMode) -> Self {
        Self {
            dir: dir.into(),
            segment_bytes: DEFAULT_COLD_SEGMENT_BYTES,
            cache_bytes: DEFAULT_COLD_CACHE_BYTES,
            sync_mode,
            pacer: None,
            encryption: None,
        }
    }
}

struct DiskSegment {
    path: PathBuf,
    reader: Arc<File>,
    size_bytes: u64,
    write_gen: u64,
    synced_gen: u64,
}

struct PendingFlush {
    seg_id: u32,
    start_offset: u32,
    data: Arc<Vec<u8>>,
}

enum FlushCmd {
    Write(PendingFlush),
    Drain(Sender<Result<()>>),
    AbortFrom {
        start_seg_id: u32,
        new_active_seg_id: u32,
        ack: Sender<Result<()>>,
    },
    Reset {
        new_seg_id: u32,
        ack: Sender<Result<()>>,
    },
    Shutdown,
}

struct ActiveWriter {
    seg_id: u32,
    /// Bytes already handed off to the async flusher for `seg_id`.
    flushed_offset: u32,
    /// Unflushed tail bytes buffered in userspace (zero-syscall foreground append!).
    buf: Vec<u8>,
}

impl ActiveWriter {
    #[inline]
    fn logical_offset(&self) -> u32 {
        self.flushed_offset.saturating_add(self.buf.len() as u32)
    }

    fn enqueue_buf(
        &mut self,
        inflight: &Mutex<VecDeque<PendingFlush>>,
        flush_tx: &Sender<FlushCmd>,
    ) {
        if self.buf.is_empty() {
            return;
        }
        let start_offset = self.flushed_offset;
        let seg_id = self.seg_id;
        let raw = std::mem::replace(&mut self.buf, Vec::with_capacity(WRITE_BUF_FLUSH_THRESHOLD));
        let len = raw.len() as u32;
        self.flushed_offset = self.flushed_offset.saturating_add(len);
        let data = Arc::new(raw);
        let pf_for_read = PendingFlush {
            seg_id,
            start_offset,
            data: Arc::clone(&data),
        };
        let pf_for_io = PendingFlush {
            seg_id,
            start_offset,
            data,
        };
        // Push to `inflight` while holding `writer.lock()` so concurrent `read()` checking
        // `w.buf` -> `inflight` -> `disk` never observes a visibility gap!
        inflight.lock().push_back(pf_for_read);
        let _ = flush_tx.send(FlushCmd::Write(pf_for_io));
    }
}

/// Production disk-backed segmented append-only cold Value & History Log.
///
/// - Foreground `append()` is 100% in-memory `memcpy` with zero syscalls and zero I/O pacing
///   stalls on the Raft apply thread; a dedicated background flusher writes 256 KiB buffers
///   with `F_NOCACHE` + `IoPacer` WAL-gap pacing.
/// - `sync()` releases `writer.lock()` in microseconds, drains the async flusher, and executes
///   `F_FULLFSYNC` completely lock-free so snapshots NEVER stall foreground commits!
/// - Reads consult a bounded LRU cache -> `w.buf` -> `inflight` -> lock-free `pread` + CRC32C.
pub struct DiskColdLog {
    cfg: ColdLogConfig,
    writer: Mutex<ActiveWriter>,
    inflight: Arc<Mutex<VecDeque<PendingFlush>>>,
    segments: Arc<RwLock<BTreeMap<u32, DiskSegment>>>,
    dir_write_gen: Arc<AtomicU64>,
    dir_synced_gen: Arc<AtomicU64>,
    flusher_failed: Arc<AtomicBool>,
    flusher_err: Arc<Mutex<Option<String>>>,
    cache: Mutex<BoundedCache>,
    total_disk_bytes: Arc<AtomicU64>,
    flush_tx: Sender<FlushCmd>,
    flusher_handle: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for DiskColdLog {
    fn drop(&mut self) {
        let _ = self.flush_tx.send(FlushCmd::Shutdown);
        if let Some(handle) = self.flusher_handle.lock().take() {
            let _ = handle.join();
        }
    }
}

struct ColdFlusherCtx {
    dir: PathBuf,
    pacer: Option<Arc<IoPacer>>,
    active_id: u32,
    active_file: File,
    segments: Arc<RwLock<BTreeMap<u32, DiskSegment>>>,
    inflight: Arc<Mutex<VecDeque<PendingFlush>>>,
    dir_write_gen: Arc<AtomicU64>,
    flusher_failed: Arc<AtomicBool>,
    flusher_err: Arc<Mutex<Option<String>>>,
    total_disk_bytes: Arc<AtomicU64>,
}

fn run_cold_flusher(mut ctx: ColdFlusherCtx, rx: Receiver<FlushCmd>) {
    let mut poisoned_err: Option<String> = None;
    let mark_failed = |msg: String,
                       poisoned_err: &mut Option<String>,
                       flusher_failed: &AtomicBool,
                       flusher_err: &Mutex<Option<String>>| {
        if poisoned_err.is_none() {
            *poisoned_err = Some(msg.clone());
            *flusher_err.lock() = Some(msg);
            flusher_failed.store(true, Ordering::Release);
        }
    };

    while let Ok(cmd) = rx.recv() {
        match cmd {
            FlushCmd::Write(pf) => {
                // Fail-Closed: once any flush write fails, NEVER pop `inflight` buffers (so
                // in-memory `read()` stays intact) and NEVER append subsequent chunks at shifted
                // offsets that would silently corrupt `ColdPtr` locations!
                if poisoned_err.is_some() {
                    continue;
                }
                if pf.seg_id != ctx.active_id {
                    match create_cold_segment(&ctx.dir, pf.seg_id) {
                        Ok((new_file, new_seg)) => {
                            ctx.segments.write().insert(pf.seg_id, new_seg);
                            ctx.active_file = new_file;
                            ctx.active_id = pf.seg_id;
                            ctx.dir_write_gen.fetch_add(1, Ordering::Release);
                        }
                        Err(e) => {
                            mark_failed(
                                e.to_string(),
                                &mut poisoned_err,
                                &ctx.flusher_failed,
                                &ctx.flusher_err,
                            );
                            continue;
                        }
                    }
                }
                if let Some(ref p) = ctx.pacer {
                    p.wait_for_wal_gap(Duration::from_millis(4));
                }
                if let Err(e) = ctx.active_file.write_all(&pf.data) {
                    let _ = ctx
                        .active_file
                        .seek(SeekFrom::Start(pf.start_offset as u64));
                    mark_failed(
                        e.to_string(),
                        &mut poisoned_err,
                        &ctx.flusher_failed,
                        &ctx.flusher_err,
                    );
                    continue;
                }
                if let Some(seg) = ctx.segments.write().get_mut(&pf.seg_id) {
                    let end = (pf.start_offset as u64).saturating_add(pf.data.len() as u64);
                    if end > seg.size_bytes {
                        seg.size_bytes = end;
                    }
                    seg.write_gen = seg.write_gen.saturating_add(1);
                }
                // Pop ONLY AFTER `write_all` + `segments` update succeed so `pread` always works!
                ctx.inflight.lock().pop_front();
            }
            FlushCmd::Drain(ack) => {
                let res = match &poisoned_err {
                    Some(msg) => Err(StorageError::Io(std::io::Error::other(msg.clone()))),
                    None => Ok(()),
                };
                let _ = ack.send(res);
            }
            FlushCmd::AbortFrom {
                start_seg_id,
                new_active_seg_id,
                ack,
            } => {
                // Clear any poisoned error caused by the aborted defrag session and delete
                // half-written segments >= start_seg_id.
                poisoned_err = None;
                *ctx.flusher_err.lock() = None;
                ctx.flusher_failed.store(false, Ordering::Release);
                ctx.inflight.lock().retain(|pf| pf.seg_id < start_seg_id);
                let mut removed_bytes = 0u64;
                let removed_paths: Vec<PathBuf> = {
                    let mut segs = ctx.segments.write();
                    let ids: Vec<u32> = segs
                        .keys()
                        .copied()
                        .filter(|&id| id >= start_seg_id)
                        .collect();
                    let mut paths = Vec::with_capacity(ids.len());
                    for id in ids {
                        if let Some(seg) = segs.remove(&id) {
                            removed_bytes = removed_bytes.saturating_add(seg.size_bytes);
                            paths.push(seg.path);
                        }
                    }
                    paths
                };
                for p in removed_paths {
                    let _ = fs::remove_file(p);
                }
                if removed_bytes > 0 {
                    let mut cur = ctx.total_disk_bytes.load(Ordering::Relaxed);
                    loop {
                        let next = cur.saturating_sub(removed_bytes);
                        match ctx.total_disk_bytes.compare_exchange_weak(
                            cur,
                            next,
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => break,
                            Err(actual) => cur = actual,
                        }
                    }
                }
                let res = match create_cold_segment(&ctx.dir, new_active_seg_id) {
                    Ok((f, seg)) => {
                        ctx.segments.write().insert(new_active_seg_id, seg);
                        ctx.active_file = f;
                        ctx.active_id = new_active_seg_id;
                        ctx.dir_write_gen.fetch_add(1, Ordering::Release);
                        Ok(())
                    }
                    Err(e) => Err(e),
                };
                let _ = ack.send(res);
            }
            FlushCmd::Reset { new_seg_id, ack } => {
                poisoned_err = None;
                *ctx.flusher_err.lock() = None;
                ctx.flusher_failed.store(false, Ordering::Release);
                ctx.inflight.lock().clear();
                let old_paths: Vec<PathBuf> = {
                    let mut segs = ctx.segments.write();
                    let paths = segs.values().map(|s| s.path.clone()).collect();
                    segs.clear();
                    paths
                };
                for p in old_paths {
                    let _ = fs::remove_file(p);
                }
                let res = match create_cold_segment(&ctx.dir, new_seg_id) {
                    Ok((f, seg)) => {
                        ctx.segments.write().insert(new_seg_id, seg);
                        ctx.active_file = f;
                        ctx.active_id = new_seg_id;
                        ctx.dir_write_gen.fetch_add(1, Ordering::Release);
                        ctx.total_disk_bytes.store(0, Ordering::Relaxed);
                        Ok(())
                    }
                    Err(e) => Err(e),
                };
                let _ = ack.send(res);
            }
            FlushCmd::Shutdown => break,
        }
    }
}

impl DiskColdLog {
    pub fn open(cfg: ColdLogConfig) -> Result<Self> {
        Self::open_with_referenced_segs(cfg, None)
    }

    /// Opens `DiskColdLog` with explicit snapshot-referenced segment awareness:
    /// - When `referenced_segs` is `Some(refs)`: ONLY segments present in `refs` undergo strict
    ///   closed-segment verification (refusing startup on bit-rot/truncation). Unreferenced new
    ///   segments written after the last snapshot tolerate power-loss tail truncation (since
    ///   committed records are replayed from the WAL), eliminating crash-recovery bricking.
    /// - When `referenced_segs` is `None`: strictly validates all non-last segments.
    pub fn open_with_referenced_segs(
        cfg: ColdLogConfig,
        referenced_segs: Option<&FxHashSet<u32>>,
    ) -> Result<Self> {
        fs::create_dir_all(&cfg.dir)?;
        let mut seg_ids = list_cold_segment_ids(&cfg.dir)?;
        seg_ids.sort_unstable();

        let mut segments_map: BTreeMap<u32, DiskSegment> = BTreeMap::new();
        let mut total_bytes: u64 = 0;

        let seg_count = seg_ids.len();
        for (i, &seg_id) in seg_ids.iter().enumerate() {
            let path = cold_seg_path(&cfg.dir, seg_id);
            let is_last = i + 1 == seg_count;
            let is_referenced = referenced_segs.is_some_and(|refs| refs.contains(&seg_id));
            // Closed non-last segments referenced by a durable snapshot (or all non-last segments
            // when `referenced_segs` is `None`) undergo strict closed-segment validation.
            // The active tail segment (`is_last`) continues receiving post-snapshot appends, so it
            // tolerates genuine power-loss / interrupted-write torn or zero-filled EOF tails while
            // STILL strictly refusing any bit-rot inside complete frames of referenced segments!
            let must_strict_closed = match referenced_segs {
                Some(_) => !is_last && is_referenced,
                None => !is_last,
            };
            let valid_len = if must_strict_closed {
                validate_closed_segment(&path, seg_id, cfg.encryption.as_deref())?
            } else {
                validate_and_truncate_tail(
                    &path,
                    seg_id,
                    cfg.sync_mode,
                    is_referenced,
                    cfg.encryption.as_deref(),
                )?
            };
            let reader = Arc::new(File::open(&path)?);
            total_bytes += valid_len;
            segments_map.insert(
                seg_id,
                DiskSegment {
                    path,
                    reader,
                    size_bytes: valid_len,
                    write_gen: 0,
                    synced_gen: 0,
                },
            );
        }

        let mut initial_dir_gen = 0u64;
        let (active_id, active_file, flushed_offset) = if let Some(&last_id) = seg_ids.last() {
            let path = cold_seg_path(&cfg.dir, last_id);
            let mut f = OpenOptions::new().read(true).write(true).open(&path)?;
            let _ = set_nocache(&f, true);
            let len = f.metadata()?.len();
            f.seek(SeekFrom::Start(len))?;
            (last_id, f, len as u32)
        } else {
            let id = 1u32;
            let (f, seg) = create_cold_segment(&cfg.dir, id)?;
            segments_map.insert(id, seg);
            initial_dir_gen = 1;
            (id, f, 0u32)
        };

        let segments = Arc::new(RwLock::new(segments_map));
        let inflight = Arc::new(Mutex::new(VecDeque::new()));
        let dir_write_gen = Arc::new(AtomicU64::new(initial_dir_gen));
        let dir_synced_gen = Arc::new(AtomicU64::new(0));
        let flusher_failed = Arc::new(AtomicBool::new(false));
        let flusher_err = Arc::new(Mutex::new(None));
        let total_disk_bytes = Arc::new(AtomicU64::new(total_bytes));
        let (flush_tx, flush_rx) = bounded(64);

        let flusher_ctx = ColdFlusherCtx {
            dir: cfg.dir.clone(),
            pacer: cfg.pacer.clone(),
            active_id,
            active_file,
            segments: Arc::clone(&segments),
            inflight: Arc::clone(&inflight),
            dir_write_gen: Arc::clone(&dir_write_gen),
            flusher_failed: Arc::clone(&flusher_failed),
            flusher_err: Arc::clone(&flusher_err),
            total_disk_bytes: Arc::clone(&total_disk_bytes),
        };
        let handle = thread::Builder::new()
            .name("kvox-cold-flush".into())
            .spawn(move || {
                run_cold_flusher(flusher_ctx, flush_rx);
            })?;

        Ok(Self {
            cache: Mutex::new(BoundedCache::new(cfg.cache_bytes)),
            cfg,
            writer: Mutex::new(ActiveWriter {
                seg_id: active_id,
                flushed_offset,
                buf: Vec::with_capacity(WRITE_BUF_FLUSH_THRESHOLD),
            }),
            inflight,
            segments,
            dir_write_gen,
            dir_synced_gen,
            flusher_failed,
            flusher_err,
            total_disk_bytes,
            flush_tx,
            flusher_handle: Mutex::new(Some(handle)),
        })
    }

    fn drain_flusher(&self) -> Result<()> {
        let (tx, rx) = crossbeam_channel::bounded(1);
        self.flush_tx.send(FlushCmd::Drain(tx)).map_err(|_| {
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "cold flusher thread exited",
            ))
        })?;
        rx.recv().map_err(|_| {
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "cold flusher drain canceled",
            ))
        })?
    }

    fn read_from_disk_segment(&self, ptr: ColdPtr) -> Result<Bytes> {
        let reader = {
            let segs = self.segments.read();
            let Some(seg) = segs.get(&ptr.seg_id) else {
                return Err(StorageError::Corruption {
                    offset: ptr.offset as u64,
                    reason: format!("cold segment {} not found", ptr.seg_id),
                });
            };
            Arc::clone(&seg.reader)
        };

        let frame_len = COLD_HEADER_LEN + ptr.len as usize;
        let mut raw = vec![0u8; frame_len];
        read_exact_at_compat(&reader, &mut raw, ptr.offset as u64)?;
        verify_and_extract_frame(&raw, ptr, self.cfg.encryption.as_deref())
    }

    fn read_inner(&self, ptr: ColdPtr, populate_cache: bool) -> Result<Bytes> {
        if populate_cache {
            if let Some(hit) = self.cache.lock().get(&ptr) {
                return Ok(hit);
            }
        }

        let frame_len = COLD_HEADER_LEN + ptr.len as usize;
        let crypto = self.cfg.encryption.as_deref();

        // 1. Check active userspace tail buffer.
        {
            let w = self.writer.lock();
            if ptr.seg_id == w.seg_id && ptr.offset >= w.flushed_offset {
                let rel = (ptr.offset - w.flushed_offset) as usize;
                let end = rel + frame_len;
                if end <= w.buf.len() {
                    let data = verify_and_extract_frame(&w.buf[rel..end], ptr, crypto)?;
                    if populate_cache {
                        self.cache.lock().insert(ptr, data.clone());
                    }
                    return Ok(data);
                }
            }
        }

        // 2. Check in-flight async flush buffers (causal order after `w.buf`).
        {
            let inf = self.inflight.lock();
            for pf in inf.iter() {
                if pf.seg_id == ptr.seg_id && ptr.offset >= pf.start_offset {
                    let rel = (ptr.offset - pf.start_offset) as usize;
                    let end = rel + frame_len;
                    if end <= pf.data.len() {
                        let data = verify_and_extract_frame(&pf.data[rel..end], ptr, crypto)?;
                        if populate_cache {
                            self.cache.lock().insert(ptr, data.clone());
                        }
                        return Ok(data);
                    }
                }
            }
        }

        // 3. Positional `pread` from disk segment + CRC32C verification.
        let data = self.read_from_disk_segment(ptr)?;
        if populate_cache {
            self.cache.lock().insert(ptr, data.clone());
        }
        Ok(data)
    }
}

impl ColdBackend for DiskColdLog {
    fn append(&self, payload: &[u8]) -> Result<ColdPtr> {
        if self.flusher_failed.load(Ordering::Acquire) {
            let reason = self
                .flusher_err
                .lock()
                .clone()
                .unwrap_or_else(|| "cold flusher failed".into());
            return Err(StorageError::Io(std::io::Error::other(format!(
                "cold log flusher poisoned: {reason}"
            ))));
        }
        let max_est_frame = COLD_HEADER_LEN
            + payload.len()
            + if self.cfg.encryption.is_some() {
                COLD_ENC_MAX_OVERHEAD
            } else {
                0
            };

        let mut w = self.writer.lock();
        let cur_off = w.logical_offset() as u64;
        if cur_off > 0 && cur_off + max_est_frame as u64 > self.cfg.segment_bytes as u64 {
            w.enqueue_buf(&self.inflight, &self.flush_tx);
            w.seg_id = w.seg_id.saturating_add(1);
            w.flushed_offset = 0;
        }

        let offset = w.logical_offset();
        let seg_id = w.seg_id;
        let hdr_pos = w.buf.len();
        w.buf.extend_from_slice(&[0u8; COLD_HEADER_LEN]);

        let encrypted = if let Some(ref enc) = self.cfg.encryption {
            let ctx = cold_aad_ctx(seg_id, offset);
            enc.seal_envelope_into(COLD_AAD_DOMAIN, &ctx, payload, &mut w.buf)?
                .is_some()
        } else {
            false
        };
        if !encrypted {
            w.buf.extend_from_slice(payload);
        }

        let stored_len = u32::try_from(w.buf.len() - hdr_pos - COLD_HEADER_LEN).map_err(|_| {
            w.buf.truncate(hdr_pos);
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cold record frame exceeds u32::MAX",
            ))
        })?;
        let magic = if encrypted {
            COLD_ENC_MAGIC
        } else {
            COLD_MAGIC
        };
        let crc =
            compute_cold_crc_for_magic(magic, stored_len, &w.buf[hdr_pos + COLD_HEADER_LEN..]);
        w.buf[hdr_pos..hdr_pos + 2].copy_from_slice(&magic);
        w.buf[hdr_pos + 2..hdr_pos + 6].copy_from_slice(&stored_len.to_le_bytes());
        w.buf[hdr_pos + 6..hdr_pos + 10].copy_from_slice(&crc.to_le_bytes());

        let actual_frame_len = COLD_HEADER_LEN + stored_len as usize;
        self.total_disk_bytes
            .fetch_add(actual_frame_len as u64, Ordering::Relaxed);

        if w.buf.len() >= WRITE_BUF_FLUSH_THRESHOLD {
            w.enqueue_buf(&self.inflight, &self.flush_tx);
        }

        Ok(ColdPtr {
            seg_id,
            offset,
            len: stored_len,
        })
    }

    fn read(&self, ptr: ColdPtr) -> Result<Bytes> {
        self.read_inner(ptr, true)
    }

    fn read_uncached(&self, ptr: ColdPtr) -> Result<Bytes> {
        self.read_inner(ptr, false)
    }

    fn clear_cache(&self) {
        self.cache.lock().clear();
    }

    fn sync(&self) -> Result<()> {
        // 1. Hand off any buffered tail (<5µs lock hold — NEVER hold `writer` across I/O!).
        {
            let mut w = self.writer.lock();
            w.enqueue_buf(&self.inflight, &self.flush_tx);
        }
        // 2. Wait for background flusher to finish writing all queued buffers to disk files.
        self.drain_flusher()?;

        // 3. Collect dirty segment paths with monotonic `write_gen` and sync lock-free!
        let dirty_paths: Vec<(u32, PathBuf, u64)> = {
            let segs = self.segments.read();
            segs.iter()
                .filter(|(_, seg)| seg.write_gen > seg.synced_gen)
                .map(|(&id, seg)| (id, seg.path.clone(), seg.write_gen))
                .collect()
        };

        let target_dir_gen = self.dir_write_gen.load(Ordering::Acquire);
        let dir_needs_sync = target_dir_gen > self.dir_synced_gen.load(Ordering::Acquire);
        let seg_count = dirty_paths.len();
        for (idx, (id, path, captured_gen)) in dirty_paths.into_iter().enumerate() {
            let is_final_barrier = !dir_needs_sync && (idx + 1 == seg_count);
            // On macOS APFS, `F_FULLFSYNC` issues a volume-wide NVMe FLUSH barrier; flushing
            // prefix segments with POSIX `fsync` and executing one final `F_FULLFSYNC` persists
            // every dirty segment to NAND while avoiding redundant back-to-back NVMe stalls.
            let mode = if cfg!(target_os = "macos")
                && self.cfg.sync_mode == SyncMode::Full
                && !is_final_barrier
            {
                SyncMode::Fsync
            } else {
                self.cfg.sync_mode
            };
            if mode == SyncMode::Full {
                if let Some(p) = self.cfg.pacer.as_deref() {
                    p.wait_for_background_sync_slot(Duration::from_millis(25));
                }
            }
            let f = match OpenOptions::new().read(true).write(true).open(&path) {
                Ok(f) => f,
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        && !self.segments.read().contains_key(&id) =>
                {
                    // Segment was legitimately reclaimed concurrently after capture.
                    continue;
                }
                Err(e) => return Err(StorageError::Io(e)),
            };
            sync_file(&f, mode)?;
            // Evict freshly synced clean cold-segment pages from Linux page cache.
            let _ = set_nocache(&f, true);
            if let Some(seg) = self.segments.write().get_mut(&id) {
                if captured_gen > seg.synced_gen {
                    seg.synced_gen = captured_gen;
                }
            }
        }
        if dir_needs_sync {
            if let Some(p) = self.cfg.pacer.as_deref() {
                p.wait_for_background_sync_slot(Duration::from_millis(25));
            }
            sync_dir(&self.cfg.dir, self.cfg.sync_mode)?;
            // Advance `dir_synced_gen` ONLY AFTER `sync_dir` succeeds!
            self.dir_synced_gen
                .fetch_max(target_dir_gen, Ordering::Release);
        }
        Ok(())
    }

    fn active_segment_id(&self) -> u32 {
        self.writer.lock().seg_id
    }

    fn reclaim_unreferenced(&self, referenced_segs: &FxHashSet<u32>) -> Result<u64> {
        let active_id = self.writer.lock().seg_id;
        self.reclaim_unreferenced_below(referenced_segs, active_id)
    }

    fn reclaim_unreferenced_below(
        &self,
        referenced_segs: &FxHashSet<u32>,
        max_seg_exclusive: u32,
    ) -> Result<u64> {
        // Drain any in-flight closed-segment writes before computing reclaimable segments
        // so GC never skips a recently rotated dead segment due to flusher scheduling lag.
        self.drain_flusher()?;
        let active_id = self.writer.lock().seg_id;
        let ceiling = max_seg_exclusive.min(active_id);
        let inflight_segs: FxHashSet<u32> =
            self.inflight.lock().iter().map(|pf| pf.seg_id).collect();
        let to_remove: Vec<(u32, PathBuf, u64)> = {
            let segs = self.segments.read();
            segs.iter()
                .filter(|(&id, _)| {
                    id < ceiling
                        && id != active_id
                        && !inflight_segs.contains(&id)
                        && !referenced_segs.contains(&id)
                })
                .map(|(&id, seg)| (id, seg.path.clone(), seg.size_bytes))
                .collect()
        };
        if to_remove.is_empty() {
            return Ok(0);
        }

        let mut freed = 0u64;
        {
            let mut segs = self.segments.write();
            let mut cache = self.cache.lock();
            for (id, path, sz) in &to_remove {
                segs.remove(id);
                cache.evict_segment(*id);
                if fs::remove_file(path).is_ok() {
                    freed += *sz;
                }
            }
        }
        let mut cur = self.total_disk_bytes.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(freed);
            match self.total_disk_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        Ok(freed)
    }

    fn begin_defrag_session(&self) -> Result<u32> {
        let start_seg = {
            let mut w = self.writer.lock();
            w.enqueue_buf(&self.inflight, &self.flush_tx);
            w.seg_id = w.seg_id.saturating_add(1);
            w.flushed_offset = 0;
            w.seg_id
        };
        self.drain_flusher()?;
        Ok(start_seg)
    }

    fn abort_defrag_session(&self, start_seg_id: u32) {
        let new_active = {
            let mut w = self.writer.lock();
            w.buf.clear();
            let nid = w.seg_id.max(start_seg_id).saturating_add(1);
            w.seg_id = nid;
            w.flushed_offset = 0;
            nid
        };
        let (ack_tx, ack_rx) = crossbeam_channel::bounded(1);
        if self
            .flush_tx
            .send(FlushCmd::AbortFrom {
                start_seg_id,
                new_active_seg_id: new_active,
                ack: ack_tx,
            })
            .is_ok()
        {
            let _ = ack_rx.recv();
        }
        self.cache.lock().clear();
    }

    fn defragment_rewrite(&self, live_ptrs: &[ColdPtr]) -> Result<FxHashMap<ColdPtr, ColdPtr>> {
        let start_seg = self.begin_defrag_session()?;

        let res = (|| -> Result<FxHashMap<ColdPtr, ColdPtr>> {
            let mut remap: FxHashMap<ColdPtr, ColdPtr> =
                FxHashMap::with_capacity_and_hasher(live_ptrs.len(), Default::default());
            for &ptr in live_ptrs {
                if remap.contains_key(&ptr) {
                    continue;
                }
                let payload = self.read_uncached(ptr)?;
                let new_ptr = self.append(&payload)?;
                remap.insert(ptr, new_ptr);
            }
            self.sync()?;
            self.clear_cache();
            Ok(remap)
        })();
        if res.is_err() {
            self.abort_defrag_session(start_seg);
        }
        res
    }

    fn disk_bytes(&self) -> u64 {
        self.total_disk_bytes.load(Ordering::Relaxed)
    }

    fn clear(&self) -> Result<()> {
        let next_id = {
            let mut w = self.writer.lock();
            w.buf.clear();
            let nid = w.seg_id.saturating_add(1).max(1);
            w.seg_id = nid;
            w.flushed_offset = 0;
            nid
        };
        let (ack_tx, ack_rx) = crossbeam_channel::bounded(1);
        self.flush_tx
            .send(FlushCmd::Reset {
                new_seg_id: next_id,
                ack: ack_tx,
            })
            .map_err(|_| {
                StorageError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "cold flusher exited during clear",
                ))
            })?;
        ack_rx.recv().map_err(|_| {
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "cold flusher reset canceled",
            ))
        })??;
        self.cache.lock().clear();
        Ok(())
    }

    fn cache_bytes(&self) -> usize {
        self.cache.lock().cur_bytes
    }
}

/// Deterministic in-memory segmented cold store for unit tests and `kvox-sim` DST.
///
/// Mirrors [`DiskColdLog`]'s exact CRC32C framing, segment rotation, reclamation,
/// defragmentation, and optional unsynced-data crash loss simulation!
pub struct MemColdLog {
    segment_bytes: u32,
    encryption: Option<Arc<EncryptionProvider>>,
    inner: RwLock<MemColdInner>,
}

struct MemColdInner {
    active_seg: u32,
    segments: BTreeMap<u32, Vec<u8>>,
    /// Durable snapshot of segments as of the last `sync()` call (for DST crash simulation).
    synced_segments: BTreeMap<u32, Vec<u8>>,
    synced_active_seg: u32,
}

impl Default for MemColdLog {
    fn default() -> Self {
        Self::new(DEFAULT_COLD_SEGMENT_BYTES)
    }
}

impl MemColdLog {
    pub fn new(segment_bytes: u32) -> Self {
        Self::with_encryption(segment_bytes, None)
    }

    pub fn with_encryption(
        segment_bytes: u32,
        encryption: Option<Arc<EncryptionProvider>>,
    ) -> Self {
        let mut segments = BTreeMap::new();
        segments.insert(1, Vec::new());
        Self {
            segment_bytes: segment_bytes.max(1024),
            encryption,
            inner: RwLock::new(MemColdInner {
                active_seg: 1,
                synced_segments: segments.clone(),
                segments,
                synced_active_seg: 1,
            }),
        }
    }

    /// Returns a cloned copy of all currently stored raw segment bytes (for binary plaintext scans in DST).
    pub fn snapshot_raw_segments(&self) -> Vec<(u32, Vec<u8>)> {
        self.inner
            .read()
            .segments
            .iter()
            .map(|(&id, v)| (id, v.clone()))
            .collect()
    }

    /// Flips 1 bit inside the first non-empty synced segment (for DST ciphertext tamper tests).
    pub fn flip_bit_for_test(&self, seg_id: u32, byte_offset: usize, mask: u8) -> bool {
        let mut g = self.inner.write();
        let mut flipped = false;
        if let Some(buf) = g.segments.get_mut(&seg_id) {
            if let Some(b) = buf.get_mut(byte_offset) {
                *b ^= mask;
                flipped = true;
            }
        }
        if let Some(buf) = g.synced_segments.get_mut(&seg_id) {
            if let Some(b) = buf.get_mut(byte_offset) {
                *b ^= mask;
            }
        }
        flipped
    }

    /// Simulates a sudden power-loss crash: discards all writes appended since the last `sync()`.
    pub fn simulate_crash_discard_unsynced(&self) {
        let mut g = self.inner.write();
        g.segments = g.synced_segments.clone();
        g.active_seg = g.synced_active_seg;
    }

    pub fn segment_count(&self) -> usize {
        self.inner.read().segments.len()
    }
}

impl ColdBackend for MemColdLog {
    fn append(&self, payload: &[u8]) -> Result<ColdPtr> {
        let max_est_frame = COLD_HEADER_LEN
            + payload.len()
            + if self.encryption.is_some() {
                COLD_ENC_MAX_OVERHEAD
            } else {
                0
            };
        let mut g = self.inner.write();

        let cur_len = g.segments.get(&g.active_seg).map_or(0, Vec::len);
        if cur_len > 0 && cur_len + max_est_frame > self.segment_bytes as usize {
            let next_seg = g.active_seg.saturating_add(1);
            g.active_seg = next_seg;
            g.segments.insert(next_seg, Vec::new());
        }

        let seg_id = g.active_seg;
        let seg = g.segments.entry(seg_id).or_default();
        let offset = seg.len() as u32;
        let hdr_pos = seg.len();
        seg.extend_from_slice(&[0u8; COLD_HEADER_LEN]);

        let encrypted = if let Some(ref enc) = self.encryption {
            let ctx = cold_aad_ctx(seg_id, offset);
            enc.seal_envelope_into(COLD_AAD_DOMAIN, &ctx, payload, seg)?
                .is_some()
        } else {
            false
        };
        if !encrypted {
            seg.extend_from_slice(payload);
        }

        let stored_len = (seg.len() - hdr_pos - COLD_HEADER_LEN) as u32;
        let magic = if encrypted {
            COLD_ENC_MAGIC
        } else {
            COLD_MAGIC
        };
        let crc = compute_cold_crc_for_magic(magic, stored_len, &seg[hdr_pos + COLD_HEADER_LEN..]);
        seg[hdr_pos..hdr_pos + 2].copy_from_slice(&magic);
        seg[hdr_pos + 2..hdr_pos + 6].copy_from_slice(&stored_len.to_le_bytes());
        seg[hdr_pos + 6..hdr_pos + 10].copy_from_slice(&crc.to_le_bytes());

        Ok(ColdPtr {
            seg_id,
            offset,
            len: stored_len,
        })
    }

    fn read(&self, ptr: ColdPtr) -> Result<Bytes> {
        let g = self.inner.read();
        let Some(seg) = g.segments.get(&ptr.seg_id) else {
            return Err(StorageError::Corruption {
                offset: ptr.offset as u64,
                reason: format!("mem cold segment {} missing", ptr.seg_id),
            });
        };
        let start = ptr.offset as usize;
        let end = start + COLD_HEADER_LEN + ptr.len as usize;
        if end > seg.len() {
            return Err(StorageError::Corruption {
                offset: ptr.offset as u64,
                reason: "mem cold record out of bounds".into(),
            });
        }
        verify_and_extract_frame(&seg[start..end], ptr, self.encryption.as_deref())
    }

    fn sync(&self) -> Result<()> {
        let mut g = self.inner.write();
        g.synced_segments = g.segments.clone();
        g.synced_active_seg = g.active_seg;
        Ok(())
    }

    fn active_segment_id(&self) -> u32 {
        self.inner.read().active_seg
    }

    fn reclaim_unreferenced(&self, referenced_segs: &FxHashSet<u32>) -> Result<u64> {
        let active = self.inner.read().active_seg;
        self.reclaim_unreferenced_below(referenced_segs, active)
    }

    fn reclaim_unreferenced_below(
        &self,
        referenced_segs: &FxHashSet<u32>,
        max_seg_exclusive: u32,
    ) -> Result<u64> {
        let mut g = self.inner.write();
        let active = g.active_seg;
        let ceiling = max_seg_exclusive.min(active);
        let mut freed = 0u64;
        g.segments.retain(|&id, buf| {
            if id < ceiling && id != active && !referenced_segs.contains(&id) {
                freed += buf.len() as u64;
                false
            } else {
                true
            }
        });
        let synced_active = g.synced_active_seg;
        let MemColdInner {
            ref segments,
            ref mut synced_segments,
            ..
        } = *g;
        synced_segments.retain(|&id, _| id == synced_active || segments.contains_key(&id));
        Ok(freed)
    }

    fn begin_defrag_session(&self) -> Result<u32> {
        let mut g = self.inner.write();
        let next = g.active_seg.saturating_add(1);
        g.active_seg = next;
        g.segments.insert(next, Vec::new());
        Ok(next)
    }

    fn abort_defrag_session(&self, start_seg_id: u32) {
        let mut g = self.inner.write();
        let next = g.active_seg.max(start_seg_id).saturating_add(1);
        g.segments.retain(|&id, _| id < start_seg_id);
        g.segments.insert(next, Vec::new());
        g.active_seg = next;
    }

    fn defragment_rewrite(&self, live_ptrs: &[ColdPtr]) -> Result<FxHashMap<ColdPtr, ColdPtr>> {
        let start_seg = self.begin_defrag_session()?;
        let res = (|| -> Result<FxHashMap<ColdPtr, ColdPtr>> {
            let mut remap: FxHashMap<ColdPtr, ColdPtr> =
                FxHashMap::with_capacity_and_hasher(live_ptrs.len(), Default::default());
            for &ptr in live_ptrs {
                if remap.contains_key(&ptr) {
                    continue;
                }
                let data = self.read(ptr)?;
                let new_ptr = self.append(&data)?;
                remap.insert(ptr, new_ptr);
            }
            self.sync()?;
            Ok(remap)
        })();
        if res.is_err() {
            self.abort_defrag_session(start_seg);
        }
        res
    }

    fn disk_bytes(&self) -> u64 {
        self.inner
            .read()
            .segments
            .values()
            .map(|v| v.len() as u64)
            .sum()
    }

    fn clear(&self) -> Result<()> {
        let mut g = self.inner.write();
        let next = g.active_seg.saturating_add(1).max(1);
        g.segments.clear();
        g.segments.insert(next, Vec::new());
        g.active_seg = next;
        g.synced_segments = g.segments.clone();
        g.synced_active_seg = next;
        Ok(())
    }
}

#[inline]
fn cold_aad_ctx(seg_id: u32, offset: u32) -> [u8; 8] {
    let mut ctx = [0u8; 8];
    ctx[0..4].copy_from_slice(&seg_id.to_le_bytes());
    ctx[4..8].copy_from_slice(&offset.to_le_bytes());
    ctx
}

#[inline]
fn compute_cold_crc_for_magic(magic: [u8; 2], payload_len: u32, payload: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    if magic == COLD_ENC_MAGIC {
        h.update(&magic);
    }
    h.update(&payload_len.to_le_bytes());
    h.update(payload);
    h.finalize()
}

fn verify_and_extract_frame(
    frame: &[u8],
    ptr: ColdPtr,
    crypto: Option<&EncryptionProvider>,
) -> Result<Bytes> {
    if frame.len() != COLD_HEADER_LEN + ptr.len as usize {
        return Err(StorageError::Corruption {
            offset: ptr.offset as u64,
            reason: "cold record frame length mismatch".into(),
        });
    }
    let magic = [frame[0], frame[1]];
    if magic != COLD_MAGIC && magic != COLD_ENC_MAGIC {
        return Err(StorageError::Corruption {
            offset: ptr.offset as u64,
            reason: "cold record bad magic".into(),
        });
    }
    let stored_len = u32::from_le_bytes([frame[2], frame[3], frame[4], frame[5]]);
    let stored_crc = u32::from_le_bytes([frame[6], frame[7], frame[8], frame[9]]);
    if stored_len != ptr.len {
        return Err(StorageError::Corruption {
            offset: ptr.offset as u64,
            reason: format!(
                "cold record len mismatch: expected {}, got {stored_len}",
                ptr.len
            ),
        });
    }
    let payload = &frame[COLD_HEADER_LEN..];
    let computed = compute_cold_crc_for_magic(magic, stored_len, payload);
    if computed != stored_crc {
        return Err(StorageError::Corruption {
            offset: ptr.offset as u64,
            reason: "cold record crc32c mismatch".into(),
        });
    }
    if magic == COLD_ENC_MAGIC {
        let Some(provider) = crypto else {
            let kid = peek_envelope_key_id(payload).unwrap_or("<corrupt>");
            return Err(StorageError::Encryption(format!(
                "encrypted cold record (key_id='{kid}') at seg={} offset={} requires --encryption-config",
                ptr.seg_id, ptr.offset
            )));
        };
        let ctx = cold_aad_ctx(ptr.seg_id, ptr.offset);
        let (_kid, plain) = provider.open_envelope(COLD_AAD_DOMAIN, &ctx, payload)?;
        Ok(Bytes::from(plain))
    } else {
        if let Some(provider) = crypto {
            if !provider.allows_plaintext() {
                return Err(StorageError::Encryption(format!(
                    "unencrypted cold record at seg={} offset={} rejected because encryption config has no 'identity' provider",
                    ptr.seg_id, ptr.offset
                )));
            }
        }
        Ok(Bytes::copy_from_slice(payload))
    }
}

#[cfg(unix)]
fn read_exact_at_compat(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(not(unix))]
fn read_exact_at_compat(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    let mut f = file.try_clone()?;
    f.seek(SeekFrom::Start(offset))?;
    f.read_exact(buf)
}

pub fn cold_seg_path(dir: &Path, seg_id: u32) -> PathBuf {
    dir.join(format!("cold-{seg_id:010}.vlog"))
}

pub fn list_cold_segment_ids(dir: &Path) -> Result<Vec<u32>> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if let Some(stem) = s
            .strip_prefix("cold-")
            .and_then(|r| r.strip_suffix(".vlog"))
        {
            if let Ok(id) = stem.parse::<u32>() {
                ids.push(id);
            }
        }
    }
    Ok(ids)
}

fn create_cold_segment(dir: &Path, seg_id: u32) -> Result<(File, DiskSegment)> {
    let path = cold_seg_path(dir, seg_id);
    let f = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(&path)?;
    let _ = set_nocache(&f, true);
    let reader = Arc::new(File::open(&path)?);
    let seg = DiskSegment {
        path,
        reader,
        size_bytes: 0,
        write_gen: 1,
        synced_gen: 0,
    };
    Ok((f, seg))
}

/// Verifies EVERY frame's magic, length, CRC32C, and (when encrypted) AES-256-GCM AEAD tag
/// in a closed cold segment on startup. Any mismatch refuses startup immediately fail-closed.
fn validate_closed_segment(
    path: &Path,
    seg_id: u32,
    crypto: Option<&EncryptionProvider>,
) -> Result<u64> {
    let mut raw = Vec::new();
    {
        let mut f = File::open(path)?;
        f.read_to_end(&mut raw)?;
    }
    let mut pos = 0usize;
    while pos < raw.len() {
        if pos + COLD_HEADER_LEN > raw.len() {
            return Err(StorageError::Corruption {
                offset: pos as u64,
                reason: format!(
                    "truncated frame header in closed cold segment {}",
                    path.display()
                ),
            });
        }
        let magic = [raw[pos], raw[pos + 1]];
        if magic != COLD_MAGIC && magic != COLD_ENC_MAGIC {
            return Err(StorageError::Corruption {
                offset: pos as u64,
                reason: format!(
                    "bad cold frame magic (bit-rot) in closed segment {}",
                    path.display()
                ),
            });
        }
        let len = u32::from_le_bytes([raw[pos + 2], raw[pos + 3], raw[pos + 4], raw[pos + 5]]);
        let crc = u32::from_le_bytes([raw[pos + 6], raw[pos + 7], raw[pos + 8], raw[pos + 9]]);
        let end = pos
            .checked_add(COLD_HEADER_LEN)
            .and_then(|v| v.checked_add(len as usize))
            .ok_or_else(|| StorageError::Corruption {
                offset: pos as u64,
                reason: "cold frame length overflow".into(),
            })?;
        if end > raw.len() {
            return Err(StorageError::Corruption {
                offset: pos as u64,
                reason: format!(
                    "truncated frame body in closed cold segment {}",
                    path.display()
                ),
            });
        }
        let payload = &raw[pos + COLD_HEADER_LEN..end];
        if compute_cold_crc_for_magic(magic, len, payload) != crc {
            return Err(StorageError::Corruption {
                offset: pos as u64,
                reason: format!(
                    "CRC32C bit-rot detected in closed cold segment {}",
                    path.display()
                ),
            });
        }
        validate_cold_frame_crypto(magic, seg_id, pos as u32, payload, crypto)?;
        pos = end;
    }
    Ok(raw.len() as u64)
}

fn validate_cold_frame_crypto(
    magic: [u8; 2],
    seg_id: u32,
    offset: u32,
    payload: &[u8],
    crypto: Option<&EncryptionProvider>,
) -> Result<()> {
    if magic == COLD_ENC_MAGIC {
        let Some(provider) = crypto else {
            let kid = peek_envelope_key_id(payload).unwrap_or("<corrupt>");
            return Err(StorageError::Encryption(format!(
                "encrypted cold record (key_id='{kid}') in seg={seg_id} offset={offset} requires --encryption-config"
            )));
        };
        let ctx = cold_aad_ctx(seg_id, offset);
        let _ = provider.open_envelope(COLD_AAD_DOMAIN, &ctx, payload)?;
    } else if let Some(provider) = crypto {
        if !provider.allows_plaintext() {
            return Err(StorageError::Encryption(format!(
                "unencrypted cold record in seg={seg_id} offset={offset} rejected because encryption config has no 'identity' provider"
            )));
        }
    }
    Ok(())
}

/// Scans the tail (or unreferenced post-snapshot) segment on startup:
/// - Rejects mid-segment bit-rot (non-zero bytes after bad magic or bad CRC before EOF).
/// - When `is_referenced` is `true`, ALSO rejects bad CRC on the final complete frame so bit-rot
///   in a snapshot-pinned frame on the active segment still fails closed!
/// - Verifies AEAD tags & key availability on all complete encrypted frames.
/// - Cleanly truncates a genuine partial/torn uncommitted tail frame or an all-zero unwritten
///   extent left at EOF after an interrupted write / power loss.
fn validate_and_truncate_tail(
    path: &Path,
    seg_id: u32,
    sync_mode: SyncMode,
    is_referenced: bool,
    crypto: Option<&EncryptionProvider>,
) -> Result<u64> {
    let mut raw = Vec::new();
    {
        let mut f = File::open(path)?;
        f.read_to_end(&mut raw)?;
    }
    let mut pos = 0usize;
    while pos + COLD_HEADER_LEN <= raw.len() {
        let magic = [raw[pos], raw[pos + 1]];
        if magic != COLD_MAGIC && magic != COLD_ENC_MAGIC {
            // An all-zero suffix at EOF can occur when an unbuffered (`F_NOCACHE`) append extends
            // EOF right before process termination / power loss. Any non-zero byte past bad magic
            // indicates mid-segment corruption and MUST refuse startup!
            if raw[pos..].iter().all(|&b| b == 0) {
                break;
            }
            if pos + COLD_HEADER_LEN < raw.len() {
                return Err(StorageError::Corruption {
                    offset: pos as u64,
                    reason: format!(
                        "bad cold frame magic (bit-rot) in tail segment {}",
                        path.display()
                    ),
                });
            }
            break;
        }
        let len = u32::from_le_bytes([raw[pos + 2], raw[pos + 3], raw[pos + 4], raw[pos + 5]]);
        let crc = u32::from_le_bytes([raw[pos + 6], raw[pos + 7], raw[pos + 8], raw[pos + 9]]);
        let Some(end) = pos
            .checked_add(COLD_HEADER_LEN)
            .and_then(|v| v.checked_add(len as usize))
        else {
            break;
        };
        if end > raw.len() {
            break;
        }
        let payload = &raw[pos + COLD_HEADER_LEN..end];
        if compute_cold_crc_for_magic(magic, len, payload) != crc {
            if end < raw.len() || is_referenced {
                return Err(StorageError::Corruption {
                    offset: pos as u64,
                    reason: format!("CRC32C bit-rot detected mid-segment in {}", path.display()),
                });
            }
            break;
        }
        validate_cold_frame_crypto(magic, seg_id, pos as u32, payload, crypto)?;
        pos = end;
    }
    if pos < raw.len() {
        let f = OpenOptions::new().write(true).open(path)?;
        f.set_len(pos as u64)?;
        sync_file(&f, sync_mode)?;
    }
    Ok(pos as u64)
}

/// Summary produced by offline read-only cold segment inspection (`kvoxutl inspect`/`verify`).
#[derive(Debug, Clone, Default)]
pub struct ColdSegmentInspection {
    pub seg_id: u32,
    pub size_bytes: u64,
    pub total_records: u64,
    pub plaintext_records: u64,
    pub encrypted_records: u64,
    pub key_id_counts: BTreeMap<String, u64>,
}

/// Read-only inspection and integrity verification of a single `.vlog` segment file.
/// When `verify_aead` is `true`, also authenticates every encrypted frame using `crypto`.
pub fn inspect_cold_segment(
    path: &Path,
    seg_id: u32,
    crypto: Option<&EncryptionProvider>,
    verify_aead: bool,
) -> Result<ColdSegmentInspection> {
    let mut raw = Vec::new();
    {
        let mut f = File::open(path)?;
        f.read_to_end(&mut raw)?;
    }
    let mut report = ColdSegmentInspection {
        seg_id,
        size_bytes: raw.len() as u64,
        ..ColdSegmentInspection::default()
    };
    let mut pos = 0usize;
    while pos < raw.len() {
        if raw[pos..].iter().all(|&b| b == 0) {
            break;
        }
        if pos + COLD_HEADER_LEN > raw.len() {
            return Err(StorageError::Corruption {
                offset: pos as u64,
                reason: format!("truncated cold header in {}", path.display()),
            });
        }
        let magic = [raw[pos], raw[pos + 1]];
        if magic != COLD_MAGIC && magic != COLD_ENC_MAGIC {
            return Err(StorageError::Corruption {
                offset: pos as u64,
                reason: format!("bad cold magic in {}", path.display()),
            });
        }
        let len = u32::from_le_bytes([raw[pos + 2], raw[pos + 3], raw[pos + 4], raw[pos + 5]]);
        let crc = u32::from_le_bytes([raw[pos + 6], raw[pos + 7], raw[pos + 8], raw[pos + 9]]);
        let end = pos
            .checked_add(COLD_HEADER_LEN)
            .and_then(|v| v.checked_add(len as usize))
            .ok_or_else(|| StorageError::Corruption {
                offset: pos as u64,
                reason: "cold frame length overflow".into(),
            })?;
        if end > raw.len() {
            return Err(StorageError::Corruption {
                offset: pos as u64,
                reason: format!("truncated cold body in {}", path.display()),
            });
        }
        let payload = &raw[pos + COLD_HEADER_LEN..end];
        if compute_cold_crc_for_magic(magic, len, payload) != crc {
            return Err(StorageError::Corruption {
                offset: pos as u64,
                reason: format!("CRC32C mismatch in {}", path.display()),
            });
        }
        report.total_records += 1;
        if magic == COLD_ENC_MAGIC {
            report.encrypted_records += 1;
            let kid = peek_envelope_key_id(payload)?.to_string();
            *report.key_id_counts.entry(kid).or_insert(0) += 1;
            if verify_aead {
                validate_cold_frame_crypto(magic, seg_id, pos as u32, payload, crypto)?;
            }
        } else {
            report.plaintext_records += 1;
            if verify_aead {
                validate_cold_frame_crypto(magic, seg_id, pos as u32, payload, crypto)?;
            }
        }
        pos = end;
    }
    Ok(report)
}

/// Strictly read-only helper reading and CRC32C/AEAD-verifying a single ColdLog record from `path`
/// without opening the segment for writing or mutating any file metadata.
pub fn read_cold_record_readonly(
    path: &Path,
    ptr: ColdPtr,
    crypto: Option<&EncryptionProvider>,
) -> Result<Bytes> {
    let f = File::open(path)?;
    let frame_len = COLD_HEADER_LEN
        .checked_add(ptr.len as usize)
        .ok_or_else(|| StorageError::Corruption {
            offset: ptr.offset as u64,
            reason: "cold frame length overflow".into(),
        })?;
    let mut raw = vec![0u8; frame_len];
    read_exact_at_compat(&f, &mut raw, ptr.offset as u64)?;
    verify_and_extract_frame(&raw, ptr, crypto)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_disk_cold_log_roundtrip_gc_defrag_and_torn_tail() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = ColdLogConfig::new(dir.path(), SyncMode::Fsync);
        cfg.segment_bytes = 2048;
        cfg.cache_bytes = 1024;

        let log = DiskColdLog::open(cfg.clone()).expect("open");
        let mut ptrs = Vec::new();
        for i in 0..40u32 {
            let payload = format!("cold-payload-{i:04}-{}", "x".repeat(120));
            let ptr = log.append(payload.as_bytes()).expect("append");
            ptrs.push((ptr, payload));
        }

        // Verify reads (including both active buffer and disk segments + bounded cache).
        for (ptr, expected) in &ptrs {
            let got = log.read(*ptr).expect("read");
            assert_eq!(got.as_ref(), expected.as_bytes());
        }
        assert!(log.cache_bytes() <= cfg.cache_bytes);

        // Keep only the last 5 pointers live -> reclaim unreferenced segments.
        let mut ref_segs = FxHashSet::default();
        for (ptr, _) in ptrs.iter().rev().take(5) {
            ref_segs.insert(ptr.seg_id);
        }
        let bytes_before = log.disk_bytes();
        let freed = log.reclaim_unreferenced(&ref_segs).expect("reclaim");
        assert!(freed > 0);
        assert!(log.disk_bytes() < bytes_before);

        // Defragment surviving 5 pointers -> remaps to fresh compact segment.
        let live: Vec<ColdPtr> = ptrs.iter().rev().take(5).map(|(p, _)| *p).collect();
        let remap = log.defragment(&live).expect("defrag");
        for (old_p, expected) in ptrs.iter().rev().take(5) {
            let new_p = remap[old_p];
            assert_eq!(
                log.read(new_p).expect("read new").as_ref(),
                expected.as_bytes()
            );
        }
        log.sync().expect("sync");

        // Append torn garbage bytes to latest segment and verify clean recovery on reopen.
        let last_seg = *log.segments.read().keys().next_back().expect("seg");
        drop(log);
        let tail_path = cold_seg_path(dir.path(), last_seg);
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&tail_path)
                .expect("open");
            f.write_all(b"CL\xff\x00\x00\x00bad")
                .expect("write garbage");
        }
        let reopened = DiskColdLog::open(cfg).expect("reopen");
        for (old_p, expected) in ptrs.iter().rev().take(5) {
            let new_p = remap[old_p];
            assert_eq!(
                reopened.read(new_p).expect("read after reopen").as_ref(),
                expected.as_bytes()
            );
        }
    }

    #[test]
    fn test_mem_cold_log_crash_and_defrag() {
        let log = MemColdLog::new(1024);
        let p1 = log.append(b"durable-1").expect("p1");
        log.sync().expect("sync");
        let p2 = log.append(b"unsynced-2").expect("p2");
        assert_eq!(log.read(p2).expect("read p2").as_ref(), b"unsynced-2");

        log.simulate_crash_discard_unsynced();
        assert_eq!(log.read(p1).expect("read p1").as_ref(), b"durable-1");
        assert!(log.read(p2).is_err());

        let remap = log.defragment(&[p1]).expect("defrag");
        assert_eq!(
            log.read(remap[&p1]).expect("after defrag").as_ref(),
            b"durable-1"
        );
    }

    #[test]
    fn test_disk_cold_log_bitrot_refuses_startup() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = ColdLogConfig::new(dir.path(), SyncMode::Fsync);
        cfg.segment_bytes = 256;

        {
            let log = DiskColdLog::open(cfg.clone()).expect("open");
            for i in 0..8u32 {
                let payload = format!("cold-item-{i:02}-{}", "Z".repeat(80));
                log.append(payload.as_bytes()).expect("append");
            }
            log.sync().expect("sync");
        }

        // Flip a single bit inside the first closed cold segment.
        let seg1 = cold_seg_path(dir.path(), 1);
        let mut raw = fs::read(&seg1).expect("read seg1");
        raw[15] ^= 0x08;
        fs::write(&seg1, raw).expect("write bitrot");

        let res = DiskColdLog::open(cfg);
        assert!(
            matches!(res, Err(StorageError::Corruption { .. })),
            "bit-rot in closed cold segment must refuse startup"
        );
    }

    #[test]
    fn test_p0_cold_log_unreferenced_segment_torn_tail_recovers_while_referenced_bitrot_refuses() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = ColdLogConfig::new(dir.path(), SyncMode::Fsync);
        cfg.segment_bytes = 256;

        let p1;
        {
            let log = DiskColdLog::open(cfg.clone()).expect("open");
            p1 = log
                .append(b"referenced-seg1-value-payload-1234567890")
                .expect("p1");
            for i in 0..10u32 {
                let payload = format!("unreferenced-seg-{i:02}-{}", "Y".repeat(120));
                log.append(payload.as_bytes()).expect("append");
            }
            log.sync().expect("sync");
        }

        let mut segs = list_cold_segment_ids(dir.path()).expect("list");
        segs.sort_unstable();
        assert!(
            segs.len() >= 3,
            "expected at least 3 segments, got {segs:?}"
        );
        let middle_seg = segs[1];

        // Append torn tail to non-last unreferenced `middle_seg` (simulates crash before snapshot).
        let mid_path = cold_seg_path(dir.path(), middle_seg);
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&mid_path)
                .expect("open mid");
            f.write_all(b"CL\x50\x00\x00\x00trunc").expect("torn tail");
        }

        let mut referenced = FxHashSet::default();
        referenced.insert(p1.seg_id);

        // With snapshot-referenced set = {p1.seg_id}, torn unreferenced middle segment MUST recover!
        let log = DiskColdLog::open_with_referenced_segs(cfg.clone(), Some(&referenced))
            .expect("unreferenced segment torn tail must not brick recovery");
        assert_eq!(
            log.read(p1).expect("read p1").as_ref(),
            b"referenced-seg1-value-payload-1234567890"
        );
        drop(log);

        // Now flip a bit inside REFERENCED segment 1 -> MUST refuse startup with Corruption!
        let seg1_path = cold_seg_path(dir.path(), p1.seg_id);
        let mut raw = fs::read(&seg1_path).expect("read seg1");
        raw[12] ^= 0x10;
        fs::write(&seg1_path, raw).expect("corrupt seg1");
        let err = DiskColdLog::open_with_referenced_segs(cfg, Some(&referenced));
        assert!(
            matches!(err, Err(StorageError::Corruption { .. })),
            "bit-rot in snapshot-referenced cold segment MUST refuse startup"
        );
    }

    #[test]
    fn test_p0_cold_log_referenced_active_tail_zero_tail_recovers_while_bitrot_refuses() {
        let dir = tempdir().expect("tempdir");
        let cfg = ColdLogConfig::new(dir.path(), SyncMode::Fsync);

        let p1;
        {
            let log = DiskColdLog::open(cfg.clone()).expect("open");
            p1 = log
                .append(b"snapshot-referenced-active-tail-payload-xyz")
                .expect("p1");
            log.sync().expect("sync");
        }

        // Simulate interrupted unbuffered append leaving an all-zero tail at EOF of the active
        // (only) segment which is ALSO referenced by the latest snapshot.
        let seg1_path = cold_seg_path(dir.path(), p1.seg_id);
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&seg1_path)
                .expect("open seg1");
            f.write_all(&vec![0u8; 5115]).expect("zero tail");
        }
        let mut referenced = FxHashSet::default();
        referenced.insert(p1.seg_id);

        let log = DiskColdLog::open_with_referenced_segs(cfg.clone(), Some(&referenced))
            .expect("zero-filled uncommitted tail on referenced active segment must recover");
        assert_eq!(
            log.read(p1).expect("read p1").as_ref(),
            b"snapshot-referenced-active-tail-payload-xyz"
        );
        drop(log);

        // Now flip a bit inside the complete snapshot-referenced frame -> MUST refuse startup!
        let mut raw = fs::read(&seg1_path).expect("read seg1");
        raw[14] ^= 0x20;
        fs::write(&seg1_path, raw).expect("corrupt seg1");
        let err = DiskColdLog::open_with_referenced_segs(cfg, Some(&referenced));
        assert!(
            matches!(err, Err(StorageError::Corruption { .. })),
            "bit-rot in complete frame of referenced active segment MUST refuse startup"
        );
    }

    #[test]
    fn test_p0_cold_log_reclaim_below_prevents_toctou_deletion() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = ColdLogConfig::new(dir.path(), SyncMode::Fsync);
        cfg.segment_bytes = 256;
        let log = DiskColdLog::open(cfg).expect("open");

        let p1 = log.append(&[b'a'; 200]).expect("p1");
        let p2 = log.append(&[b'b'; 200]).expect("p2");
        let ceiling = log.active_segment_id(); // seg 2
                                               // Concurrently seal seg 2 by rotating to seg 3!
        let p3 = log.append(&[b'c'; 200]).expect("p3");
        assert!(p3.seg_id > p2.seg_id);

        // Reclaim below `ceiling` with empty referenced set: seg 1 may be deleted, seg 2 MUST NOT!
        let empty = FxHashSet::default();
        let _ = log
            .reclaim_unreferenced_below(&empty, ceiling)
            .expect("reclaim");
        assert!(
            log.read(p1).is_err(),
            "seg 1 (< ceiling) should be reclaimed"
        );
        assert_eq!(
            log.read(p2)
                .expect("seg 2 (>= ceiling) MUST survive TOCTOU GC")
                .len(),
            200
        );
        assert_eq!(log.read(p3).expect("seg 3 alive").len(), 200);
    }

    #[test]
    fn test_encrypted_cold_log_zero_plaintext_defrag_rotation_and_tamper_rejection() {
        use crate::crypto::{EncryptionConfig, EncryptionKeySpec, EncryptionProvider};

        let dir = tempdir().expect("tempdir");
        let k1 = EncryptionKeySpec {
            name: "cold-key-1".into(),
            secret: [0x31u8; 32],
        };
        let k2 = EncryptionKeySpec {
            name: "cold-key-2".into(),
            secret: [0x42u8; 32],
        };
        let prov = EncryptionProvider::from_config(
            &EncryptionConfig::from_aesgcm_keys(vec![k1.clone()], false).expect("cfg1"),
        )
        .expect("prov");

        let secret_val = b"TOP_SECRET_COLD_VLOG_BLOB_ABCDEF0123456789";
        let mut cfg = ColdLogConfig::new(dir.path(), SyncMode::Fsync);
        cfg.segment_bytes = 512;
        cfg.encryption = Some(Arc::clone(&prov));

        let new_ptr;
        {
            let log = DiskColdLog::open(cfg.clone()).expect("open enc cold");
            let p1 = log.append(secret_val).expect("append secret");
            let p2 = log.append(&[b'Q'; 400]).expect("append pad");
            log.sync().expect("sync");

            // Scan ALL .vlog files -> 0 occurrences of plaintext secret!
            for seg_id in list_cold_segment_ids(dir.path()).expect("list") {
                let raw = fs::read(cold_seg_path(dir.path(), seg_id)).expect("read vlog");
                assert!(
                    !raw.windows(secret_val.len()).any(|w| w == secret_val),
                    "plaintext secret MUST NOT appear on disk in encrypted .vlog!"
                );
            }

            // Rotate key to [cold-key-2, cold-key-1], defragment live ptr `p1`, reclaim old segs!
            prov.update_config(
                &EncryptionConfig::from_aesgcm_keys(vec![k2.clone(), k1.clone()], false)
                    .expect("cfg12"),
            )
            .expect("update");
            let remap = log.defragment(&[p1]).expect("defrag under key-2");
            let _ = p2;
            new_ptr = remap[&p1];
            assert_eq!(
                log.read(new_ptr).expect("read remapped").as_ref(),
                secret_val
            );
            log.sync().expect("sync post-defrag");
        }

        // 1. Opening WITHOUT encryption config MUST fail closed!
        let plain_cfg = ColdLogConfig::new(dir.path(), SyncMode::Fsync);
        assert!(matches!(
            DiskColdLog::open(plain_cfg),
            Err(StorageError::Encryption(_))
        ));

        // 2. Opening with ONLY key-2 (old key-1 deleted!) MUST recover 100%!
        let mut k2_cfg = ColdLogConfig::new(dir.path(), SyncMode::Fsync);
        k2_cfg.encryption = Some(
            EncryptionProvider::from_config(
                &EncryptionConfig::from_aesgcm_keys(vec![k2], false).expect("k2"),
            )
            .expect("prov k2"),
        );
        {
            let log2 = DiskColdLog::open(k2_cfg.clone()).expect("reopen with k2 only");
            assert_eq!(
                log2.read(new_ptr).expect("read with k2 only").as_ref(),
                secret_val
            );
        }

        // 3. Flip 1 byte in ciphertext and recompute CRC -> AEAD MUST fail closed on open!
        let seg_path = cold_seg_path(dir.path(), new_ptr.seg_id);
        let mut raw = fs::read(&seg_path).expect("read seg");
        let pos = new_ptr.offset as usize;
        let len = u32::from_le_bytes([raw[pos + 2], raw[pos + 3], raw[pos + 4], raw[pos + 5]]);
        raw[pos + COLD_HEADER_LEN + len as usize - 1] ^= 0x04;
        let new_crc = compute_cold_crc_for_magic(
            COLD_ENC_MAGIC,
            len,
            &raw[pos + COLD_HEADER_LEN..pos + COLD_HEADER_LEN + len as usize],
        );
        raw[pos + 6..pos + 10].copy_from_slice(&new_crc.to_le_bytes());
        fs::write(&seg_path, &raw).expect("write tampered");

        let mut refs = FxHashSet::default();
        refs.insert(new_ptr.seg_id);
        assert!(
            matches!(
                DiskColdLog::open_with_referenced_segs(k2_cfg, Some(&refs)),
                Err(StorageError::Encryption(_))
            ),
            "1-byte ciphertext tamper with recomputed CRC MUST fail closed"
        );
    }
}
