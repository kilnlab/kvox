use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::io::{Cursor, Read, Write};
use std::ops::Bound;
use std::sync::atomic::{fence, AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use kvox_proto::mvccpb;
use kvox_storage::{ColdBackend, ColdPtr, MemColdLog};
use parking_lot::{Mutex, RwLock};
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};
use smallvec::SmallVec;

use crate::auth::{AuthIdentity, AuthPermission, AuthState, AUTH_SNAP_MAGIC};
use crate::command::{
    AlarmAction, AlarmMember, AlarmType, ApplyOutput, CommandResult, CompareCmd, CompareOp,
    CompareTargetValue, DeleteRangeCmd, DeleteRangeOutput, PutCmd, PutOutput, RangeCmd,
    RangeOutput, StateMachineCommand, TxnCmd, TxnOp, TxnOpResult, TxnOutput,
};
use crate::error::{MvccError, Result};
use crate::key_range::KeyRange;
use crate::paged::{
    read_paged_runs, remap_key_history_ptrs, write_paged_runs, MergedPagedIter, PagedIndex,
    PagedRun, DEFAULT_PAGED_BLOCK_TARGET_BYTES,
};

const NUM_SHARDS: usize = 64;
const SNAP_MAGIC_V1: [u8; 4] = *b"MVCC";
const SNAP_MAGIC_PORTABLE: [u8; 4] = *b"MVCP";
const SNAP_MAGIC_PORTABLE_STREAM: [u8; 4] = *b"MVCS";
const SNAP_MAGIC_LOCAL_FULL: [u8; 4] = *b"MVC2";
const SNAP_MAGIC_LOCAL_FULL_V3: [u8; 4] = *b"MVC3";
const SNAP_MAGIC_LOCAL_DELTA: [u8; 4] = *b"MVD2";
const MAX_TXN_OPS: usize = 128;
const MAX_LEASE_TTL: i64 = 9_000_000_000;
const SNAP_MICRO_BATCH_KEYS: usize = 256;

/// Pinned point-in-time MVCC snapshot handle captured synchronously on the Raft apply thread
/// at the exact instant `snap_idx = applied_index` is sampled, before any subsequent Raft
/// entries apply. Keeps `active_snapshots > 0` and pins `snapshot_pin_rev` via RAII `Drop`
/// so async streaming snapshots (`InstallSnapshot`, local `MVC3`, or delta) never drift ahead
/// of `snap_idx` or lose revisions to concurrent `Compact` / `PagedIndex` flushes.
pub struct SnapshotPointInTime {
    store: Arc<MvccStore>,
    snap_rev: i64,
    comp_rev: i64,
    logical_bytes: u64,
    paged_runs: Vec<PagedRun>,
    leases: Vec<(i64, i64, Vec<Bytes>)>,
    alarms: Vec<AlarmMember>,
    auth_snap: AuthState,
    rev_blocks: Vec<RevBlockMeta>,
    rev_events: Vec<(i64, SmallVec<[RevEventRef; 1]>)>,
    dirty_keys: Vec<Bytes>,
}

impl SnapshotPointInTime {
    #[inline]
    pub fn revision(&self) -> i64 {
        self.snap_rev
    }
}

impl Drop for SnapshotPointInTime {
    fn drop(&mut self) {
        self.store.release_snapshot_pin();
    }
}

/// Metadata computed incrementally during O(64 KiB) streaming portable snapshot export (`MVCS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortableSnapMeta {
    pub revision: i64,
    pub compact_revision: i64,
    pub key_count: u64,
    pub kv_hash: u32,
}

/// Revision-grouped events returned by [`MvccStore::events_batch`]:
/// `(scanned_through_rev, current_rev, Vec<(revision, events_at_revision)>)`.
pub type EventsBatchResult = (i64, i64, Vec<(i64, Vec<MvccEvent>)>);

/// Configuration knobs for adaptive OOM-proof hybrid cold/hot tiering in [`MvccStore`].
#[derive(Debug, Clone)]
pub struct MvccConfig {
    /// Values larger than this threshold (bytes) are stored in the cold ValueLog on `Put`,
    /// keeping hot point-lookup memory bounded even for multi-MiB K8s objects.
    /// Automatically drops to `0` when memory pressure crosses the soft threshold (50% budget).
    pub large_value_threshold: usize,
    /// When a key accumulates more than this many hot history entries, older versions
    /// spill into one compact cold chunk on `ColdBackend`.
    pub hot_history_spill_len: usize,
    /// Maximum recent revisions retained hot in `rev_events`; older blocks of 256
    /// revisions spill into `ColdBackend`.
    pub hot_rev_events_limit: usize,
    /// Number of revisions grouped per cold `rev_events` block.
    pub rev_event_block_size: usize,
    /// Adaptive RAM budget in bytes (`0` = auto-detect 62% of Linux cgroup / host RAM).
    pub memory_budget_bytes: usize,
    /// Bounded 64-shard hot-key point cache cap in bytes (`0` = auto: 20% of budget, max 256 MiB).
    pub point_cache_max_bytes: usize,
    /// Fixed-capacity userspace Block Cache for Hybrid `PagedIndex` (`0` = auto: 10% of budget, max 128 MiB).
    pub paged_block_cache_bytes: usize,
    /// Target serialized size per sorted `PagedIndex` SST block (`0` = default 16 KiB).
    pub paged_block_target_bytes: usize,
    /// Multi-key non-streaming `Range` response byte fuse (`0` = auto: 12.5% of budget, clamped 4..64 MiB).
    pub max_range_response_bytes: usize,
}

impl Default for MvccConfig {
    fn default() -> Self {
        Self {
            large_value_threshold: 4 * 1024,
            hot_history_spill_len: 12,
            hot_rev_events_limit: 1024,
            rev_event_block_size: 256,
            memory_budget_bytes: 0,
            point_cache_max_bytes: 0,
            paged_block_cache_bytes: 0,
            paged_block_target_bytes: 0,
            max_range_response_bytes: 0,
        }
    }
}

impl MvccConfig {
    pub fn resolved_memory_budget_bytes(&self) -> usize {
        if self.memory_budget_bytes > 0 {
            self.memory_budget_bytes.max(64 * 1024)
        } else {
            kvox_storage::default_memory_budget_bytes()
        }
    }

    pub fn resolved_point_cache_max_bytes(&self) -> usize {
        if self.point_cache_max_bytes > 0 {
            self.point_cache_max_bytes.max(4 * 1024)
        } else {
            let b = self.resolved_memory_budget_bytes();
            (b / 5).clamp(8 * 1024, 256 * 1024 * 1024)
        }
    }

    pub fn resolved_paged_block_cache_bytes(&self) -> usize {
        if self.paged_block_cache_bytes > 0 {
            self.paged_block_cache_bytes.max(4 * 1024)
        } else {
            let b = self.resolved_memory_budget_bytes();
            (b / 10).clamp(8 * 1024, 128 * 1024 * 1024)
        }
    }

    pub fn resolved_paged_block_target_bytes(&self) -> usize {
        if self.paged_block_target_bytes > 0 {
            self.paged_block_target_bytes.max(1024)
        } else {
            DEFAULT_PAGED_BLOCK_TARGET_BYTES
        }
    }

    pub fn resolved_max_range_response_bytes(&self) -> usize {
        if self.max_range_response_bytes > 0 {
            self.max_range_response_bytes
        } else {
            let b = self.resolved_memory_budget_bytes();
            (b / 8).clamp(4 * 1024 * 1024, 64 * 1024 * 1024)
        }
    }
}

/// Zero-copy stored KV version. Cloning bumps two `Bytes` refcounts with zero memcpy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredKv {
    pub key: Bytes,
    pub value: Bytes,
    pub create_revision: i64,
    pub mod_revision: i64,
    pub version: i64,
    pub lease: i64,
}

impl StoredKv {
    #[inline]
    pub fn to_proto(&self, keys_only: bool) -> mvccpb::KeyValue {
        mvccpb::KeyValue {
            key: self.key.clone(),
            create_revision: self.create_revision,
            mod_revision: self.mod_revision,
            version: self.version,
            value: if keys_only {
                Bytes::new()
            } else {
                self.value.clone()
            },
            lease: self.lease,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    Put,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MvccEvent {
    pub kind: EventKind,
    pub kv: StoredKv,
    pub prev_kv: Option<StoredKv>,
}

impl MvccEvent {
    pub fn to_proto(&self, include_prev: bool) -> mvccpb::Event {
        let etype = match self.kind {
            EventKind::Put => mvccpb::event::EventType::Put as i32,
            EventKind::Delete => mvccpb::event::EventType::Delete as i32,
        };
        mvccpb::Event {
            r#type: etype,
            kv: Some(self.kv.to_proto(false)),
            prev_kv: if include_prev {
                self.prev_kv.as_ref().map(|p| p.to_proto(false))
            } else {
                None
            },
        }
    }
}

/// Detaches small `Bytes` slices from large parent network/WAL buffers (e.g., 40 KiB
/// follower `AppendEntries` frames) so retained keys/values never pin megabytes of slab RAM.
#[inline]
fn detach_small(b: &Bytes) -> Bytes {
    if b.is_empty() {
        Bytes::new()
    } else if b.len() <= 4096 {
        Bytes::copy_from_slice(b)
    } else {
        b.clone()
    }
}

#[derive(Debug, Clone)]
pub(crate) enum ValueSlot {
    Inline(Bytes),
    Cold { ptr: ColdPtr, len: usize },
}

impl ValueSlot {
    #[inline]
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Inline(b) => b.len(),
            Self::Cold { len, .. } => *len,
        }
    }

    #[inline]
    pub(crate) fn ram_bytes(&self) -> usize {
        match self {
            Self::Inline(b) => b.len(),
            Self::Cold { .. } => 24,
        }
    }

    #[inline]
    pub(crate) fn resolve(&self, cold: &dyn ColdBackend) -> Result<Bytes> {
        match self {
            Self::Inline(b) => Ok(b.clone()),
            Self::Cold { ptr, .. } => cold
                .read(*ptr)
                .map_err(|e| MvccError::ColdStorage(e.to_string())),
        }
    }

    #[inline]
    pub(crate) fn resolve_uncached(&self, cold: &dyn ColdBackend) -> Result<Bytes> {
        match self {
            Self::Inline(b) => Ok(b.clone()),
            Self::Cold { ptr, .. } => cold
                .read_uncached(*ptr)
                .map_err(|e| MvccError::ColdStorage(e.to_string())),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct HistValue {
    pub(crate) value: ValueSlot,
    pub(crate) create_revision: i64,
    pub(crate) mod_revision: i64,
    pub(crate) version: i64,
    pub(crate) lease: i64,
}

impl HistValue {
    #[inline]
    pub(crate) fn to_stored(
        &self,
        key: &Bytes,
        keys_only: bool,
        cold: &dyn ColdBackend,
    ) -> Result<StoredKv> {
        let value = if keys_only {
            Bytes::new()
        } else {
            self.value.resolve(cold)?
        };
        Ok(StoredKv {
            key: key.clone(),
            value,
            create_revision: self.create_revision,
            mod_revision: self.mod_revision,
            version: self.version,
            lease: self.lease,
        })
    }

    #[inline]
    pub(crate) fn logical_bytes(&self) -> usize {
        self.value.len() + 40
    }

    #[inline]
    pub(crate) fn ram_bytes(&self) -> usize {
        self.value.ram_bytes() + 48
    }
}

#[derive(Debug, Clone)]
pub(crate) enum HistoryEntry {
    Put(HistValue),
    Delete { mod_revision: i64 },
}

impl HistoryEntry {
    #[inline]
    pub(crate) fn mod_revision(&self) -> i64 {
        match self {
            Self::Put(kv) => kv.mod_revision,
            Self::Delete { mod_revision } => *mod_revision,
        }
    }

    #[inline]
    pub(crate) fn logical_bytes(&self) -> usize {
        match self {
            Self::Put(kv) => kv.logical_bytes(),
            Self::Delete { .. } => 16,
        }
    }

    #[inline]
    pub(crate) fn ram_bytes(&self) -> usize {
        match self {
            Self::Put(kv) => kv.ram_bytes(),
            Self::Delete { .. } => 16,
        }
    }
}

/// Compact in-memory descriptor for a spilled chunk of ~30 superseded `HistoryEntry` versions.
#[derive(Debug, Clone)]
pub(crate) struct ColdChunkMeta {
    pub(crate) min_rev: i64,
    pub(crate) max_rev: i64,
    pub(crate) logical_bytes: usize,
    pub(crate) ptr: ColdPtr,
    /// Non-empty only when entries inside this chunk reference external large `ValueSlot::Cold` records.
    pub(crate) external_val_ptrs: Vec<ColdPtr>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct KeyHistory {
    /// Sealed immutable cold chunks sorted strictly ascending by `(min_rev, max_rev)`.
    pub(crate) cold_chunks: SmallVec<[ColdChunkMeta; 1]>,
    /// Most recent hot entries sorted strictly ascending by `mod_revision`.
    pub(crate) hot: SmallVec<[HistoryEntry; 2]>,
}

impl KeyHistory {
    #[inline]
    pub(crate) fn latest(&self) -> Option<&HistValue> {
        match self.hot.last()? {
            HistoryEntry::Put(kv) => Some(kv),
            HistoryEntry::Delete { .. } => None,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.cold_chunks.is_empty() && self.hot.is_empty()
    }

    pub(crate) fn ram_bytes(&self) -> usize {
        let mut total = 0usize;
        for c in &self.cold_chunks {
            total += 48 + c.external_val_ptrs.len() * 12;
        }
        for e in &self.hot {
            total += e.ram_bytes();
        }
        total
    }

    pub(crate) fn logical_bytes(&self) -> usize {
        let mut total = 0usize;
        for c in &self.cold_chunks {
            total += c.logical_bytes;
        }
        for e in &self.hot {
            total += e.logical_bytes();
        }
        total
    }

    fn at_revision(&self, rev: i64, cold: &dyn ColdBackend) -> Result<Option<HistValue>> {
        // Fast path: check hot entries first (0 disk I/O for recent revisions).
        if let Some(first_hot) = self.hot.first() {
            if first_hot.mod_revision() <= rev {
                let idx = self.hot.partition_point(|e| e.mod_revision() <= rev);
                if idx == 0 {
                    return Ok(None);
                }
                return Ok(match &self.hot[idx - 1] {
                    HistoryEntry::Put(kv) => Some(kv.clone()),
                    HistoryEntry::Delete { .. } => None,
                });
            }
        }

        // Cold path: binary search cold chunks by `min_rev <= rev`.
        let cidx = self.cold_chunks.partition_point(|c| c.min_rev <= rev);
        if cidx == 0 {
            return Ok(None);
        }
        let chunk = &self.cold_chunks[cidx - 1];
        let raw = cold
            .read(chunk.ptr)
            .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
        let entries = decode_history_chunk(&raw)?;
        let idx = entries.partition_point(|e| e.mod_revision() <= rev);
        if idx == 0 {
            return Ok(None);
        }
        Ok(match &entries[idx - 1] {
            HistoryEntry::Put(kv) => Some(kv.clone()),
            HistoryEntry::Delete { .. } => None,
        })
    }

    /// Spills older hot entries into one compact cold chunk when `hot.len() > spill_len`.
    /// Returns RAM bytes reclaimed.
    fn maybe_spill(&mut self, spill_len: usize, cold: &dyn ColdBackend) -> Result<usize> {
        if self.hot.len() <= spill_len || self.hot.len() <= 2 {
            return Ok(0);
        }
        let drain_count = self.hot.len() - 2;
        let mut drained: Vec<HistoryEntry> = self.hot.drain(0..drain_count).collect();
        if drained.is_empty() {
            return Ok(0);
        }
        let min_rev = drained[0].mod_revision();
        let max_rev = drained[drained.len() - 1].mod_revision();
        let mut logical_bytes = 0usize;
        let mut ram_freed = 0usize;
        let mut external_val_ptrs = Vec::new();
        for e in &drained {
            logical_bytes += e.logical_bytes();
            ram_freed += e.ram_bytes();
            if let HistoryEntry::Put(hv) = e {
                if let ValueSlot::Cold { ptr, .. } = hv.value {
                    external_val_ptrs.push(ptr);
                }
            }
        }
        let encoded = encode_history_chunk(&drained);
        drained.clear();
        let ptr = cold
            .append(&encoded)
            .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
        self.cold_chunks.push(ColdChunkMeta {
            min_rev,
            max_rev,
            logical_bytes,
            ptr,
            external_val_ptrs,
        });
        if self.hot.capacity() > spill_len.saturating_mul(2) {
            self.hot.shrink_to_fit();
        }
        Ok(ram_freed.saturating_sub(48))
    }

    /// Compacts entries strictly superseded at `compact_rev`.
    /// Returns `(logical_bytes_freed, ram_bytes_freed)`.
    pub(crate) fn compact(
        &mut self,
        compact_rev: i64,
        cold: &dyn ColdBackend,
    ) -> Result<(usize, usize)> {
        let mut logical_freed = 0usize;
        let mut ram_freed = 0usize;

        // Case 1: hot already contains an entry `<= compact_rev` -> ALL cold chunks are dead!
        if self
            .hot
            .first()
            .is_some_and(|e| e.mod_revision() <= compact_rev)
        {
            for c in self.cold_chunks.drain(..) {
                logical_freed += c.logical_bytes;
                ram_freed += 48 + c.external_val_ptrs.len() * 12;
            }
            let (lf, rf) = compact_entry_slice(&mut self.hot, compact_rev);
            logical_freed += lf;
            ram_freed += rf;
        } else if !self.cold_chunks.is_empty() {
            // Case 2: all hot entries are `> compact_rev`; inspect cold chunks.
            let cidx = self
                .cold_chunks
                .partition_point(|c| c.min_rev <= compact_rev);
            if cidx > 0 {
                // Drop chunks strictly before `cidx - 1` without touching disk.
                for c in self.cold_chunks.drain(0..(cidx - 1)) {
                    logical_freed += c.logical_bytes;
                    ram_freed += 48 + c.external_val_ptrs.len() * 12;
                }
                // Decode only the boundary chunk (now at index 0) without polluting the read cache.
                let boundary = self.cold_chunks.remove(0);
                let raw = cold
                    .read_uncached(boundary.ptr)
                    .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
                let mut entries: SmallVec<[HistoryEntry; 2]> =
                    SmallVec::from_vec(decode_history_chunk(&raw)?);
                let (lf, _rf) = compact_entry_slice(&mut entries, compact_rev);
                logical_freed += lf;
                ram_freed += 48 + boundary.external_val_ptrs.len() * 12;
                if !entries.is_empty() {
                    if self.cold_chunks.is_empty() {
                        // Safe: no later cold chunks remain, so prepending to `hot` preserves
                        // strict ascending revision order across `cold_chunks` -> `hot`.
                        let mut merged = SmallVec::with_capacity(entries.len() + self.hot.len());
                        merged.extend(entries);
                        merged.extend(self.hot.drain(..));
                        self.hot = merged;
                    } else {
                        // Later cold chunks still exist (`cidx < orig_len`): re-spill the
                        // surviving compacted tail of `boundary` at `cold_chunks[0]` so
                        // `cold_chunks` stays strictly sorted and `< hot[0]`!
                        let min_rev = entries[0].mod_revision();
                        let max_rev = entries[entries.len() - 1].mod_revision();
                        let mut logical_bytes = 0usize;
                        let mut external_val_ptrs = Vec::new();
                        for e in &entries {
                            logical_bytes += e.logical_bytes();
                            if let HistoryEntry::Put(hv) = e {
                                if let ValueSlot::Cold { ptr, .. } = hv.value {
                                    external_val_ptrs.push(ptr);
                                }
                            }
                        }
                        let encoded = encode_history_chunk(&entries);
                        let ptr = cold
                            .append(&encoded)
                            .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
                        self.cold_chunks.insert(
                            0,
                            ColdChunkMeta {
                                min_rev,
                                max_rev,
                                logical_bytes,
                                ptr,
                                external_val_ptrs,
                            },
                        );
                    }
                }
            }
        }

        if self.cold_chunks.is_empty() {
            self.cold_chunks.shrink_to_fit();
        }
        if !self.hot.is_empty() {
            self.hot.shrink_to_fit();
        }
        Ok((logical_freed, ram_freed))
    }

    pub(crate) fn collect_live_cold_ptrs(&self, out: &mut Vec<ColdPtr>) {
        for c in &self.cold_chunks {
            out.push(c.ptr);
            out.extend_from_slice(&c.external_val_ptrs);
        }
        for e in &self.hot {
            if let HistoryEntry::Put(hv) = e {
                if let ValueSlot::Cold { ptr, .. } = hv.value {
                    out.push(ptr);
                }
            }
        }
    }

    pub(crate) fn collect_referenced_segs(&self, out: &mut FxHashSet<u32>) {
        for c in &self.cold_chunks {
            out.insert(c.ptr.seg_id);
            for vp in &c.external_val_ptrs {
                out.insert(vp.seg_id);
            }
        }
        for e in &self.hot {
            if let HistoryEntry::Put(hv) = e {
                if let ValueSlot::Cold { ptr, .. } = hv.value {
                    out.insert(ptr.seg_id);
                }
            }
        }
    }
}

fn compact_entry_slice(
    entries: &mut SmallVec<[HistoryEntry; 2]>,
    compact_rev: i64,
) -> (usize, usize) {
    let idx = entries.partition_point(|e| e.mod_revision() <= compact_rev);
    if idx == 0 {
        return (0, 0);
    }
    let keep_from = match &entries[idx - 1] {
        HistoryEntry::Put(_) => idx - 1,
        HistoryEntry::Delete { .. } => idx,
    };
    if keep_from == 0 {
        return (0, 0);
    }
    let mut logical_freed = 0usize;
    let mut ram_freed = 0usize;
    for e in entries.drain(0..keep_from) {
        logical_freed += e.logical_bytes();
        ram_freed += e.ram_bytes();
    }
    (logical_freed, ram_freed)
}

#[derive(Debug, Clone)]
enum HotPointEntry {
    Inline(StoredKv),
    Cold {
        key: Bytes,
        ptr: ColdPtr,
        create_revision: i64,
        mod_revision: i64,
        version: i64,
        lease: i64,
    },
}

impl HotPointEntry {
    #[inline]
    fn from_hist(key: &Bytes, hv: &HistValue) -> Self {
        match &hv.value {
            ValueSlot::Inline(val) => Self::Inline(StoredKv {
                key: key.clone(),
                value: val.clone(),
                create_revision: hv.create_revision,
                mod_revision: hv.mod_revision,
                version: hv.version,
                lease: hv.lease,
            }),
            ValueSlot::Cold { ptr, .. } => Self::Cold {
                key: key.clone(),
                ptr: *ptr,
                create_revision: hv.create_revision,
                mod_revision: hv.mod_revision,
                version: hv.version,
                lease: hv.lease,
            },
        }
    }

    #[inline]
    fn approx_bytes(&self) -> usize {
        match self {
            Self::Inline(kv) => 128 + kv.key.len() + kv.value.len(),
            Self::Cold { key, .. } => 128 + key.len(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LeaseInfo {
    pub id: i64,
    pub granted_ttl: i64,
    pub keys: Vec<Bytes>,
}

#[derive(Debug, Clone)]
struct LeaseRecord {
    id: i64,
    granted_ttl: i64,
    keys: FxHashSet<Bytes>,
}

#[derive(Debug, Clone)]
struct RevEventRef {
    key: Bytes,
    kind: EventKind,
}

#[derive(Debug, Clone)]
struct RevBlockMeta {
    min_rev: i64,
    max_rev: i64,
    ptr: ColdPtr,
}

#[derive(Default)]
struct MvccInner {
    keys: BTreeMap<Bytes, KeyHistory>,
    /// Hybrid disk-paged sorted SST index for cold keys evicted from `keys` under RAM pressure.
    paged: PagedIndex,
    /// Spilled cold blocks of revision -> touched keys (256 revs/block -> ~28B/256 revs!).
    rev_blocks: VecDeque<RevBlockMeta>,
    /// Hot tail of recent revisions for fast Watch replay.
    rev_events: VecDeque<(i64, SmallVec<[RevEventRef; 1]>)>,
    leases: FxHashMap<i64, LeaseRecord>,
    alarms: BTreeSet<AlarmMember>,
    auth: AuthState,
    /// Logical in-use bytes (live + uncompacted versions across `keys` + `paged`).
    logical_bytes: usize,
    /// Approximate live hot RAM bytes in `keys` + `paged` sparse metadata (excluding cold disk segments).
    hot_ram_bytes: usize,
}

impl MvccInner {
    fn new_with_cfg(cfg: &MvccConfig) -> Self {
        Self {
            paged: PagedIndex::new(
                cfg.resolved_paged_block_cache_bytes(),
                cfg.resolved_paged_block_target_bytes(),
            ),
            ..Self::default()
        }
    }
}

/// Captured snapshot metadata + payload produced by non-blocking local snapshot capture.
pub struct CapturedLocalSnapshot {
    pub data: Bytes,
    pub referenced_cold_segs: FxHashSet<u32>,
    pub rev: i64,
}

/// High-concurrency adaptive OOM-proof hybrid cold/hot zero-copy MVCC KV, Lease & Alarm state machine.
///
/// - Latest single-key `Range` queries execute via a bounded 64-shard `FxHashMap` hot cache
///   guarded by a lock-free `apply_seq` seqlock — zero global lock contention, ~950k+ QPS across cores.
/// - Superseded historical versions, large values (> 4 KiB, dropping to 0 B under soft RAM pressure),
///   old Watch revision logs, and cold live-key index blocks spill automatically into `ColdBackend`
///   via the Hybrid `PagedIndex`, keeping RSS strictly capped even when working set >> physical RAM.
pub struct MvccStore {
    cfg: MvccConfig,
    memory_budget_bytes: usize,
    point_cache_max_bytes: usize,
    max_range_response_bytes: usize,
    cold: Arc<dyn ColdBackend>,
    apply_seq: AtomicU64,
    current_rev: AtomicI64,
    compacted_rev: AtomicI64,
    has_nospace_alarm: AtomicBool,
    /// Lock-free hot-path gate: `false` (default) skips ALL auth/RBAC checks with 1 atomic load!
    auth_enabled: AtomicBool,
    /// Non-zero while an async background snapshot is actively scanning `inner`.
    active_snapshots: AtomicUsize,
    snapshot_pin_rev: AtomicI64,
    pending_gc: AtomicBool,
    /// Deferred paged flush requested while an async snapshot was pinning `inner`.
    pending_paged_flush: AtomicBool,
    /// Forces the next local snapshot to be a Full base (set after Compact/Defragment/Restore/PagedFlush).
    force_full_snapshot: AtomicBool,
    /// True while `point_shards` contains EVERY live key (allows zero-lock negative cache hits).
    /// Becomes `false` once any key is evicted from the bounded hot cache, falling back to `inner.read()`.
    point_cache_complete: AtomicBool,
    /// Approximate RAM bytes currently held inside `point_shards`.
    point_cache_bytes: AtomicUsize,
    /// Latest process RSS sampled externally by `KvoxNode` (0 in deterministic unit tests & DST).
    external_rss_bytes: AtomicU64,
    /// Observable counters for adaptive memory protection telemetry.
    paged_flushes_total: AtomicU64,
    value_spills_under_pressure_total: AtomicU64,
    /// Keys touched since the last local snapshot (for O(dirty) incremental delta snapshots).
    dirty_since_snap: Mutex<FxHashSet<Bytes>>,
    /// Cold segments referenced by the currently committed on-disk snapshot chain so
    /// `Compact` GC never deletes segments still needed for crash recovery.
    pinned_snapshot_segs: RwLock<FxHashSet<u32>>,
    point_shards: Box<[RwLock<FxHashMap<Bytes, HotPointEntry>>; NUM_SHARDS]>,
    inner: RwLock<MvccInner>,
}

impl Default for MvccStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MvccStore {
    pub fn new() -> Self {
        Self::with_cold_backend(Arc::new(MemColdLog::default()), MvccConfig::default())
    }

    pub fn with_cold_backend(cold: Arc<dyn ColdBackend>, cfg: MvccConfig) -> Self {
        let memory_budget_bytes = cfg.resolved_memory_budget_bytes();
        let point_cache_max_bytes = cfg.resolved_point_cache_max_bytes();
        let max_range_response_bytes = cfg.resolved_max_range_response_bytes();
        let inner = MvccInner::new_with_cfg(&cfg);
        let shards: Vec<RwLock<FxHashMap<Bytes, HotPointEntry>>> = (0..NUM_SHARDS)
            .map(|_| RwLock::new(FxHashMap::default()))
            .collect();
        let point_shards: Box<[RwLock<FxHashMap<Bytes, HotPointEntry>>; NUM_SHARDS]> =
            match shards.into_boxed_slice().try_into() {
                Ok(b) => b,
                Err(_) => unreachable!("NUM_SHARDS is constant 64"),
            };
        Self {
            cfg,
            memory_budget_bytes,
            point_cache_max_bytes,
            max_range_response_bytes,
            cold,
            apply_seq: AtomicU64::new(0),
            current_rev: AtomicI64::new(1),
            compacted_rev: AtomicI64::new(0),
            has_nospace_alarm: AtomicBool::new(false),
            auth_enabled: AtomicBool::new(false),
            active_snapshots: AtomicUsize::new(0),
            snapshot_pin_rev: AtomicI64::new(0),
            pending_gc: AtomicBool::new(false),
            pending_paged_flush: AtomicBool::new(false),
            force_full_snapshot: AtomicBool::new(true),
            point_cache_complete: AtomicBool::new(true),
            point_cache_bytes: AtomicUsize::new(0),
            external_rss_bytes: AtomicU64::new(0),
            paged_flushes_total: AtomicU64::new(0),
            value_spills_under_pressure_total: AtomicU64::new(0),
            dirty_since_snap: Mutex::new(FxHashSet::default()),
            pinned_snapshot_segs: RwLock::new(FxHashSet::default()),
            point_shards,
            inner: RwLock::new(inner),
        }
    }

    pub fn cold_backend(&self) -> &Arc<dyn ColdBackend> {
        &self.cold
    }

    #[inline]
    pub fn memory_budget_bytes(&self) -> usize {
        self.memory_budget_bytes
    }

    #[inline]
    pub fn max_range_response_bytes(&self) -> usize {
        self.max_range_response_bytes
    }

    /// Updates the externally sampled process RSS (bytes) used alongside internal tracked RAM
    /// for tiered OOM self-protection.
    #[inline]
    pub fn update_process_rss(&self, rss_bytes: u64) {
        self.external_rss_bytes.store(rss_bytes, Ordering::Relaxed);
    }

    #[inline]
    pub fn process_rss_bytes(&self) -> u64 {
        self.external_rss_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn point_cache_bytes(&self) -> usize {
        self.point_cache_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn paged_flushes_total(&self) -> u64 {
        self.paged_flushes_total.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn value_spills_under_pressure_total(&self) -> u64 {
        self.value_spills_under_pressure_total
            .load(Ordering::Relaxed)
    }

    pub fn paged_block_count(&self) -> usize {
        self.inner.read().paged.block_count()
    }

    pub fn paged_meta_ram_bytes(&self) -> usize {
        self.inner.read().paged.total_meta_ram_bytes
    }

    #[inline]
    fn soft_pressure_threshold_bytes(&self) -> usize {
        self.memory_budget_bytes / 2
    }

    #[inline]
    fn paged_flush_threshold_bytes(&self) -> usize {
        self.memory_budget_bytes.saturating_mul(65) / 100
    }

    #[inline]
    fn hard_redline_bytes(&self) -> usize {
        self.memory_budget_bytes.saturating_mul(85) / 100
    }

    #[inline]
    fn hard_redline_recovery_bytes(&self) -> usize {
        self.memory_budget_bytes.saturating_mul(72) / 100
    }

    #[inline]
    fn tracked_ram_bytes_locked(&self, inner: &MvccInner) -> usize {
        inner
            .hot_ram_bytes
            .saturating_add(self.point_cache_bytes.load(Ordering::Relaxed))
            .saturating_add(inner.paged.block_cache.cur_bytes())
    }

    #[inline]
    fn effective_pressure_bytes_locked(&self, inner: &MvccInner) -> usize {
        let tracked = self.tracked_ram_bytes_locked(inner);
        let rss = self.external_rss_bytes.load(Ordering::Relaxed) as usize;
        tracked.max(rss)
    }

    pub fn effective_pressure_bytes(&self) -> usize {
        let inner = self.inner.read();
        self.effective_pressure_bytes_locked(&inner)
    }

    /// Returns `true` when memory pressure exceeds the soft threshold (50% budget),
    /// causing all non-empty values to spill to `ColdBackend` (`threshold = 0 B`).
    pub fn is_soft_memory_pressure(&self) -> bool {
        self.effective_pressure_bytes() >= self.soft_pressure_threshold_bytes()
    }

    /// Returns `true` when memory usage exceeds the hard fail-closed redline (85% budget)
    /// even after spilling/eviction, triggering proactive `NOSPACE` write rejection.
    pub fn is_memory_redline(&self) -> bool {
        let inner = self.inner.read();
        let tracked = self.tracked_ram_bytes_locked(&inner);
        let rss = self.external_rss_bytes.load(Ordering::Relaxed) as usize;
        let hard = self.hard_redline_bytes();
        // Trigger redline if tracked store RAM >= 85% OR (external RSS >= 85% and store holds non-trivial data).
        tracked >= hard || (rss >= hard && (tracked >= hard / 16 || inner.logical_bytes > 0))
    }

    /// Hysteresis check for auto-clearing a memory-triggered `NOSPACE` alarm (< 72% budget).
    /// Also returns `true` when the store itself has been drained to empty (`logical_bytes == 0`
    /// and negligible tracked metadata), ensuring baseline binary/allocator RSS can never
    /// permanently deadlock an empty database in `NOSPACE`.
    pub fn is_memory_redline_recovered(&self) -> bool {
        let inner = self.inner.read();
        let tracked = self.tracked_ram_bytes_locked(&inner);
        let rss = self.external_rss_bytes.load(Ordering::Relaxed) as usize;
        let rec = self.hard_redline_recovery_bytes();
        if tracked <= rec && rss <= rec {
            return true;
        }
        tracked < rec / 8 && inner.logical_bytes == 0
    }

    #[inline]
    fn effective_large_value_threshold(&self, inner: &MvccInner) -> usize {
        if self.effective_pressure_bytes_locked(inner) >= self.soft_pressure_threshold_bytes() {
            0
        } else {
            self.cfg.large_value_threshold
        }
    }

    /// Proactively relieves memory pressure by flushing in-memory keys to Hybrid `PagedIndex`,
    /// trimming `point_shards`, and clearing block/cold caches. Safe to invoke from background monitors.
    pub fn relieve_memory_pressure(&self, aggressive: bool) -> Result<()> {
        if self.active_snapshots.load(Ordering::Acquire) > 0 {
            self.pending_paged_flush.store(true, Ordering::Release);
            if aggressive {
                self.cold.clear_cache();
            }
            return Ok(());
        }
        let mut inner = self.inner.write();
        self.apply_seq.fetch_add(1, Ordering::Release);
        let res = self.relieve_memory_pressure_locked(&mut inner, aggressive);
        self.apply_seq.fetch_add(1, Ordering::Release);
        drop(inner);
        if aggressive {
            kvox_storage::trim_process_allocator();
        }
        res
    }

    fn relieve_memory_pressure_locked(
        &self,
        inner: &mut MvccInner,
        aggressive: bool,
    ) -> Result<()> {
        let pressure = self.effective_pressure_bytes_locked(inner);
        let flush_thresh = self.paged_flush_threshold_bytes();
        if !aggressive && pressure < flush_thresh {
            return Ok(());
        }
        if !inner.keys.is_empty()
            && (aggressive
                || inner.keys.len() >= 64
                || inner.hot_ram_bytes >= self.memory_budget_bytes / 4)
        {
            let (freed, added) = inner
                .paged
                .flush_mem_map(&mut inner.keys, self.cold.as_ref())?;
            inner.hot_ram_bytes = inner.hot_ram_bytes.saturating_sub(freed) + added;
            self.force_full_snapshot.store(true, Ordering::Release);
            self.paged_flushes_total.fetch_add(1, Ordering::Relaxed);
        }
        let new_pressure = self.effective_pressure_bytes_locked(inner);
        if aggressive || new_pressure >= self.memory_budget_bytes.saturating_mul(78) / 100 {
            let target_pc = if aggressive {
                0
            } else {
                self.point_cache_max_bytes / 2
            };
            self.evict_point_cache_locked(target_pc);
            inner.paged.block_cache.clear();
            self.cold.clear_cache();
        }
        Ok(())
    }

    fn point_shard_insert_locked(&self, key: Bytes, entry: HotPointEntry) {
        let new_sz = entry.approx_bytes();
        let old_sz = self.point_shards[Self::shard_index(&key)]
            .write()
            .insert(key, entry)
            .map_or(0, |old| old.approx_bytes());
        if new_sz >= old_sz {
            let delta = new_sz - old_sz;
            let cur = self.point_cache_bytes.fetch_add(delta, Ordering::Relaxed) + delta;
            if cur > self.point_cache_max_bytes {
                self.evict_point_cache_locked(self.point_cache_max_bytes * 3 / 4);
            }
        } else {
            self.point_cache_bytes
                .fetch_sub(old_sz - new_sz, Ordering::Relaxed);
        }
    }

    fn point_shard_remove_locked(&self, key: &[u8]) {
        if let Some(old) = self.point_shards[Self::shard_index(key)]
            .write()
            .remove(key)
        {
            let sz = old.approx_bytes();
            let mut cur = self.point_cache_bytes.load(Ordering::Relaxed);
            while let Err(actual) = self.point_cache_bytes.compare_exchange_weak(
                cur,
                cur.saturating_sub(sz),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                cur = actual;
            }
        }
    }

    /// Evicts entries across the 64 hot-key cache shards until `point_cache_bytes <= target_bytes`.
    /// Must only be called while `inner.write()` is held and `apply_seq` is odd.
    fn evict_point_cache_locked(&self, target_bytes: usize) {
        let mut cur = self.point_cache_bytes.load(Ordering::Relaxed);
        if cur <= target_bytes {
            return;
        }
        self.point_cache_complete.store(false, Ordering::Release);
        for pass in 0..8 {
            if cur <= target_bytes {
                break;
            }
            let clear_all = target_bytes == 0 || pass >= 6;
            for shard_lock in self.point_shards.iter() {
                let mut shard = shard_lock.write();
                if shard.is_empty() {
                    continue;
                }
                if clear_all {
                    let mut freed = 0usize;
                    for v in shard.values() {
                        freed += v.approx_bytes();
                    }
                    shard.clear();
                    shard.shrink_to_fit();
                    cur = cur.saturating_sub(freed);
                } else {
                    let to_drop = (shard.len() / 4).max(1);
                    let mut dropped = 0usize;
                    let mut freed = 0usize;
                    shard.retain(|_, v| {
                        if dropped < to_drop {
                            dropped += 1;
                            freed += v.approx_bytes();
                            false
                        } else {
                            true
                        }
                    });
                    if shard.capacity() > shard.len().saturating_mul(2).max(64) {
                        shard.shrink_to_fit();
                    }
                    cur = cur.saturating_sub(freed);
                }
                if cur <= target_bytes {
                    break;
                }
            }
        }
        self.point_cache_bytes.store(cur, Ordering::Release);
    }

    /// Optional cache promotion on read-side cache miss (acquires `point_shards[idx].write()`
    /// while `inner.read()` is already held — preserves global `inner -> point_shards` lock order).
    fn maybe_promote_point_cache(&self, key: &Bytes, hv: &HistValue) {
        if self.point_cache_complete.load(Ordering::Relaxed) {
            return;
        }
        let entry = HotPointEntry::from_hist(key, hv);
        let sz = entry.approx_bytes();
        let cur = self.point_cache_bytes.load(Ordering::Relaxed);
        if cur.saturating_add(sz) > self.point_cache_max_bytes * 9 / 10 {
            return;
        }
        let mut shard = self.point_shards[Self::shard_index(key)].write();
        if let Some(old) = shard.insert(key.clone(), entry) {
            let old_sz = old.approx_bytes();
            if sz >= old_sz {
                self.point_cache_bytes
                    .fetch_add(sz - old_sz, Ordering::Relaxed);
            } else {
                self.point_cache_bytes
                    .fetch_sub(old_sz - sz, Ordering::Relaxed);
            }
        } else {
            self.point_cache_bytes.fetch_add(sz, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn current_revision(&self) -> i64 {
        self.current_rev.load(Ordering::Acquire)
    }

    #[inline]
    pub fn compacted_revision(&self) -> i64 {
        self.compacted_rev.load(Ordering::Acquire)
    }

    #[inline]
    pub fn has_nospace_alarm(&self) -> bool {
        self.has_nospace_alarm.load(Ordering::Acquire)
    }

    /// Single-atomic hot-path gate: returns `false` when Auth is disabled (default, zero overhead).
    #[inline]
    pub fn is_auth_enabled(&self) -> bool {
        self.auth_enabled.load(Ordering::Acquire)
    }

    pub fn auth_status(&self) -> (bool, u64) {
        let inner = self.inner.read();
        (inner.auth.enabled, inner.auth.auth_revision)
    }

    pub fn auth_authenticate(
        &self,
        name: &str,
        password: &str,
        now_unix_secs: u64,
    ) -> Result<String> {
        self.inner
            .read()
            .auth
            .authenticate(name, password, now_unix_secs)
    }

    pub fn auth_verify_token(&self, token: &str, now_unix_secs: u64) -> Result<AuthIdentity> {
        self.inner.read().auth.verify_token(token, now_unix_secs)
    }

    pub fn auth_verify_cert_cn(&self, cn: &str) -> Result<AuthIdentity> {
        self.inner.read().auth.verify_cert_cn(cn)
    }

    pub fn auth_mint_cert_token(&self, cn: &str, now_unix_secs: u64) -> Result<String> {
        self.inner.read().auth.mint_cert_token(cn, now_unix_secs)
    }

    pub fn auth_is_range_permitted(
        &self,
        username: &str,
        key: &[u8],
        range_end: &[u8],
        need_write: bool,
    ) -> bool {
        self.inner
            .read()
            .auth
            .is_range_permitted(username, key, range_end, need_write)
    }

    pub fn auth_user_get(&self, name: &str) -> Result<Vec<String>> {
        let inner = self.inner.read();
        let Some(u) = inner.auth.users.get(name) else {
            return Err(MvccError::UserNotFound);
        };
        Ok(u.roles.iter().cloned().collect())
    }

    pub fn auth_user_list(&self) -> Vec<String> {
        self.inner.read().auth.users.keys().cloned().collect()
    }

    pub fn auth_role_get(&self, role: &str) -> Result<Vec<AuthPermission>> {
        let inner = self.inner.read();
        let Some(r) = inner.auth.roles.get(role) else {
            return Err(MvccError::RoleNotFound);
        };
        Ok(r.permissions.clone())
    }

    pub fn auth_role_list(&self) -> Vec<String> {
        self.inner.read().auth.roles.keys().cloned().collect()
    }

    pub fn alarms(&self) -> Vec<AlarmMember> {
        self.inner.read().alarms.iter().copied().collect()
    }

    /// Physical backend size in bytes (hot RAM state + on-disk cold segments),
    /// used for `--quota-backend-bytes` enforcement and `Maintenance.Status.dbSize`.
    pub fn approx_db_size(&self) -> i64 {
        let hot = self.inner.read().hot_ram_bytes as u64;
        let cold = self.cold.disk_bytes();
        (hot + cold) as i64
    }

    /// Logical in-use backend size in bytes (for `Maintenance.Status.dbSizeInUse`).
    pub fn db_size_in_use(&self) -> i64 {
        self.inner.read().logical_bytes as i64
    }

    pub fn hot_ram_bytes(&self) -> usize {
        self.inner.read().hot_ram_bytes
    }

    pub fn cold_disk_bytes(&self) -> u64 {
        self.cold.disk_bytes()
    }

    pub fn should_take_full_snapshot(&self) -> bool {
        self.force_full_snapshot.load(Ordering::Acquire)
    }

    pub fn mark_force_full_snapshot(&self) {
        self.force_full_snapshot.store(true, Ordering::Release);
    }

    /// Updates the set of cold segment IDs pinned by the currently committed on-disk
    /// snapshot chain, and immediately triggers any deferred segment reclamation.
    pub fn set_pinned_snapshot_segs(&self, segs: FxHashSet<u32>) {
        *self.pinned_snapshot_segs.write() = segs;
        if self.pending_gc.swap(false, Ordering::AcqRel) {
            let _ = self.gc_cold_segments();
        }
    }

    /// Collects all cold segment IDs currently referenced by live keys/chunks/rev_blocks
    /// plus pinned on-disk snapshots, and reclaims all unreferenced closed cold segments.
    pub fn gc_cold_segments(&self) -> Result<u64> {
        if self.active_snapshots.load(Ordering::Acquire) > 0 {
            self.pending_gc.store(true, Ordering::Release);
            return Ok(0);
        }
        let mut referenced = self.pinned_snapshot_segs.read().clone();
        {
            let inner = self.inner.read();
            for hist in inner.keys.values() {
                hist.collect_referenced_segs(&mut referenced);
            }
            inner.paged.collect_referenced_segs(&mut referenced);
            for rb in &inner.rev_blocks {
                referenced.insert(rb.ptr.seg_id);
            }
        }
        self.cold
            .reclaim_unreferenced(&referenced)
            .map_err(|e| MvccError::ColdStorage(e.to_string()))
    }

    /// Phase 1 of crash-atomic online defragmentation: rewrites all live cold records into
    /// fresh synced segments and remaps every `ColdPtr` in memory (and `PagedIndex` SST runs)
    /// WITHOUT deleting old segments yet. Callers with an on-disk snapshot store must commit
    /// a fresh local full snapshot and call `set_pinned_snapshot_segs` (which immediately
    /// reclaims old segments!).
    pub fn defragment_rewrite(&self) -> Result<()> {
        let mut inner = self.inner.write();
        self.apply_seq.fetch_add(1, Ordering::Release);

        let mut live_ptrs = Vec::new();
        for hist in inner.keys.values() {
            hist.collect_live_cold_ptrs(&mut live_ptrs);
        }
        if let Err(e) =
            inner
                .paged
                .collect_live_data_ptrs(&inner.keys, self.cold.as_ref(), &mut live_ptrs)
        {
            self.apply_seq.fetch_add(1, Ordering::Release);
            return Err(e);
        }
        for rb in &inner.rev_blocks {
            live_ptrs.push(rb.ptr);
        }

        let remap = match self.cold.defragment_rewrite(&live_ptrs) {
            Ok(m) => m,
            Err(e) => {
                self.apply_seq.fetch_add(1, Ordering::Release);
                return Err(MvccError::ColdStorage(e.to_string()));
            }
        };

        for hist in inner.keys.values_mut() {
            remap_key_history_ptrs(hist, &remap, self.cold.as_ref());
            hist.hot.shrink_to_fit();
            hist.cold_chunks.shrink_to_fit();
        }
        if !inner.paged.is_empty() {
            let MvccInner {
                ref keys,
                ref mut paged,
                ref mut hot_ram_bytes,
                ..
            } = *inner;
            match paged.rewrite_after_defrag(keys, &remap, self.cold.as_ref()) {
                Ok((freed, added)) => {
                    *hot_ram_bytes = hot_ram_bytes.saturating_sub(freed) + added;
                }
                Err(e) => {
                    self.apply_seq.fetch_add(1, Ordering::Release);
                    return Err(e);
                }
            }
        }
        // Remap EVERY cached `HotPointEntry::Cold` across all 64 shards (covers both `inner.keys`
        // AND paged keys cached in `point_shards`)!
        for shard in self.point_shards.iter() {
            let mut s = shard.write();
            for entry in s.values_mut() {
                if let HotPointEntry::Cold { ptr, .. } = entry {
                    if let Some(&np) = remap.get(ptr) {
                        *ptr = np;
                    }
                }
            }
            if s.capacity() > s.len().saturating_mul(2).max(64) {
                s.shrink_to_fit();
            }
        }
        for rb in &mut inner.rev_blocks {
            if let Some(&np) = remap.get(&rb.ptr) {
                rb.ptr = np;
            }
        }
        inner.rev_blocks.shrink_to_fit();
        inner.rev_events.shrink_to_fit();
        self.cold.clear_cache();
        let _ = self.cold.sync();
        self.force_full_snapshot.store(true, Ordering::Release);
        self.pending_gc.store(true, Ordering::Release);
        self.apply_seq.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Standalone defragmentation (rewrites live cold records, clears snapshot pins, and
    /// immediately reclaims all old cold segments).
    pub fn defragment(&self) -> Result<i64> {
        self.defragment_rewrite()?;
        self.pinned_snapshot_segs.write().clear();
        let _ = self.gc_cold_segments()?;
        Ok(self.approx_db_size())
    }

    #[inline]
    fn shard_index(key: &[u8]) -> usize {
        let mut h = FxHasher::default();
        key.hash(&mut h);
        (h.finish() as usize) & (NUM_SHARDS - 1)
    }

    /// Zero-allocation latest-revision single-key point lookup using a raw `&[u8]` slice.
    /// Hits the 64-shard seqlock fast path first; falls back to `inner.read()` only if an
    /// apply batch is actively mutating the store at this exact nanosecond.
    #[inline]
    pub fn fast_point_read_slice(&self, key: &[u8]) -> Result<(i64, Option<StoredKv>)> {
        if key.is_empty() {
            return Err(MvccError::EmptyKey);
        }
        let s1 = self.apply_seq.load(Ordering::Acquire);
        if (s1 & 1) == 0 {
            let rev = self.current_rev.load(Ordering::Relaxed);
            let shard = &self.point_shards[Self::shard_index(key)];
            let found = shard.read().get(key).cloned();
            fence(Ordering::Acquire);
            let s2 = self.apply_seq.load(Ordering::Acquire);
            if s1 == s2 {
                match found {
                    None => {
                        if self.point_cache_complete.load(Ordering::Acquire) {
                            return Ok((rev, None));
                        }
                        // Bounded cache evicted cold keys -> fall back to `inner.read()` (`keys` + `paged`).
                    }
                    Some(HotPointEntry::Inline(kv)) => return Ok((rev, Some(kv))),
                    Some(HotPointEntry::Cold {
                        key,
                        ptr,
                        create_revision,
                        mod_revision,
                        version,
                        lease,
                    }) => {
                        if let Ok(value) = self.cold.read(ptr) {
                            return Ok((
                                rev,
                                Some(StoredKv {
                                    key,
                                    value,
                                    create_revision,
                                    mod_revision,
                                    version,
                                    lease,
                                }),
                            ));
                        }
                        // Rare race with Defragment remapping cold ptr -> fall through to `inner.read()`.
                    }
                }
            }
        }
        let inner = self.inner.read();
        let rev = self.current_rev.load(Ordering::Acquire);
        let found = match inner.keys.get_key_value(key) {
            Some((k, h)) => match h.latest() {
                Some(hv) => {
                    self.maybe_promote_point_cache(k, hv);
                    Some(hv.to_stored(k, false, self.cold.as_ref())?)
                }
                None => None,
            },
            None if !inner.paged.is_empty() => match inner.paged.get(key, self.cold.as_ref())? {
                Some((k, h)) => match h.latest() {
                    Some(hv) => {
                        self.maybe_promote_point_cache(&k, hv);
                        Some(hv.to_stored(&k, false, self.cold.as_ref())?)
                    }
                    None => None,
                },
                None => None,
            },
            None => None,
        };
        Ok((rev, found))
    }

    /// Executes a `Range` read query (latest single-key fast path + general ordered scan),
    /// enforcing the configured multi-key non-streaming `max_range_response_bytes` fuse.
    pub fn range(&self, req: &RangeCmd) -> Result<RangeOutput> {
        self.range_with_byte_limit(req, self.max_range_response_bytes)
    }

    /// Executes a `Range` read query with an explicit multi-key response byte limit
    /// (`0` disables the fuse, e.g. for paginated internal/streaming scans).
    pub fn range_with_byte_limit(
        &self,
        req: &RangeCmd,
        max_response_bytes: usize,
    ) -> Result<RangeOutput> {
        if req.key.is_empty() {
            return Err(MvccError::EmptyKey);
        }
        if !(0..=2).contains(&req.sort_order) || !(0..=4).contains(&req.sort_target) {
            return Err(MvccError::InvalidSortOption);
        }

        // Ultra-fast zero-contention sharded point-lookup path for latest single-key reads.
        if req.range_end.is_empty()
            && req.revision <= 0
            && req.min_mod_revision <= 0
            && req.max_mod_revision <= 0
            && req.min_create_revision <= 0
            && req.max_create_revision <= 0
        {
            if let Some(out) = self.try_fast_point_read(&req.key, req.count_only, req.keys_only) {
                return Ok(out);
            }
        }

        let inner = self.inner.read();
        let cur_rev = self.current_rev.load(Ordering::Acquire);
        let comp_rev = self.compacted_rev.load(Ordering::Acquire);
        let out = Self::range_with_inner(
            &inner,
            self.cold.as_ref(),
            cur_rev,
            comp_rev,
            req,
            max_response_bytes,
        )?;
        // Promote single-key latest read misses back into the bounded hot point cache.
        if req.range_end.is_empty()
            && req.revision <= 0
            && !self.point_cache_complete.load(Ordering::Relaxed)
            && !out.kvs.is_empty()
        {
            if let Some((k, h)) = inner.keys.get_key_value(&req.key) {
                if let Some(hv) = h.latest() {
                    self.maybe_promote_point_cache(k, hv);
                }
            } else if !inner.paged.is_empty() {
                if let Ok(Some((k, h))) = inner.paged.get(&req.key, self.cold.as_ref()) {
                    if let Some(hv) = h.latest() {
                        self.maybe_promote_point_cache(&k, hv);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Evaluates a slice of `Txn` compare predicates against current committed MVCC state.
    pub fn eval_txn_compares(&self, compares: &[CompareCmd]) -> Result<bool> {
        let inner = self.inner.read();
        for c in compares {
            if !Self::eval_compare(&inner, self.cold.as_ref(), c)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Executes a read-only `Txn` directly under `inner.read()` without Raft write consensus.
    pub fn eval_readonly_txn(&self, txn: &TxnCmd) -> Result<TxnOutput> {
        Self::validate_txn_limits(txn, MAX_TXN_OPS)?;
        let inner = self.inner.read();
        let cur_rev = self.current_rev.load(Ordering::Acquire);
        let comp_rev = self.compacted_rev.load(Ordering::Acquire);
        let path = Self::compare_to_path(&inner, self.cold.as_ref(), txn)?;
        let mut cursor = 0usize;
        let mut out = Self::exec_readonly_txn_with_path(
            &inner,
            self.cold.as_ref(),
            cur_rev,
            comp_rev,
            txn,
            &path,
            &mut cursor,
            self.max_range_response_bytes,
        )?;
        set_txn_output_rev(&mut out, cur_rev);
        Ok(out)
    }

    #[inline]
    fn try_fast_point_read(
        &self,
        key: &Bytes,
        count_only: bool,
        keys_only: bool,
    ) -> Option<RangeOutput> {
        let s1 = self.apply_seq.load(Ordering::Acquire);
        if (s1 & 1) != 0 {
            return None;
        }
        let rev = self.current_rev.load(Ordering::Relaxed);
        let shard = &self.point_shards[Self::shard_index(key)];
        let found = shard.read().get(key).cloned();
        fence(Ordering::Acquire);
        let s2 = self.apply_seq.load(Ordering::Acquire);
        if s1 != s2 {
            return None;
        }
        match found {
            Some(entry) => {
                if count_only {
                    return Some(RangeOutput {
                        revision: rev,
                        kvs: Vec::new(),
                        more: false,
                        count: 1,
                    });
                }
                let kv = match entry {
                    HotPointEntry::Inline(mut kv) => {
                        if keys_only {
                            kv.value = Bytes::new();
                        }
                        kv
                    }
                    HotPointEntry::Cold {
                        key,
                        ptr,
                        create_revision,
                        mod_revision,
                        version,
                        lease,
                    } => {
                        let value = if keys_only {
                            Bytes::new()
                        } else {
                            self.cold.read(ptr).ok()?
                        };
                        StoredKv {
                            key,
                            value,
                            create_revision,
                            mod_revision,
                            version,
                            lease,
                        }
                    }
                };
                Some(RangeOutput {
                    revision: rev,
                    kvs: vec![kv],
                    more: false,
                    count: 1,
                })
            }
            None => {
                if self.point_cache_complete.load(Ordering::Acquire) {
                    Some(RangeOutput {
                        revision: rev,
                        kvs: Vec::new(),
                        more: false,
                        count: 0,
                    })
                } else {
                    None
                }
            }
        }
    }

    fn range_with_inner(
        inner: &MvccInner,
        cold: &dyn ColdBackend,
        cur_rev: i64,
        comp_rev: i64,
        req: &RangeCmd,
        max_response_bytes: usize,
    ) -> Result<RangeOutput> {
        if req.key.is_empty() {
            return Err(MvccError::EmptyKey);
        }
        if !(0..=2).contains(&req.sort_order) || !(0..=4).contains(&req.sort_target) {
            return Err(MvccError::InvalidSortOption);
        }
        let target_rev = if req.revision <= 0 {
            cur_rev
        } else {
            if req.revision > cur_rev {
                return Err(MvccError::FutureRev(cur_rev));
            }
            if req.revision < comp_rev {
                return Err(MvccError::Compacted(comp_rev));
            }
            req.revision
        };

        let kr = KeyRange::from_etcd(req.key.clone(), req.range_end.clone());
        if kr.is_empty_range() {
            return Ok(RangeOutput {
                revision: cur_rev,
                kvs: Vec::new(),
                more: false,
                count: 0,
            });
        }

        let matches_filters = |kv: &HistValue| -> bool {
            if req.min_mod_revision > 0 && kv.mod_revision < req.min_mod_revision {
                return false;
            }
            if req.max_mod_revision > 0 && kv.mod_revision > req.max_mod_revision {
                return false;
            }
            if req.min_create_revision > 0 && kv.create_revision < req.min_create_revision {
                return false;
            }
            if req.max_create_revision > 0 && kv.create_revision > req.max_create_revision {
                return false;
            }
            true
        };

        let mut matched: Vec<StoredKv> = Vec::new();
        let mut total_count: i64 = 0;
        let mut filtered_count: usize = 0;
        let mut resp_bytes: usize = 0;

        let needs_sort = req.sort_order != 0 && !(req.sort_order == 1 && req.sort_target == 0);
        let limit = if req.limit > 0 {
            Some(req.limit as usize)
        } else {
            None
        };
        let keys_only_load = req.keys_only && req.sort_target != 4;

        match &kr {
            KeyRange::Single(k) => {
                let single_found: Option<(Bytes, KeyHistory)> = match inner.keys.get_key_value(k) {
                    Some((sk, h)) => Some((sk.clone(), h.clone())),
                    None if !inner.paged.is_empty() => inner.paged.get(k, cold)?,
                    None => None,
                };
                if let Some((stored_k, hist)) = single_found {
                    let kv_opt = if target_rev == cur_rev {
                        hist.latest().cloned()
                    } else {
                        hist.at_revision(target_rev, cold)?
                    };
                    if let Some(kv) = kv_opt {
                        // In etcd, `count` reflects total live keys in range unaffected by rev filters/limit.
                        total_count = 1;
                        if matches_filters(&kv) {
                            filtered_count = 1;
                            if !req.count_only {
                                matched.push(kv.to_stored(&stored_k, keys_only_load, cold)?);
                            }
                        }
                    }
                }
            }
            _ => {
                let bounds = kr.bounds();
                if inner.paged.is_empty() {
                    for (stored_k, hist) in inner.keys.range(bounds) {
                        let kv_opt = if target_rev == cur_rev {
                            hist.latest().cloned()
                        } else {
                            hist.at_revision(target_rev, cold)?
                        };
                        if let Some(kv) = kv_opt {
                            total_count += 1;
                            if matches_filters(&kv) {
                                filtered_count += 1;
                                if !req.count_only
                                    && (needs_sort || limit.is_none_or(|lim| matched.len() < lim))
                                {
                                    let stored = kv.to_stored(stored_k, keys_only_load, cold)?;
                                    resp_bytes += stored.key.len() + stored.value.len() + 48;
                                    matched.push(stored);
                                    if max_response_bytes > 0
                                        && matched.len() > 1
                                        && resp_bytes > max_response_bytes
                                    {
                                        return Err(MvccError::ResponseTooLarge(
                                            max_response_bytes,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                } else {
                    let mut iter =
                        MergedPagedIter::new(&inner.keys, &inner.paged, bounds, cold, true)?;
                    while let Some((stored_k, hist)) = iter.next_entry()? {
                        let kv_opt = if target_rev == cur_rev {
                            hist.latest().cloned()
                        } else {
                            hist.at_revision(target_rev, cold)?
                        };
                        if let Some(kv) = kv_opt {
                            total_count += 1;
                            if matches_filters(&kv) {
                                filtered_count += 1;
                                if !req.count_only
                                    && (needs_sort || limit.is_none_or(|lim| matched.len() < lim))
                                {
                                    let stored = kv.to_stored(&stored_k, keys_only_load, cold)?;
                                    resp_bytes += stored.key.len() + stored.value.len() + 48;
                                    matched.push(stored);
                                    if max_response_bytes > 0
                                        && matched.len() > 1
                                        && resp_bytes > max_response_bytes
                                    {
                                        return Err(MvccError::ResponseTooLarge(
                                            max_response_bytes,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if needs_sort && matched.len() > 1 {
            matched.sort_by(|a, b| {
                let ord = match req.sort_target {
                    1 => a.version.cmp(&b.version),
                    2 => a.create_revision.cmp(&b.create_revision),
                    3 => a.mod_revision.cmp(&b.mod_revision),
                    4 => a.value.cmp(&b.value),
                    _ => a.key.cmp(&b.key),
                };
                let ord = if ord == std::cmp::Ordering::Equal {
                    a.key.cmp(&b.key)
                } else {
                    ord
                };
                if req.sort_order == 2 {
                    ord.reverse()
                } else {
                    ord
                }
            });
            if req.keys_only && req.sort_target == 4 {
                for kv in &mut matched {
                    kv.value = Bytes::new();
                }
            }
        }

        let more = if let Some(lim) = limit {
            if matched.len() > lim {
                matched.truncate(lim);
            }
            !req.count_only && filtered_count > lim
        } else {
            false
        };

        Ok(RangeOutput {
            revision: cur_rev,
            kvs: matched,
            more,
            count: total_count,
        })
    }

    /// Applies a batch of committed deterministic commands under a SINGLE write lock
    /// and a SINGLE seqlock section, minimizing read-side retry and lock overhead.
    pub fn apply_batch(
        &self,
        cmds: &[StateMachineCommand],
        emit_events: bool,
    ) -> Vec<Result<ApplyOutput>> {
        if cmds.is_empty() {
            return Vec::new();
        }
        let mut inner = self.inner.write();
        let mut results = Vec::with_capacity(cmds.len());
        let mut batch_dirty: Vec<Bytes> = Vec::new();
        let mut compacted_in_batch = false;

        self.apply_seq.fetch_add(1, Ordering::Release);
        for cmd in cmds {
            let cur_rev = self.current_rev.load(Ordering::Relaxed);
            let comp_rev = self.compacted_rev.load(Ordering::Relaxed);
            let res = self.apply_locked(
                &mut inner,
                cur_rev,
                comp_rev,
                cmd,
                emit_events,
                &mut batch_dirty,
            );
            if matches!(cmd, StateMachineCommand::Compact { .. }) && res.is_ok() {
                compacted_in_batch = true;
            }
            results.push(res);
        }
        // Adaptive OOM protection: flush in-memory keys to Hybrid `PagedIndex` & trim caches
        // once pressure crosses 65% of the memory budget (paused cleanly during active snapshots).
        if self.effective_pressure_bytes_locked(&inner) >= self.paged_flush_threshold_bytes() {
            if self.active_snapshots.load(Ordering::Acquire) == 0 {
                let _ = self.relieve_memory_pressure_locked(&mut inner, false);
            } else {
                self.pending_paged_flush.store(true, Ordering::Release);
            }
        }
        self.apply_seq.fetch_add(1, Ordering::Release);
        drop(inner);

        if !batch_dirty.is_empty() {
            let mut dirty = self.dirty_since_snap.lock();
            for k in batch_dirty {
                dirty.insert(k);
            }
        }
        if compacted_in_batch {
            let _ = self.gc_cold_segments();
        }
        results
    }

    /// Applies one committed deterministic command to the MVCC store.
    pub fn apply(&self, cmd: &StateMachineCommand) -> Result<ApplyOutput> {
        let mut results = self.apply_batch(std::slice::from_ref(cmd), true);
        results
            .pop()
            .unwrap_or(Err(MvccError::Codec("empty".into())))
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_locked(
        &self,
        inner: &mut MvccInner,
        cur_rev: i64,
        comp_rev: i64,
        cmd: &StateMachineCommand,
        emit_events: bool,
        batch_dirty: &mut Vec<Bytes>,
    ) -> Result<ApplyOutput> {
        let mut events: SmallVec<[MvccEvent; 2]> = SmallVec::new();
        let mut rev_refs: SmallVec<[RevEventRef; 1]> = SmallVec::new();

        match cmd {
            StateMachineCommand::Noop => Ok(ApplyOutput {
                revision: cur_rev,
                result: CommandResult::Noop { revision: cur_rev },
                events,
            }),
            StateMachineCommand::Put(p) => {
                let mut rev_slot = None;
                let out = self.exec_put(
                    inner,
                    cur_rev,
                    &mut rev_slot,
                    p,
                    emit_events,
                    &mut events,
                    &mut rev_refs,
                    batch_dirty,
                )?;
                let final_rev = rev_slot.unwrap_or(cur_rev);
                self.finish_events(inner, final_rev, rev_refs)?;
                Ok(ApplyOutput {
                    revision: final_rev,
                    result: CommandResult::Put(out),
                    events,
                })
            }
            StateMachineCommand::DeleteRange(d) => {
                let mut rev_slot = None;
                let out = self.exec_delete(
                    inner,
                    cur_rev,
                    &mut rev_slot,
                    d,
                    emit_events,
                    &mut events,
                    &mut rev_refs,
                    batch_dirty,
                )?;
                let final_rev = rev_slot.unwrap_or(cur_rev);
                self.finish_events(inner, final_rev, rev_refs)?;
                Ok(ApplyOutput {
                    revision: final_rev,
                    result: CommandResult::DeleteRange(out),
                    events,
                })
            }
            StateMachineCommand::Txn(t) => {
                Self::validate_txn_limits(t, MAX_TXN_OPS)?;
                Self::validate_txn_intervals(&t.success)?;
                Self::validate_txn_intervals(&t.failure)?;
                let path = Self::compare_to_path(inner, self.cold.as_ref(), t)?;
                let mut check_cursor = 0usize;
                Self::validate_txn_path(inner, self.cold.as_ref(), t, &path, &mut check_cursor)?;

                let mut rev_slot = None;
                let mut exec_cursor = 0usize;
                let mut out = self.exec_txn_with_path(
                    inner,
                    cur_rev,
                    comp_rev,
                    &mut rev_slot,
                    t,
                    &path,
                    &mut exec_cursor,
                    emit_events,
                    &mut events,
                    &mut rev_refs,
                    batch_dirty,
                )?;
                let final_rev = rev_slot.unwrap_or(cur_rev);
                set_txn_output_rev(&mut out, final_rev);
                self.finish_events(inner, final_rev, rev_refs)?;
                Ok(ApplyOutput {
                    revision: final_rev,
                    result: CommandResult::Txn(out),
                    events,
                })
            }
            StateMachineCommand::Compact { revision } => {
                if *revision > cur_rev {
                    return Err(MvccError::FutureRev(cur_rev));
                }
                if *revision < comp_rev {
                    return Err(MvccError::Compacted(comp_rev));
                }
                self.compacted_rev.store(*revision, Ordering::Release);

                // If an async background snapshot is actively scanning at `pin_rev < *revision`,
                // clamp physical entry removal to `pin_rev` so the snapshot remains 100% consistent!
                let phys_compact_rev = if self.active_snapshots.load(Ordering::Acquire) > 0 {
                    let pin = self.snapshot_pin_rev.load(Ordering::Acquire);
                    if pin > 0 && pin < *revision {
                        pin
                    } else {
                        *revision
                    }
                } else {
                    *revision
                };

                let mut empty_keys = Vec::new();
                let mut logical_freed_total = 0usize;
                let mut ram_freed_total = 0usize;
                let mut ram_added_total = 0usize;
                // IMPORTANT: compact `inner.paged` FIRST while `inner.keys` still holds every
                // shadowed key (so deleted-then-emptied keys are purged from `paged` too!).
                if !inner.paged.is_empty() {
                    let MvccInner {
                        ref keys,
                        ref mut paged,
                        ..
                    } = *inner;
                    let (plf, prf, pra) =
                        paged.compact_runs(phys_compact_rev, keys, self.cold.as_ref())?;
                    logical_freed_total += plf;
                    ram_freed_total += prf;
                    ram_added_total += pra;
                }
                for (k, hist) in &mut inner.keys {
                    let (lf, rf) = hist.compact(phys_compact_rev, self.cold.as_ref())?;
                    logical_freed_total += lf;
                    ram_freed_total += rf;
                    if hist.is_empty() {
                        empty_keys.push(k.clone());
                    }
                }
                for k in empty_keys {
                    inner.keys.remove(&k);
                    ram_freed_total += k.len() + 64;
                }
                inner.logical_bytes = inner.logical_bytes.saturating_sub(logical_freed_total);
                inner.hot_ram_bytes =
                    inner.hot_ram_bytes.saturating_sub(ram_freed_total) + ram_added_total;

                while let Some(front) = inner.rev_blocks.front() {
                    if front.max_rev < phys_compact_rev {
                        inner.rev_blocks.pop_front();
                    } else {
                        break;
                    }
                }
                inner.rev_blocks.shrink_to_fit();

                while let Some((ev_rev, _)) = inner.rev_events.front() {
                    if *ev_rev < phys_compact_rev {
                        inner.rev_events.pop_front();
                    } else {
                        break;
                    }
                }
                inner.rev_events.shrink_to_fit();
                self.cold.clear_cache();
                self.force_full_snapshot.store(true, Ordering::Release);

                Ok(ApplyOutput {
                    revision: cur_rev,
                    result: CommandResult::Compact { revision: cur_rev },
                    events,
                })
            }
            StateMachineCommand::LeaseGrant { id, ttl } => {
                if *ttl > MAX_LEASE_TTL {
                    return Err(MvccError::LeaseTtlTooLarge);
                }
                if inner.leases.contains_key(id) {
                    return Err(MvccError::LeaseAlreadyExists(*id));
                }
                let granted = (*ttl).max(1);
                inner.leases.insert(
                    *id,
                    LeaseRecord {
                        id: *id,
                        granted_ttl: granted,
                        keys: FxHashSet::default(),
                    },
                );
                Ok(ApplyOutput {
                    revision: cur_rev,
                    result: CommandResult::LeaseGrant {
                        id: *id,
                        ttl: granted,
                        revision: cur_rev,
                    },
                    events,
                })
            }
            StateMachineCommand::LeaseRevoke { id } => {
                let Some(lease) = inner.leases.remove(id) else {
                    return Err(MvccError::LeaseNotFound(*id));
                };
                let mut rev_slot: Option<i64> = None;
                let mut keys: Vec<Bytes> = lease.keys.into_iter().collect();
                keys.sort();
                for key in keys {
                    self.delete_single_key(
                        inner,
                        cur_rev,
                        &mut rev_slot,
                        &key,
                        emit_events,
                        &mut events,
                        &mut rev_refs,
                        batch_dirty,
                    )?;
                }
                let final_rev = rev_slot.unwrap_or(cur_rev);
                self.finish_events(inner, final_rev, rev_refs)?;
                Ok(ApplyOutput {
                    revision: final_rev,
                    result: CommandResult::LeaseRevoke {
                        revision: final_rev,
                    },
                    events,
                })
            }
            StateMachineCommand::Alarm {
                action,
                member_id,
                alarm,
            } => {
                let affected = match action {
                    AlarmAction::Get => inner
                        .alarms
                        .iter()
                        .copied()
                        .filter(|a| {
                            (*member_id == 0 || a.member_id == *member_id)
                                && (*alarm == AlarmType::None || a.alarm == *alarm)
                        })
                        .collect(),
                    AlarmAction::Activate => {
                        if *alarm != AlarmType::None {
                            let am = AlarmMember {
                                member_id: *member_id,
                                alarm: *alarm,
                            };
                            inner.alarms.insert(am);
                            vec![am]
                        } else {
                            Vec::new()
                        }
                    }
                    AlarmAction::Deactivate => {
                        let removed: Vec<AlarmMember> = inner
                            .alarms
                            .iter()
                            .copied()
                            .filter(|a| {
                                (*member_id == 0 || a.member_id == *member_id)
                                    && (*alarm == AlarmType::None || a.alarm == *alarm)
                            })
                            .collect();
                        for r in &removed {
                            inner.alarms.remove(r);
                        }
                        removed
                    }
                };
                let has_nospace = inner.alarms.iter().any(|a| a.alarm == AlarmType::NoSpace);
                self.has_nospace_alarm.store(has_nospace, Ordering::Release);
                Ok(ApplyOutput {
                    revision: cur_rev,
                    result: CommandResult::Alarm {
                        revision: cur_rev,
                        alarms: affected,
                    },
                    events,
                })
            }
            StateMachineCommand::Auth(auth_cmd) => {
                let auth_revision = inner.auth.apply(auth_cmd)?;
                self.auth_enabled
                    .store(inner.auth.enabled, Ordering::Release);
                Ok(ApplyOutput {
                    revision: cur_rev,
                    result: CommandResult::Auth {
                        revision: cur_rev,
                        auth_revision,
                    },
                    events,
                })
            }
        }
    }

    fn finish_events(
        &self,
        inner: &mut MvccInner,
        final_rev: i64,
        rev_refs: SmallVec<[RevEventRef; 1]>,
    ) -> Result<()> {
        if !rev_refs.is_empty() {
            self.current_rev.store(final_rev, Ordering::Release);
            inner.rev_events.push_back((final_rev, rev_refs));

            // Spill old rev_events in compact blocks so Watch replay metadata stays tiny in RAM.
            let block_sz = self.cfg.rev_event_block_size.max(16);
            if inner.rev_events.len() >= self.cfg.hot_rev_events_limit + block_sz {
                let mut block = Vec::with_capacity(block_sz);
                for _ in 0..block_sz {
                    if let Some(item) = inner.rev_events.pop_front() {
                        block.push(item);
                    }
                }
                if !block.is_empty() {
                    let min_rev = block[0].0;
                    let max_rev = block[block.len() - 1].0;
                    let encoded = encode_rev_block(&block);
                    let ptr = self
                        .cold
                        .append(&encoded)
                        .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
                    inner.rev_blocks.push_back(RevBlockMeta {
                        min_rev,
                        max_rev,
                        ptr,
                    });
                }
            }
        }
        Ok(())
    }

    #[inline]
    fn allocate_rev(cur_rev: i64, rev_slot: &mut Option<i64>) -> i64 {
        if let Some(r) = *rev_slot {
            r
        } else {
            let next = cur_rev + 1;
            *rev_slot = Some(next);
            next
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_put(
        &self,
        inner: &mut MvccInner,
        cur_rev: i64,
        rev_slot: &mut Option<i64>,
        p: &PutCmd,
        emit_events: bool,
        events: &mut SmallVec<[MvccEvent; 2]>,
        rev_refs: &mut SmallVec<[RevEventRef; 1]>,
        batch_dirty: &mut Vec<Bytes>,
    ) -> Result<PutOutput> {
        if p.key.is_empty() {
            return Err(MvccError::EmptyKey);
        }
        if p.ignore_value && !p.value.is_empty() {
            return Err(MvccError::ValueProvided);
        }
        if p.ignore_lease && p.lease != 0 {
            return Err(MvccError::LeaseProvided);
        }

        // Authoritative shadowing: if key was evicted to `PagedIndex`, load its `KeyHistory`
        // into `inner.keys` first so the new version preserves full MVCC version/history chain.
        if !inner.keys.contains_key(&p.key) && !inner.paged.is_empty() {
            if let Some((pk, phist)) = inner.paged.get(&p.key, self.cold.as_ref())? {
                inner.hot_ram_bytes += pk.len() + 64 + phist.ram_bytes();
                inner.keys.insert(pk, phist);
            }
        }

        // Reuse existing key Bytes if key already present (avoids extra heap alloc on overwrites!),
        // otherwise detach small keys from large parent network/WAL buffers!
        let (canonical_key, existing_hv) = match inner.keys.get_key_value(&p.key) {
            Some((k, h)) => (k.clone(), h.latest().cloned()),
            None => (detach_small(&p.key), None),
        };
        if (p.ignore_value || p.ignore_lease) && existing_hv.is_none() {
            return Err(MvccError::KeyNotFound);
        }

        let target_lease = if p.ignore_lease {
            existing_hv.as_ref().map_or(0, |e| e.lease)
        } else {
            p.lease
        };
        if target_lease != 0 && !inner.leases.contains_key(&target_lease) {
            return Err(MvccError::LeaseNotFound(target_lease));
        }

        let new_rev = Self::allocate_rev(cur_rev, rev_slot);

        let eff_spill_thresh = self.effective_large_value_threshold(inner);
        let value_slot = if p.ignore_value {
            existing_hv
                .as_ref()
                .map_or_else(|| ValueSlot::Inline(Bytes::new()), |e| e.value.clone())
        } else if !p.value.is_empty() && p.value.len() > eff_spill_thresh {
            if eff_spill_thresh == 0 && p.value.len() <= self.cfg.large_value_threshold {
                self.value_spills_under_pressure_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            let ptr = self
                .cold
                .append(&p.value)
                .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
            ValueSlot::Cold {
                ptr,
                len: p.value.len(),
            }
        } else {
            ValueSlot::Inline(detach_small(&p.value))
        };

        // Detach old lease if changed.
        if let Some(ref prev) = existing_hv {
            if prev.lease != 0 && prev.lease != target_lease {
                if let Some(old_l) = inner.leases.get_mut(&prev.lease) {
                    old_l.keys.remove(&canonical_key);
                }
            }
        }
        // Attach new lease.
        if target_lease != 0 {
            if let Some(new_l) = inner.leases.get_mut(&target_lease) {
                new_l.keys.insert(canonical_key.clone());
            }
        }

        let (create_rev, version) = match &existing_hv {
            Some(prev) => (prev.create_revision, prev.version + 1),
            None => (new_rev, 1),
        };

        let hist_val = HistValue {
            value: value_slot,
            create_revision: create_rev,
            mod_revision: new_rev,
            version,
            lease: target_lease,
        };
        let hot_entry = HotPointEntry::from_hist(&canonical_key, &hist_val);

        inner.logical_bytes += hist_val.logical_bytes();
        inner.hot_ram_bytes += hist_val.ram_bytes();
        let is_new_key = !inner.keys.contains_key(&canonical_key);
        if is_new_key {
            inner.hot_ram_bytes += canonical_key.len() + 64;
        }

        let hist = inner.keys.entry(canonical_key.clone()).or_default();
        hist.hot.push(HistoryEntry::Put(hist_val.clone()));
        let spilled_ram = hist.maybe_spill(self.cfg.hot_history_spill_len, self.cold.as_ref())?;
        inner.hot_ram_bytes = inner.hot_ram_bytes.saturating_sub(spilled_ram);

        // Update bounded 64-shard hot-key point cache.
        self.point_shard_insert_locked(canonical_key.clone(), hot_entry);

        batch_dirty.push(canonical_key.clone());
        rev_refs.push(RevEventRef {
            key: canonical_key.clone(),
            kind: EventKind::Put,
        });

        let prev_stored = if p.prev_kv || emit_events {
            match &existing_hv {
                Some(e) => Some(e.to_stored(&canonical_key, false, self.cold.as_ref())?),
                None => None,
            }
        } else {
            None
        };

        if emit_events {
            let stored = hist_val.to_stored(&canonical_key, false, self.cold.as_ref())?;
            events.push(MvccEvent {
                kind: EventKind::Put,
                kv: stored,
                prev_kv: prev_stored.clone(),
            });
        }

        Ok(PutOutput {
            revision: new_rev,
            prev_kv: if p.prev_kv { prev_stored } else { None },
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn delete_single_key(
        &self,
        inner: &mut MvccInner,
        cur_rev: i64,
        rev_slot: &mut Option<i64>,
        key: &Bytes,
        emit_events: bool,
        events: &mut SmallVec<[MvccEvent; 2]>,
        rev_refs: &mut SmallVec<[RevEventRef; 1]>,
        batch_dirty: &mut Vec<Bytes>,
    ) -> Result<Option<StoredKv>> {
        if !inner.keys.contains_key(key) && !inner.paged.is_empty() {
            if let Some((pk, phist)) = inner.paged.get(key, self.cold.as_ref())? {
                if phist.latest().is_some() {
                    inner.hot_ram_bytes += pk.len() + 64 + phist.ram_bytes();
                    inner.keys.insert(pk, phist);
                } else {
                    return Ok(None);
                }
            }
        }
        let Some((canonical_key, prev_hv)) = inner
            .keys
            .get_key_value(key)
            .and_then(|(k, h)| h.latest().map(|hv| (k.clone(), hv.clone())))
        else {
            return Ok(None);
        };
        let prev = prev_hv.to_stored(&canonical_key, false, self.cold.as_ref())?;
        let new_rev = Self::allocate_rev(cur_rev, rev_slot);

        if prev.lease != 0 {
            if let Some(l) = inner.leases.get_mut(&prev.lease) {
                l.keys.remove(&canonical_key);
            }
        }
        if let Some(hist) = inner.keys.get_mut(&canonical_key) {
            hist.hot.push(HistoryEntry::Delete {
                mod_revision: new_rev,
            });
            inner.logical_bytes += 16;
            inner.hot_ram_bytes += 16;
            let spilled_ram =
                hist.maybe_spill(self.cfg.hot_history_spill_len, self.cold.as_ref())?;
            inner.hot_ram_bytes = inner.hot_ram_bytes.saturating_sub(spilled_ram);
        }
        self.point_shard_remove_locked(&canonical_key);

        batch_dirty.push(canonical_key.clone());
        rev_refs.push(RevEventRef {
            key: canonical_key.clone(),
            kind: EventKind::Delete,
        });

        if emit_events {
            let del_kv = StoredKv {
                key: canonical_key,
                value: Bytes::new(),
                create_revision: 0,
                mod_revision: new_rev,
                version: 0,
                lease: 0,
            };
            events.push(MvccEvent {
                kind: EventKind::Delete,
                kv: del_kv,
                prev_kv: Some(prev.clone()),
            });
        }
        Ok(Some(prev))
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_delete(
        &self,
        inner: &mut MvccInner,
        cur_rev: i64,
        rev_slot: &mut Option<i64>,
        d: &DeleteRangeCmd,
        emit_events: bool,
        events: &mut SmallVec<[MvccEvent; 2]>,
        rev_refs: &mut SmallVec<[RevEventRef; 1]>,
        batch_dirty: &mut Vec<Bytes>,
    ) -> Result<DeleteRangeOutput> {
        if d.key.is_empty() {
            return Err(MvccError::EmptyKey);
        }
        let kr = KeyRange::from_etcd(d.key.clone(), d.range_end.clone());
        if kr.is_empty_range() {
            return Ok(DeleteRangeOutput {
                revision: rev_slot.unwrap_or(cur_rev),
                deleted: 0,
                prev_kvs: Vec::new(),
            });
        }

        let keys_to_delete: Vec<Bytes> = match &kr {
            KeyRange::Single(k) => {
                let exists = if let Some(h) = inner.keys.get(k) {
                    h.latest().is_some()
                } else if !inner.paged.is_empty() {
                    inner
                        .paged
                        .get(k, self.cold.as_ref())?
                        .is_some_and(|(_, h)| h.latest().is_some())
                } else {
                    false
                };
                if exists {
                    vec![k.clone()]
                } else {
                    Vec::new()
                }
            }
            _ => {
                if inner.paged.is_empty() {
                    inner
                        .keys
                        .range(kr.bounds())
                        .filter_map(|(k, h)| h.latest().map(|_| k.clone()))
                        .collect()
                } else {
                    let mut out = Vec::new();
                    let mut iter = MergedPagedIter::new(
                        &inner.keys,
                        &inner.paged,
                        kr.bounds(),
                        self.cold.as_ref(),
                        false,
                    )?;
                    while let Some((k, h)) = iter.next_entry()? {
                        if h.latest().is_some() {
                            out.push(k);
                        }
                    }
                    out
                }
            }
        };

        let mut prev_kvs = Vec::new();
        let mut deleted = 0i64;
        for k in keys_to_delete {
            if let Some(prev) = self.delete_single_key(
                inner,
                cur_rev,
                rev_slot,
                &k,
                emit_events,
                events,
                rev_refs,
                batch_dirty,
            )? {
                deleted += 1;
                if d.prev_kv {
                    prev_kvs.push(prev);
                }
            }
        }

        Ok(DeleteRangeOutput {
            revision: rev_slot.unwrap_or(cur_rev),
            deleted,
            prev_kvs,
        })
    }

    fn validate_txn_limits(t: &TxnCmd, max_ops: usize) -> Result<()> {
        let opc = t.compare.len().max(t.success.len()).max(t.failure.len());
        if opc > max_ops {
            return Err(MvccError::TooManyOps);
        }
        for c in &t.compare {
            if c.key.is_empty() {
                return Err(MvccError::EmptyKey);
            }
        }
        let rem = max_ops - opc;
        for op in t.success.iter().chain(t.failure.iter()) {
            match op {
                TxnOp::Range(r) => {
                    if r.key.is_empty() {
                        return Err(MvccError::EmptyKey);
                    }
                    if !(0..=2).contains(&r.sort_order) || !(0..=4).contains(&r.sort_target) {
                        return Err(MvccError::InvalidSortOption);
                    }
                }
                TxnOp::Put(p) => {
                    if p.key.is_empty() {
                        return Err(MvccError::EmptyKey);
                    }
                    if p.ignore_value && !p.value.is_empty() {
                        return Err(MvccError::ValueProvided);
                    }
                    if p.ignore_lease && p.lease != 0 {
                        return Err(MvccError::LeaseProvided);
                    }
                }
                TxnOp::DeleteRange(d) => {
                    if d.key.is_empty() {
                        return Err(MvccError::EmptyKey);
                    }
                }
                TxnOp::Txn(nested) => {
                    Self::validate_txn_limits(nested, rem)?;
                }
            }
        }
        Ok(())
    }

    /// Checks etcd's forbidden Put/Put duplicate and Put/Delete overlap rules across nested Txns.
    fn validate_txn_intervals(ops: &[TxnOp]) -> Result<(FxHashSet<Bytes>, Vec<KeyRange>)> {
        let mut dels: Vec<KeyRange> = Vec::new();
        for op in ops {
            if let TxnOp::DeleteRange(d) = op {
                dels.push(KeyRange::from_etcd(d.key.clone(), d.range_end.clone()));
            }
        }

        let mut puts: FxHashSet<Bytes> = FxHashSet::default();
        for op in ops {
            if let TxnOp::Txn(nested) = op {
                let (puts_then, dels_then) = Self::validate_txn_intervals(&nested.success)?;
                let (puts_else, dels_else) = Self::validate_txn_intervals(&nested.failure)?;
                for k in &puts_then {
                    if puts.contains(k) || dels.iter().any(|r| r.contains(k)) {
                        return Err(MvccError::DuplicateKeyInTxn);
                    }
                    puts.insert(k.clone());
                }
                for k in &puts_else {
                    if (puts.contains(k) && !puts_then.contains(k))
                        || dels.iter().any(|r| r.contains(k))
                    {
                        return Err(MvccError::DuplicateKeyInTxn);
                    }
                    puts.insert(k.clone());
                }
                dels.extend(dels_then);
                dels.extend(dels_else);
            }
        }

        for op in ops {
            if let TxnOp::Put(p) = op {
                if !puts.insert(p.key.clone()) || dels.iter().any(|r| r.contains(&p.key)) {
                    return Err(MvccError::DuplicateKeyInTxn);
                }
            }
        }
        Ok((puts, dels))
    }

    /// Evaluates ALL compares (including nested Txns) on the pre-txn snapshot state,
    /// matching etcd's `compareToPath` semantics exactly!
    fn compare_to_path(inner: &MvccInner, cold: &dyn ColdBackend, t: &TxnCmd) -> Result<Vec<bool>> {
        let mut ok = true;
        for c in &t.compare {
            if !Self::eval_compare(inner, cold, c)? {
                ok = false;
                break;
            }
        }
        let mut path = vec![ok];
        let ops = if ok { &t.success } else { &t.failure };
        for op in ops {
            if let TxnOp::Txn(nested) = op {
                path.extend(Self::compare_to_path(inner, cold, nested)?);
            }
        }
        Ok(path)
    }

    fn validate_txn_path(
        inner: &MvccInner,
        cold: &dyn ColdBackend,
        t: &TxnCmd,
        path: &[bool],
        cursor: &mut usize,
    ) -> Result<()> {
        let succeeded = path[*cursor];
        *cursor += 1;
        let ops = if succeeded { &t.success } else { &t.failure };
        for op in ops {
            match op {
                TxnOp::Put(p) => {
                    let exists = if let Some(h) = inner.keys.get(&p.key) {
                        h.latest().cloned()
                    } else if !inner.paged.is_empty() {
                        inner
                            .paged
                            .get(&p.key, cold)?
                            .and_then(|(_, h)| h.latest().cloned())
                    } else {
                        None
                    };
                    if (p.ignore_value || p.ignore_lease) && exists.is_none() {
                        return Err(MvccError::KeyNotFound);
                    }
                    let target_lease = if p.ignore_lease {
                        exists.as_ref().map_or(0, |e| e.lease)
                    } else {
                        p.lease
                    };
                    if target_lease != 0 && !inner.leases.contains_key(&target_lease) {
                        return Err(MvccError::LeaseNotFound(target_lease));
                    }
                }
                TxnOp::Txn(nested) => {
                    Self::validate_txn_path(inner, cold, nested, path, cursor)?;
                }
                TxnOp::Range(_) | TxnOp::DeleteRange(_) => {}
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_readonly_txn_with_path(
        inner: &MvccInner,
        cold: &dyn ColdBackend,
        cur_rev: i64,
        comp_rev: i64,
        t: &TxnCmd,
        path: &[bool],
        cursor: &mut usize,
        max_response_bytes: usize,
    ) -> Result<TxnOutput> {
        let succeeded = path[*cursor];
        *cursor += 1;
        let ops = if succeeded { &t.success } else { &t.failure };
        let mut responses = Vec::with_capacity(ops.len());
        for op in ops {
            match op {
                TxnOp::Range(r) => {
                    let out = Self::range_with_inner(
                        inner,
                        cold,
                        cur_rev,
                        comp_rev,
                        r,
                        max_response_bytes,
                    )?;
                    responses.push(TxnOpResult::Range(out));
                }
                TxnOp::Txn(nested) => {
                    let out = Self::exec_readonly_txn_with_path(
                        inner,
                        cold,
                        cur_rev,
                        comp_rev,
                        nested,
                        path,
                        cursor,
                        max_response_bytes,
                    )?;
                    responses.push(TxnOpResult::Txn(out));
                }
                TxnOp::Put(_) | TxnOp::DeleteRange(_) => {
                    return Err(MvccError::Codec("mutating op in readonly txn".into()));
                }
            }
        }
        Ok(TxnOutput {
            revision: cur_rev,
            succeeded,
            responses,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_txn_with_path(
        &self,
        inner: &mut MvccInner,
        cur_rev: i64,
        comp_rev: i64,
        rev_slot: &mut Option<i64>,
        t: &TxnCmd,
        path: &[bool],
        cursor: &mut usize,
        emit_events: bool,
        events: &mut SmallVec<[MvccEvent; 2]>,
        rev_refs: &mut SmallVec<[RevEventRef; 1]>,
        batch_dirty: &mut Vec<Bytes>,
    ) -> Result<TxnOutput> {
        let succeeded = path[*cursor];
        *cursor += 1;
        let ops = if succeeded { &t.success } else { &t.failure };

        let mut responses = Vec::with_capacity(ops.len());
        for op in ops {
            match op {
                TxnOp::Range(r) => {
                    let eff_rev = rev_slot.unwrap_or(cur_rev);
                    let out = Self::range_with_inner(
                        inner,
                        self.cold.as_ref(),
                        eff_rev,
                        comp_rev,
                        r,
                        self.max_range_response_bytes,
                    )?;
                    responses.push(TxnOpResult::Range(out));
                }
                TxnOp::Put(p) => {
                    let out = self.exec_put(
                        inner,
                        cur_rev,
                        rev_slot,
                        p,
                        emit_events,
                        events,
                        rev_refs,
                        batch_dirty,
                    )?;
                    responses.push(TxnOpResult::Put(out));
                }
                TxnOp::DeleteRange(d) => {
                    let out = self.exec_delete(
                        inner,
                        cur_rev,
                        rev_slot,
                        d,
                        emit_events,
                        events,
                        rev_refs,
                        batch_dirty,
                    )?;
                    responses.push(TxnOpResult::DeleteRange(out));
                }
                TxnOp::Txn(nested) => {
                    let out = self.exec_txn_with_path(
                        inner,
                        cur_rev,
                        comp_rev,
                        rev_slot,
                        nested,
                        path,
                        cursor,
                        emit_events,
                        events,
                        rev_refs,
                        batch_dirty,
                    )?;
                    responses.push(TxnOpResult::Txn(out));
                }
            }
        }

        Ok(TxnOutput {
            revision: rev_slot.unwrap_or(cur_rev),
            succeeded,
            responses,
        })
    }

    fn eval_compare(inner: &MvccInner, cold: &dyn ColdBackend, c: &CompareCmd) -> Result<bool> {
        let eval_single = |kv: Option<&HistValue>| -> Result<bool> {
            // Exact etcd semantics: comparing `Compare_VALUE` on a non-existent key ALWAYS returns false!
            if kv.is_none() && matches!(c.target, CompareTargetValue::Value(_)) {
                return Ok(false);
            }
            let ord = match &c.target {
                CompareTargetValue::Version(v) => kv.map_or(0, |k| k.version).cmp(v),
                CompareTargetValue::CreateRevision(v) => kv.map_or(0, |k| k.create_revision).cmp(v),
                CompareTargetValue::ModRevision(v) => kv.map_or(0, |k| k.mod_revision).cmp(v),
                CompareTargetValue::Lease(v) => kv.map_or(0, |k| k.lease).cmp(v),
                CompareTargetValue::Value(v) => match kv {
                    Some(k) => {
                        let cur = k.value.resolve(cold)?;
                        cur.as_ref().cmp(v.as_ref())
                    }
                    None => return Ok(false),
                },
            };
            Ok(match c.op {
                CompareOp::Equal => ord == std::cmp::Ordering::Equal,
                CompareOp::Greater => ord == std::cmp::Ordering::Greater,
                CompareOp::Less => ord == std::cmp::Ordering::Less,
                CompareOp::NotEqual => ord != std::cmp::Ordering::Equal,
            })
        };

        if c.range_end.is_empty() {
            let kv = if let Some(h) = inner.keys.get(&c.key) {
                h.latest().cloned()
            } else if !inner.paged.is_empty() {
                inner
                    .paged
                    .get(&c.key, cold)?
                    .and_then(|(_, h)| h.latest().cloned())
            } else {
                None
            };
            eval_single(kv.as_ref())
        } else {
            let kr = KeyRange::from_etcd(c.key.clone(), c.range_end.clone());
            let mut found_any = false;
            if inner.paged.is_empty() {
                for (_k, h) in inner.keys.range(kr.bounds()) {
                    if let Some(kv) = h.latest() {
                        found_any = true;
                        if !eval_single(Some(kv))? {
                            return Ok(false);
                        }
                    }
                }
            } else {
                let mut iter =
                    MergedPagedIter::new(&inner.keys, &inner.paged, kr.bounds(), cold, true)?;
                while let Some((_k, h)) = iter.next_entry()? {
                    if let Some(kv) = h.latest() {
                        found_any = true;
                        if !eval_single(Some(kv))? {
                            return Ok(false);
                        }
                    }
                }
            }
            if !found_any {
                eval_single(None)
            } else {
                Ok(true)
            }
        }
    }

    /// Retrieves historical Watch events for `range` with `revision >= start_rev`,
    /// seamlessly scanning both cold spilled `rev_blocks` and hot `rev_events`.
    pub fn events_since(&self, start_rev: i64, range: &KeyRange) -> Result<(i64, Vec<MvccEvent>)> {
        let inner = self.inner.read();
        let cur_rev = self.current_rev.load(Ordering::Acquire);
        let comp_rev = self.compacted_rev.load(Ordering::Acquire);
        if start_rev < comp_rev {
            return Err(MvccError::Compacted(comp_rev));
        }

        let mut out = Vec::new();
        let emit_rev = |rev: i64, refs: &[RevEventRef], out: &mut Vec<MvccEvent>| -> Result<()> {
            for r in refs {
                if !range.contains(&r.key) {
                    continue;
                }
                let hist_opt: Option<KeyHistory> = match inner.keys.get(&r.key) {
                    Some(h) => Some(h.clone()),
                    None if !inner.paged.is_empty() => {
                        inner.paged.get(&r.key, self.cold.as_ref())?.map(|(_, h)| h)
                    }
                    None => None,
                };
                let prev_kv = match &hist_opt {
                    Some(h) => match h.at_revision(rev - 1, self.cold.as_ref())? {
                        Some(hv) => Some(hv.to_stored(&r.key, false, self.cold.as_ref())?),
                        None => None,
                    },
                    None => None,
                };
                let kv = match r.kind {
                    EventKind::Put => match &hist_opt {
                        Some(h) => match h.at_revision(rev, self.cold.as_ref())? {
                            Some(hv) => hv.to_stored(&r.key, false, self.cold.as_ref())?,
                            None => StoredKv {
                                key: r.key.clone(),
                                value: Bytes::new(),
                                create_revision: rev,
                                mod_revision: rev,
                                version: 1,
                                lease: 0,
                            },
                        },
                        None => StoredKv {
                            key: r.key.clone(),
                            value: Bytes::new(),
                            create_revision: rev,
                            mod_revision: rev,
                            version: 1,
                            lease: 0,
                        },
                    },
                    EventKind::Delete => StoredKv {
                        key: r.key.clone(),
                        value: Bytes::new(),
                        create_revision: 0,
                        mod_revision: rev,
                        version: 0,
                        lease: 0,
                    },
                };
                out.push(MvccEvent {
                    kind: r.kind,
                    kv,
                    prev_kv,
                });
            }
            Ok(())
        };

        // 1. Scan cold rev_blocks overlapping `>= start_rev`.
        let bidx = inner.rev_blocks.partition_point(|b| b.max_rev < start_rev);
        for blk in inner.rev_blocks.iter().skip(bidx) {
            let raw = self
                .cold
                .read(blk.ptr)
                .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
            let entries = decode_rev_block(&raw)?;
            for (rev, refs) in entries {
                if rev >= start_rev {
                    emit_rev(rev, &refs, &mut out)?;
                }
            }
        }

        // 2. Scan hot rev_events tail.
        let idx = inner.rev_events.partition_point(|(r, _)| *r < start_rev);
        for (rev, refs) in inner.rev_events.iter().skip(idx) {
            emit_rev(*rev, refs, &mut out)?;
        }
        Ok((cur_rev, out))
    }

    /// Bounded revision-grouped historical event replay for `WatchHub` unsynced catch-up,
    /// seamlessly scanning both cold spilled `rev_blocks` and hot `rev_events`.
    ///
    /// Caps both matched revision batches (`max_matching_revs`) and total inspected revisions
    /// (`max_scan_revs`) so `inner.read()` stays short and never stalls the write hot path.
    /// Returns `(scanned_through_rev, current_rev, batches)`.
    pub fn events_batch(
        &self,
        start_rev: i64,
        range: &KeyRange,
        max_matching_revs: usize,
        max_scan_revs: usize,
    ) -> Result<EventsBatchResult> {
        let inner = self.inner.read();
        let cur_rev = self.current_rev.load(Ordering::Acquire);
        let comp_rev = self.compacted_rev.load(Ordering::Acquire);
        if start_rev < comp_rev {
            return Err(MvccError::Compacted(comp_rev));
        }
        if start_rev > cur_rev {
            return Ok((cur_rev.max(start_rev - 1), cur_rev, Vec::new()));
        }

        let max_batches = max_matching_revs.max(1);
        let max_scan = max_scan_revs.max(1);
        let mut batches: Vec<(i64, Vec<MvccEvent>)> = Vec::with_capacity(max_batches.min(64));
        let mut scanned_revs = 0usize;
        let mut last_scanned_rev = start_rev - 1;

        let build_rev_events = |rev: i64, refs: &[RevEventRef]| -> Result<Vec<MvccEvent>> {
            let mut rev_out = Vec::new();
            for r in refs {
                if !range.contains(&r.key) {
                    continue;
                }
                let hist_opt: Option<KeyHistory> = match inner.keys.get(&r.key) {
                    Some(h) => Some(h.clone()),
                    None if !inner.paged.is_empty() => {
                        inner.paged.get(&r.key, self.cold.as_ref())?.map(|(_, h)| h)
                    }
                    None => None,
                };
                let prev_kv = match &hist_opt {
                    Some(h) => match h.at_revision(rev - 1, self.cold.as_ref())? {
                        Some(hv) => Some(hv.to_stored(&r.key, false, self.cold.as_ref())?),
                        None => None,
                    },
                    None => None,
                };
                let kv = match r.kind {
                    EventKind::Put => match &hist_opt {
                        Some(h) => match h.at_revision(rev, self.cold.as_ref())? {
                            Some(hv) => hv.to_stored(&r.key, false, self.cold.as_ref())?,
                            None => StoredKv {
                                key: r.key.clone(),
                                value: Bytes::new(),
                                create_revision: rev,
                                mod_revision: rev,
                                version: 1,
                                lease: 0,
                            },
                        },
                        None => StoredKv {
                            key: r.key.clone(),
                            value: Bytes::new(),
                            create_revision: rev,
                            mod_revision: rev,
                            version: 1,
                            lease: 0,
                        },
                    },
                    EventKind::Delete => StoredKv {
                        key: r.key.clone(),
                        value: Bytes::new(),
                        create_revision: 0,
                        mod_revision: rev,
                        version: 0,
                        lease: 0,
                    },
                };
                rev_out.push(MvccEvent {
                    kind: r.kind,
                    kv,
                    prev_kv,
                });
            }
            Ok(rev_out)
        };

        // 1. Scan cold rev_blocks overlapping `>= start_rev`.
        let bidx = inner.rev_blocks.partition_point(|b| b.max_rev < start_rev);
        for blk in inner.rev_blocks.iter().skip(bidx) {
            let raw = self
                .cold
                .read(blk.ptr)
                .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
            let entries = decode_rev_block(&raw)?;
            for (rev, refs) in entries {
                if rev < start_rev {
                    continue;
                }
                let evs = build_rev_events(rev, &refs)?;
                last_scanned_rev = rev;
                scanned_revs += 1;
                if !evs.is_empty() {
                    batches.push((rev, evs));
                }
                if batches.len() >= max_batches || scanned_revs >= max_scan {
                    return Ok((last_scanned_rev, cur_rev, batches));
                }
            }
        }

        // 2. Scan hot rev_events tail.
        let idx = inner.rev_events.partition_point(|(r, _)| *r < start_rev);
        for (rev, refs) in inner.rev_events.iter().skip(idx) {
            let evs = build_rev_events(*rev, refs)?;
            last_scanned_rev = *rev;
            scanned_revs += 1;
            if !evs.is_empty() {
                batches.push((*rev, evs));
            }
            if batches.len() >= max_batches || scanned_revs >= max_scan {
                return Ok((last_scanned_rev, cur_rev, batches));
            }
        }

        // Exhausted all recorded revisions up through `cur_rev`.
        Ok((cur_rev.max(last_scanned_rev), cur_rev, batches))
    }

    pub fn lease_info(&self, id: i64) -> Option<LeaseInfo> {
        let inner = self.inner.read();
        let l = inner.leases.get(&id)?;
        let mut keys: Vec<Bytes> = l.keys.iter().cloned().collect();
        keys.sort();
        Some(LeaseInfo {
            id: l.id,
            granted_ttl: l.granted_ttl,
            keys,
        })
    }

    pub fn list_leases(&self) -> Vec<(i64, i64)> {
        let inner = self.inner.read();
        let mut out: Vec<(i64, i64)> = inner
            .leases
            .values()
            .map(|l| (l.id, l.granted_ttl))
            .collect();
        out.sort_by_key(|(id, _)| *id);
        out
    }

    /// Deterministic hash of MVCC key-values up to `rev` (or latest if `rev == 0`).
    pub fn hash_kv(&self, rev: i64) -> Result<(u32, i64, i64)> {
        let inner = self.inner.read();
        let cur_rev = self.current_rev.load(Ordering::Acquire);
        let comp_rev = self.compacted_rev.load(Ordering::Acquire);
        let target_rev = if rev <= 0 { cur_rev } else { rev };
        if target_rev > cur_rev {
            return Err(MvccError::FutureRev(cur_rev));
        }
        if target_rev < comp_rev {
            return Err(MvccError::Compacted(comp_rev));
        }
        let mut hasher = crc32fast::Hasher::new();
        if inner.paged.is_empty() {
            for (k, hist) in &inner.keys {
                if let Some(kv) = hist.at_revision(target_rev, self.cold.as_ref())? {
                    let val = kv.value.resolve(self.cold.as_ref())?;
                    hasher.update(&(k.len() as u32).to_le_bytes());
                    hasher.update(k);
                    hasher.update(&(val.len() as u32).to_le_bytes());
                    hasher.update(&val);
                    hasher.update(&kv.create_revision.to_le_bytes());
                    hasher.update(&kv.mod_revision.to_le_bytes());
                    hasher.update(&kv.version.to_le_bytes());
                    hasher.update(&kv.lease.to_le_bytes());
                }
            }
        } else {
            let mut iter = MergedPagedIter::new(
                &inner.keys,
                &inner.paged,
                (Bound::Unbounded, Bound::Unbounded),
                self.cold.as_ref(),
                false,
            )?;
            while let Some((k, hist)) = iter.next_entry()? {
                if let Some(kv) = hist.at_revision(target_rev, self.cold.as_ref())? {
                    let val = kv.value.resolve_uncached(self.cold.as_ref())?;
                    hasher.update(&(k.len() as u32).to_le_bytes());
                    hasher.update(&k);
                    hasher.update(&(val.len() as u32).to_le_bytes());
                    hasher.update(&val);
                    hasher.update(&kv.create_revision.to_le_bytes());
                    hasher.update(&kv.mod_revision.to_le_bytes());
                    hasher.update(&kv.version.to_le_bytes());
                    hasher.update(&kv.lease.to_le_bytes());
                }
            }
        }
        Ok((hasher.finalize(), cur_rev, comp_rev))
    }

    /// Captures a **non-blocking local full snapshot (`MVC3`)** into a `Bytes` buffer by
    /// streaming through [`Self::stream_local_full`].
    pub fn snapshot_local_full(&self) -> Result<CapturedLocalSnapshot> {
        let mut buf = Vec::with_capacity(64 * 1024);
        let (rev, referenced_cold_segs) = self.stream_local_full(&mut buf)?;
        Ok(CapturedLocalSnapshot {
            data: Bytes::from(buf),
            referenced_cold_segs,
            rev,
        })
    }

    /// Pins an exact point-in-time MVCC snapshot synchronously on the Raft apply thread
    /// (typically < 10 µs) BEFORE spawning an async streaming snapshot writer on another thread.
    pub fn begin_snapshot(
        self: &Arc<Self>,
        clear_dirty: bool,
        capture_dirty: bool,
    ) -> SnapshotPointInTime {
        let prev_active = self.active_snapshots.fetch_add(1, Ordering::AcqRel);
        let (
            snap_rev,
            comp_rev,
            logical_bytes,
            paged_runs,
            leases,
            alarms,
            auth_snap,
            rev_blocks,
            rev_events,
        ) = {
            let inner = self.inner.read();
            let rev = self.current_rev.load(Ordering::Acquire);
            if prev_active == 0 {
                self.snapshot_pin_rev.store(rev, Ordering::Release);
            } else {
                self.snapshot_pin_rev.fetch_min(rev, Ordering::AcqRel);
            }
            let comp = self.compacted_rev.load(Ordering::Acquire);
            let logical = inner.logical_bytes as u64;
            let pruns = inner.paged.runs.clone();
            let leases = snapshot_leases_vec(&inner.leases);
            let alarms: Vec<AlarmMember> = inner.alarms.iter().copied().collect();
            let auth_snap = inner.auth.clone();
            let rbs: Vec<RevBlockMeta> = inner
                .rev_blocks
                .iter()
                .filter(|b| b.max_rev <= rev)
                .cloned()
                .collect();
            let revs: Vec<(i64, SmallVec<[RevEventRef; 1]>)> = inner
                .rev_events
                .iter()
                .filter(|(r, _)| *r <= rev)
                .cloned()
                .collect();
            (
                rev, comp, logical, pruns, leases, alarms, auth_snap, rbs, revs,
            )
        };
        let dirty_keys = if capture_dirty {
            self.dirty_since_snap.lock().drain().collect()
        } else {
            if clear_dirty {
                self.dirty_since_snap.lock().clear();
            }
            Vec::new()
        };
        SnapshotPointInTime {
            store: Arc::clone(self),
            snap_rev,
            comp_rev,
            logical_bytes,
            paged_runs,
            leases,
            alarms,
            auth_snap,
            rev_blocks,
            rev_events,
            dirty_keys,
        }
    }

    /// Streams a **non-blocking local full snapshot (`MVC3`)** from a pre-pinned
    /// [`SnapshotPointInTime`] directly to `w` using O(64 KiB) RAM.
    pub fn stream_local_full_pinned<W: Write>(
        &self,
        pit: SnapshotPointInTime,
        w: &mut W,
    ) -> Result<(i64, FxHashSet<u32>)> {
        let res = self.write_local_full_inner(
            pit.snap_rev,
            pit.comp_rev,
            pit.logical_bytes,
            &pit.paged_runs,
            &pit.leases,
            &pit.alarms,
            &pit.auth_snap,
            &pit.rev_blocks,
            &pit.rev_events,
            w,
        );
        drop(pit);
        res
    }

    /// Streams a **non-blocking local full snapshot (`MVC3`)** directly to `w` using O(64 KiB)
    /// RAM regardless of database size. Includes `PagedIndex` SST run metadata + sentinel-framed
    /// `inner.keys` + leases/alarms/revlog/auth.
    pub fn stream_local_full<W: Write>(&self, w: &mut W) -> Result<(i64, FxHashSet<u32>)> {
        let _guard = self.enter_snapshot_pin();
        let (
            snap_rev,
            comp_rev,
            logical_bytes,
            paged_runs,
            leases,
            alarms,
            auth_snap,
            rev_blocks,
            rev_events,
        ) = {
            let inner = self.inner.read();
            let rev = self.current_rev.load(Ordering::Acquire);
            self.pin_rev_min(rev);
            let comp = self.compacted_rev.load(Ordering::Acquire);
            let logical = inner.logical_bytes as u64;
            let pruns = inner.paged.runs.clone();
            let leases = snapshot_leases_vec(&inner.leases);
            let alarms: Vec<AlarmMember> = inner.alarms.iter().copied().collect();
            let auth_snap = inner.auth.clone();
            let rbs: Vec<RevBlockMeta> = inner
                .rev_blocks
                .iter()
                .filter(|b| b.max_rev <= rev)
                .cloned()
                .collect();
            let revs: Vec<(i64, SmallVec<[RevEventRef; 1]>)> = inner
                .rev_events
                .iter()
                .filter(|(r, _)| *r <= rev)
                .cloned()
                .collect();
            (
                rev, comp, logical, pruns, leases, alarms, auth_snap, rbs, revs,
            )
        };
        self.dirty_since_snap.lock().clear();
        self.write_local_full_inner(
            snap_rev,
            comp_rev,
            logical_bytes,
            &paged_runs,
            &leases,
            &alarms,
            &auth_snap,
            &rev_blocks,
            &rev_events,
            w,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn write_local_full_inner<W: Write>(
        &self,
        snap_rev: i64,
        comp_rev: i64,
        logical_bytes: u64,
        paged_runs: &[PagedRun],
        leases: &[(i64, i64, Vec<Bytes>)],
        alarms: &[AlarmMember],
        auth_snap: &AuthState,
        rev_blocks: &[RevBlockMeta],
        rev_events: &[(i64, SmallVec<[RevEventRef; 1]>)],
        w: &mut W,
    ) -> Result<(i64, FxHashSet<u32>)> {
        // Ensure every referenced cold segment is durably synced BEFORE snapshot commit!
        self.cold
            .sync()
            .map_err(|e| MvccError::ColdStorage(e.to_string()))?;

        let mut referenced_segs = FxHashSet::default();
        for rb in rev_blocks {
            referenced_segs.insert(rb.ptr.seg_id);
        }
        for run in paged_runs {
            run.collect_referenced_segs(&mut referenced_segs);
        }

        w_raw(w, &SNAP_MAGIC_LOCAL_FULL_V3)?;
        w_i64(w, snap_rev)?;
        w_i64(w, comp_rev)?;
        w_u64(w, logical_bytes)?;
        write_paged_runs(paged_runs, w)?;

        // Micro-batch streaming scan of `inner.keys` (256 keys per lock grab, reused 16 KiB scratch!).
        let mut scratch = BytesMut::with_capacity(16 * 1024);
        let mut cursor: Option<Bytes> = None;

        loop {
            let chunk: Vec<(Bytes, KeyHistory)> = {
                let inner = self.inner.read();
                let range_iter = match &cursor {
                    None => inner.keys.range::<Bytes, _>(..),
                    Some(last) => inner
                        .keys
                        .range((Bound::Excluded(last.clone()), Bound::Unbounded)),
                };
                range_iter
                    .take(SNAP_MICRO_BATCH_KEYS)
                    .map(|(k, h)| (k.clone(), h.clone()))
                    .collect()
            };
            if chunk.is_empty() {
                break;
            }
            cursor = chunk.last().map(|(k, _)| k.clone());
            scratch.clear();
            for (k, hist) in chunk {
                let Some((chunks_at, hot_at)) =
                    filter_history_at_rev(&hist, snap_rev, self.cold.as_ref())?
                else {
                    continue;
                };
                for c in &chunks_at {
                    referenced_segs.insert(c.ptr.seg_id);
                    for ep in &c.external_val_ptrs {
                        referenced_segs.insert(ep.seg_id);
                    }
                }
                for e in &hot_at {
                    if let HistoryEntry::Put(hv) = e {
                        if let ValueSlot::Cold { ptr, .. } = hv.value {
                            referenced_segs.insert(ptr.seg_id);
                        }
                    }
                }
                scratch.put_u8(1); // key follows
                encode_local_key_history(&k, &chunks_at, &hot_at, &mut scratch);
            }
            if !scratch.is_empty() {
                w_raw(w, &scratch)?;
            }
        }
        w_u8(w, 0)?; // sentinel: end of mem_keys

        scratch.clear();
        encode_leases_alarms_revlog(leases, alarms, rev_blocks, rev_events, &mut scratch);
        if auth_snap.is_non_default() {
            auth_snap.encode_snapshot(&mut scratch);
        }
        w_raw(w, &scratch)?;

        self.force_full_snapshot.store(false, Ordering::Release);
        Ok((snap_rev, referenced_segs))
    }

    /// Captures a **non-blocking incremental local delta snapshot** from a pre-pinned
    /// [`SnapshotPointInTime`] so the captured revision matches `snap_idx` 1-to-1!
    pub fn snapshot_local_delta_pinned(
        &self,
        pit: SnapshotPointInTime,
    ) -> Result<CapturedLocalSnapshot> {
        let res = self.build_local_delta_inner(
            &pit.dirty_keys,
            pit.snap_rev,
            pit.comp_rev,
            &pit.leases,
            &pit.alarms,
            &pit.auth_snap,
            &pit.rev_blocks,
            &pit.rev_events,
        );
        drop(pit);
        res
    }

    /// Captures a **non-blocking incremental local delta snapshot** containing ONLY keys
    /// mutated since the previous snapshot! Typical size ~50–250 KB, < 1ms CPU!
    pub fn snapshot_local_delta(&self) -> Result<CapturedLocalSnapshot> {
        let _guard = self.enter_snapshot_pin();
        let dirty_keys: Vec<Bytes> = {
            let mut d = self.dirty_since_snap.lock();
            d.drain().collect()
        };
        let (snap_rev, comp_rev, leases, alarms, auth_snap, rev_blocks, rev_events) = {
            let inner = self.inner.read();
            let rev = self.current_rev.load(Ordering::Acquire);
            self.pin_rev_min(rev);
            let comp = self.compacted_rev.load(Ordering::Acquire);
            let leases = snapshot_leases_vec(&inner.leases);
            let alarms: Vec<AlarmMember> = inner.alarms.iter().copied().collect();
            let auth_snap = inner.auth.clone();
            let rbs: Vec<RevBlockMeta> = inner
                .rev_blocks
                .iter()
                .filter(|b| b.max_rev <= rev)
                .cloned()
                .collect();
            let revs: Vec<(i64, SmallVec<[RevEventRef; 1]>)> = inner
                .rev_events
                .iter()
                .filter(|(r, _)| *r <= rev)
                .cloned()
                .collect();
            (rev, comp, leases, alarms, auth_snap, rbs, revs)
        };
        self.build_local_delta_inner(
            &dirty_keys,
            snap_rev,
            comp_rev,
            &leases,
            &alarms,
            &auth_snap,
            &rev_blocks,
            &rev_events,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_local_delta_inner(
        &self,
        dirty_keys: &[Bytes],
        snap_rev: i64,
        comp_rev: i64,
        leases: &[(i64, i64, Vec<Bytes>)],
        alarms: &[AlarmMember],
        auth_snap: &AuthState,
        rev_blocks: &[RevBlockMeta],
        rev_events: &[(i64, SmallVec<[RevEventRef; 1]>)],
    ) -> Result<CapturedLocalSnapshot> {
        let mut referenced_segs = self.pinned_snapshot_segs.read().clone();
        for rb in rev_blocks {
            referenced_segs.insert(rb.ptr.seg_id);
        }

        let mut serialized = BytesMut::with_capacity(dirty_keys.len() * 128 + 1024);
        let mut entry_count = 0u32;

        for batch in dirty_keys.chunks(SNAP_MICRO_BATCH_KEYS) {
            let fetched: Vec<(Bytes, Option<KeyHistory>)> = {
                let inner = self.inner.read();
                let mut out = Vec::with_capacity(batch.len());
                for k in batch {
                    let h = if let Some(mh) = inner.keys.get(k) {
                        Some(mh.clone())
                    } else if !inner.paged.is_empty() {
                        inner.paged.get(k, self.cold.as_ref())?.map(|(_, ph)| ph)
                    } else {
                        None
                    };
                    out.push((k.clone(), h));
                }
                out
            };
            for (k, hist_opt) in fetched {
                let filtered = match hist_opt {
                    Some(h) => filter_history_at_rev(&h, snap_rev, self.cold.as_ref())?,
                    None => None,
                };
                match filtered {
                    Some((chunks_at, hot_at)) => {
                        for c in &chunks_at {
                            referenced_segs.insert(c.ptr.seg_id);
                            for ep in &c.external_val_ptrs {
                                referenced_segs.insert(ep.seg_id);
                            }
                        }
                        for e in &hot_at {
                            if let HistoryEntry::Put(hv) = e {
                                if let ValueSlot::Cold { ptr, .. } = hv.value {
                                    referenced_segs.insert(ptr.seg_id);
                                }
                            }
                        }
                        serialized.put_u8(1); // Present
                        encode_local_key_history(&k, &chunks_at, &hot_at, &mut serialized);
                    }
                    None => {
                        serialized.put_u8(0); // Removed
                        serialized.put_u32_le(k.len() as u32);
                        serialized.put_slice(&k);
                    }
                }
                entry_count += 1;
            }
        }

        self.cold
            .sync()
            .map_err(|e| MvccError::ColdStorage(e.to_string()))?;

        let mut buf = BytesMut::with_capacity(serialized.len() + 4096);
        buf.put_slice(&SNAP_MAGIC_LOCAL_DELTA);
        buf.put_i64_le(snap_rev);
        buf.put_i64_le(comp_rev);
        buf.put_u32_le(entry_count);
        buf.put_slice(&serialized);
        encode_leases_alarms_revlog(leases, alarms, rev_blocks, rev_events, &mut buf);
        if auth_snap.is_non_default() {
            auth_snap.encode_snapshot(&mut buf);
        }

        Ok(CapturedLocalSnapshot {
            data: buf.freeze(),
            referenced_cold_segs: referenced_segs,
            rev: snap_rev,
        })
    }

    /// Streams a deterministic **portable self-contained (`MVCS`)** snapshot from a pre-pinned
    /// [`SnapshotPointInTime`] so streaming Raft `InstallSnapshot` exports the exact state at
    /// `snap_idx` even while the Leader keeps applying new commits concurrently!
    pub fn stream_portable_snapshot_pinned<W: Write>(
        &self,
        pit: SnapshotPointInTime,
        w: &mut W,
    ) -> Result<PortableSnapMeta> {
        let res = self.write_portable_snapshot_inner(
            pit.snap_rev,
            pit.comp_rev,
            &pit.leases,
            &pit.alarms,
            &pit.auth_snap,
            w,
        );
        drop(pit);
        res
    }

    /// Streams a deterministic **portable self-contained (`MVCS`)** snapshot of the entire
    /// MVCC + Lease + Alarm + Auth state directly to `w` in O(64 KiB) RAM (resolving cold chunks
    /// and large values via `read_uncached` one entry at a time without polluting caches or
    /// building a full-DB `BytesMut`).
    ///
    /// Computes `PortableSnapMeta` (`revision`, `compact_revision`, live `key_count`, and
    /// `kv_hash` matching `hash_kv(revision)`) in the same single streaming pass.
    pub fn stream_portable_snapshot<W: Write>(&self, w: &mut W) -> Result<PortableSnapMeta> {
        let _guard = self.enter_snapshot_pin();
        let (snap_rev, comp_rev, leases, alarms, auth_snap) = {
            let inner = self.inner.read();
            let rev = self.current_rev.load(Ordering::Acquire);
            self.pin_rev_min(rev);
            let comp = self.compacted_rev.load(Ordering::Acquire);
            let leases = snapshot_leases_vec(&inner.leases);
            let alarms: Vec<AlarmMember> = inner.alarms.iter().copied().collect();
            let auth_snap = inner.auth.clone();
            (rev, comp, leases, alarms, auth_snap)
        };
        self.write_portable_snapshot_inner(snap_rev, comp_rev, &leases, &alarms, &auth_snap, w)
    }

    fn write_portable_snapshot_inner<W: Write>(
        &self,
        snap_rev: i64,
        comp_rev: i64,
        leases: &[(i64, i64, Vec<Bytes>)],
        alarms: &[AlarmMember],
        auth_snap: &AuthState,
        w: &mut W,
    ) -> Result<PortableSnapMeta> {
        w_raw(w, &SNAP_MAGIC_PORTABLE_STREAM)?;
        w_i64(w, snap_rev)?;
        w_i64(w, comp_rev)?;

        let mut hasher = crc32fast::Hasher::new();
        let mut live_key_count = 0u64;
        let mut cursor: Option<Bytes> = None;

        loop {
            let chunk: Vec<(Bytes, KeyHistory)> = {
                let inner = self.inner.read();
                let start = match &cursor {
                    None => Bound::Unbounded,
                    Some(last) => Bound::Excluded(last.clone()),
                };
                if inner.paged.is_empty() {
                    inner
                        .keys
                        .range((start, Bound::Unbounded))
                        .take(SNAP_MICRO_BATCH_KEYS)
                        .map(|(k, h)| (k.clone(), h.clone()))
                        .collect()
                } else {
                    let mut iter = MergedPagedIter::new(
                        &inner.keys,
                        &inner.paged,
                        (start, Bound::Unbounded),
                        self.cold.as_ref(),
                        false,
                    )?;
                    let mut out = Vec::with_capacity(SNAP_MICRO_BATCH_KEYS);
                    while out.len() < SNAP_MICRO_BATCH_KEYS {
                        match iter.next_entry()? {
                            Some(item) => out.push(item),
                            None => break,
                        }
                    }
                    out
                }
            };
            if chunk.is_empty() {
                break;
            }
            cursor = chunk.last().map(|(k, _)| k.clone());

            for (k, hist) in chunk {
                let Some((chunks_at, hot_at)) =
                    filter_history_at_rev(&hist, snap_rev, self.cold.as_ref())?
                else {
                    continue;
                };
                let mut all_entries = Vec::new();
                for cm in &chunks_at {
                    let raw = self
                        .cold
                        .read_uncached(cm.ptr)
                        .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
                    let decoded = decode_history_chunk(&raw)?;
                    for e in decoded {
                        if e.mod_revision() <= snap_rev {
                            all_entries.push(e);
                        }
                    }
                }
                all_entries.extend(hot_at);
                if all_entries.is_empty() {
                    continue;
                }

                w_u8(w, 1)?; // key follows
                w_bytes(w, &k)?;
                w_u32(w, all_entries.len() as u32)?;
                let last_idx = all_entries.len() - 1;
                for (i, e) in all_entries.iter().enumerate() {
                    match e {
                        HistoryEntry::Put(kv) => {
                            let val = kv.value.resolve_uncached(self.cold.as_ref())?;
                            w_u8(w, 1)?;
                            w_bytes(w, &val)?;
                            w_i64(w, kv.create_revision)?;
                            w_i64(w, kv.mod_revision)?;
                            w_i64(w, kv.version)?;
                            w_i64(w, kv.lease)?;
                            if i == last_idx {
                                live_key_count += 1;
                                hasher.update(&(k.len() as u32).to_le_bytes());
                                hasher.update(&k);
                                hasher.update(&(val.len() as u32).to_le_bytes());
                                hasher.update(&val);
                                hasher.update(&kv.create_revision.to_le_bytes());
                                hasher.update(&kv.mod_revision.to_le_bytes());
                                hasher.update(&kv.version.to_le_bytes());
                                hasher.update(&kv.lease.to_le_bytes());
                            }
                        }
                        HistoryEntry::Delete { mod_revision } => {
                            w_u8(w, 2)?;
                            w_i64(w, *mod_revision)?;
                        }
                    }
                }
            }
        }
        w_u8(w, 0)?; // sentinel: end of keys

        let mut tail = BytesMut::with_capacity(1024);
        encode_leases(leases, &mut tail);
        encode_alarms(alarms, &mut tail);
        if auth_snap.is_non_default() {
            auth_snap.encode_snapshot(&mut tail);
        }
        w_raw(w, &tail)?;

        Ok(PortableSnapMeta {
            revision: snap_rev,
            compact_revision: comp_rev,
            key_count: live_key_count,
            kv_hash: hasher.finalize(),
        })
    }

    /// Produces a deterministic **portable self-contained** binary snapshot of the entire
    /// MVCC + Lease + Alarm state (convenience wrapper over [`Self::stream_portable_snapshot`]).
    pub fn snapshot_bytes(&self) -> Bytes {
        let mut buf = Vec::with_capacity(64 * 1024);
        let _ = self.stream_portable_snapshot(&mut buf);
        Bytes::from(buf)
    }

    /// Builds a self-contained portable `MVCP` snapshot payload directly from an external
    /// point-in-time key-value export (e.g., `kvoxutl migrate` pulling from Go `etcd`).
    ///
    /// Returns `(mvcp_bytes, kv_hash)` where `kv_hash` matches `MvccStore::hash_kv(0)` once
    /// restored, and every key's `create_revision`, `mod_revision`, `version`, and active
    /// `lease` binding are preserved verbatim.
    pub fn build_portable_snapshot_from_kvs(
        revision: i64,
        compact_revision: i64,
        kvs: &[StoredKv],
        leases: &[(i64, i64)],
    ) -> Result<(Bytes, u32)> {
        Self::build_portable_snapshot_from_kvs_with_auth(
            revision,
            compact_revision,
            kvs,
            leases,
            None,
        )
    }

    /// Builds a self-contained portable `MVCP` snapshot payload with optional migrated RBAC
    /// [`AuthState`] (users, roles, permissions, and signing key).
    pub fn build_portable_snapshot_from_kvs_with_auth(
        revision: i64,
        compact_revision: i64,
        kvs: &[StoredKv],
        leases: &[(i64, i64)],
        auth: Option<&AuthState>,
    ) -> Result<(Bytes, u32)> {
        let snap_rev = revision.max(1);
        let comp_rev = compact_revision.clamp(0, snap_rev);

        // Build sorted unique key map (last occurrence wins if duplicate) and active lease map.
        let mut lease_map: BTreeMap<i64, (i64, Vec<Bytes>)> = BTreeMap::new();
        for &(id, ttl) in leases {
            if id != 0 && ttl > 0 {
                lease_map.insert(id, (ttl, Vec::new()));
            }
        }

        let mut sorted_kvs: BTreeMap<&[u8], &StoredKv> = BTreeMap::new();
        for kv in kvs {
            if !kv.key.is_empty() {
                sorted_kvs.insert(kv.key.as_ref(), kv);
            }
        }

        let mut keys_buf = BytesMut::with_capacity(sorted_kvs.len() * 64 + 256);
        let mut hasher = crc32fast::Hasher::new();

        for (&_kslice, &kv) in &sorted_kvs {
            // Only preserve lease attachment if the lease is still active in `lease_map`.
            let effective_lease = if kv.lease != 0 {
                if let Some((_ttl, attached)) = lease_map.get_mut(&kv.lease) {
                    attached.push(kv.key.clone());
                    kv.lease
                } else {
                    0
                }
            } else {
                0
            };

            let mod_rev = kv.mod_revision.clamp(1, snap_rev);
            let create_rev = kv.create_revision.clamp(1, mod_rev);
            let version = kv.version.max(1);

            keys_buf.put_u32_le(kv.key.len() as u32);
            keys_buf.put_slice(&kv.key);
            keys_buf.put_u32_le(1); // 1 history entry (point-in-time live value)
            keys_buf.put_u8(1); // Put
            keys_buf.put_u32_le(kv.value.len() as u32);
            keys_buf.put_slice(&kv.value);
            keys_buf.put_i64_le(create_rev);
            keys_buf.put_i64_le(mod_rev);
            keys_buf.put_i64_le(version);
            keys_buf.put_i64_le(effective_lease);

            // Compute exact `MvccStore::hash_kv` CRC32C digest over the restored live dataset.
            hasher.update(&(kv.key.len() as u32).to_le_bytes());
            hasher.update(&kv.key);
            hasher.update(&(kv.value.len() as u32).to_le_bytes());
            hasher.update(&kv.value);
            hasher.update(&create_rev.to_le_bytes());
            hasher.update(&mod_rev.to_le_bytes());
            hasher.update(&version.to_le_bytes());
            hasher.update(&effective_lease.to_le_bytes());
        }

        let lease_vec: Vec<(i64, i64, Vec<Bytes>)> = lease_map
            .into_iter()
            .map(|(id, (ttl, mut attached))| {
                attached.sort();
                (id, ttl, attached)
            })
            .collect();

        let mut buf = BytesMut::with_capacity(keys_buf.len() + 1024);
        buf.put_slice(&SNAP_MAGIC_PORTABLE);
        buf.put_i64_le(snap_rev);
        buf.put_i64_le(comp_rev);
        buf.put_u32_le(sorted_kvs.len() as u32);
        buf.put_slice(&keys_buf);
        encode_leases(&lease_vec, &mut buf);
        encode_alarms(&[], &mut buf);
        if let Some(a) = auth {
            if a.is_non_default() {
                a.encode_snapshot(&mut buf);
            }
        }
        Ok((buf.freeze(), hasher.finalize()))
    }

    /// Restores MVCC + Lease + Alarm + Auth state from an in-memory snapshot slice
    /// (`MVCC`, `MVCP`, `MVCS`, `MVC2`, or `MVC3`).
    pub fn restore_snapshot(&self, raw: &[u8]) -> Result<()> {
        let mut cursor = Cursor::new(raw);
        self.restore_snapshot_reader(&mut cursor)
    }

    /// Streams and restores MVCC + Lease + Alarm + Auth state from any `Read` source
    /// (`MVCC`, `MVCP`, `MVCS`, `MVC2`, or `MVC3`) in bounded RAM — automatically spilling
    /// values and flushing `inner.keys` into `PagedIndex` mid-restore when the snapshot
    /// exceeds the node's adaptive memory budget.
    pub fn restore_snapshot_reader<R: Read>(&self, r: &mut R) -> Result<()> {
        let mut magic = [0u8; 4];
        r.read_exact(&mut magic)
            .map_err(|e| MvccError::InvalidSnapshot(format!("snapshot too short: {e}")))?;

        if magic == SNAP_MAGIC_LOCAL_FULL {
            return self.restore_local_full_reader(r, false);
        }
        if magic == SNAP_MAGIC_LOCAL_FULL_V3 {
            return self.restore_local_full_reader(r, true);
        }
        let (has_alarms, sentinel_framed) = if magic == SNAP_MAGIC_PORTABLE_STREAM {
            (true, true)
        } else if magic == SNAP_MAGIC_PORTABLE {
            (true, false)
        } else if magic == SNAP_MAGIC_V1 {
            (false, false)
        } else {
            return Err(MvccError::InvalidSnapshot("bad magic".into()));
        };

        // Crash-atomic invariant: NEVER call `self.cold.clear()` here! Old on-disk local
        // snapshots may still reference existing cold segments until the caller atomically
        // commits a fresh local V3 snapshot and calls `set_pinned_snapshot_segs(...)`, which
        // triggers deferred `gc_cold_segments()` via `pending_gc`.
        let cur_rev = r_i64(r)?;
        let comp_rev = r_i64(r)?;
        let fixed_key_count = if sentinel_framed {
            None
        } else {
            Some(r_u32(r)? as usize)
        };

        let mut new_inner = MvccInner::new_with_cfg(&self.cfg);
        let mut new_points: Vec<FxHashMap<Bytes, HotPointEntry>> =
            (0..NUM_SHARDS).map(|_| FxHashMap::default()).collect();
        let mut new_point_bytes = 0usize;
        let mut new_point_complete = true;
        let soft_thresh = self.soft_pressure_threshold_bytes();
        let flush_thresh = self.paged_flush_threshold_bytes();

        let mut idx_read = 0usize;
        loop {
            if let Some(limit) = fixed_key_count {
                if idx_read >= limit {
                    break;
                }
            } else {
                let tag = r_u8(r)?;
                if tag == 0 {
                    break;
                }
                if tag != 1 {
                    return Err(MvccError::InvalidSnapshot(format!(
                        "unknown MVCS key tag {tag}"
                    )));
                }
            }
            idx_read += 1;

            let key = r_bytes(r)?;
            let entry_count = r_u32(r)? as usize;
            let mut hist = KeyHistory::default();
            new_inner.hot_ram_bytes += key.len() + 64;
            let spill_all_vals = new_inner.hot_ram_bytes + new_point_bytes >= soft_thresh;
            let eff_val_thresh = if spill_all_vals {
                0
            } else {
                self.cfg.large_value_threshold
            };

            for _ in 0..entry_count {
                match r_u8(r)? {
                    1 => {
                        let val_raw = r_bytes(r)?;
                        let create_revision = r_i64(r)?;
                        let mod_revision = r_i64(r)?;
                        let version = r_i64(r)?;
                        let lease = r_i64(r)?;
                        let value = if !val_raw.is_empty() && val_raw.len() > eff_val_thresh {
                            let ptr = self
                                .cold
                                .append(&val_raw)
                                .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
                            ValueSlot::Cold {
                                ptr,
                                len: val_raw.len(),
                            }
                        } else {
                            ValueSlot::Inline(val_raw)
                        };
                        let hv = HistValue {
                            value,
                            create_revision,
                            mod_revision,
                            version,
                            lease,
                        };
                        new_inner.logical_bytes += hv.logical_bytes();
                        new_inner.hot_ram_bytes += hv.ram_bytes();
                        hist.hot.push(HistoryEntry::Put(hv));
                    }
                    2 => {
                        let mod_revision = r_i64(r)?;
                        new_inner.logical_bytes += 16;
                        new_inner.hot_ram_bytes += 16;
                        hist.hot.push(HistoryEntry::Delete { mod_revision });
                    }
                    other => {
                        return Err(MvccError::InvalidSnapshot(format!(
                            "unknown history entry tag {other}"
                        )));
                    }
                }
                let spilled =
                    hist.maybe_spill(self.cfg.hot_history_spill_len, self.cold.as_ref())?;
                new_inner.hot_ram_bytes = new_inner.hot_ram_bytes.saturating_sub(spilled);
            }
            if let Some(latest) = hist.latest() {
                let entry = HotPointEntry::from_hist(&key, latest);
                let sz = entry.approx_bytes();
                if new_point_bytes + sz <= self.point_cache_max_bytes {
                    new_point_bytes += sz;
                    new_points[Self::shard_index(&key)].insert(key.clone(), entry);
                } else {
                    new_point_complete = false;
                }
            }
            new_inner.keys.insert(key, hist);

            // Spill to Hybrid `PagedIndex` mid-restore so restoring a DB >> RAM never OOMs!
            if new_inner.hot_ram_bytes + new_point_bytes >= flush_thresh
                && new_inner.keys.len() >= 128
            {
                let (freed, added) = new_inner
                    .paged
                    .flush_mem_map(&mut new_inner.keys, self.cold.as_ref())?;
                new_inner.hot_ram_bytes = new_inner.hot_ram_bytes.saturating_sub(freed) + added;
                self.paged_flushes_total.fetch_add(1, Ordering::Relaxed);
            }
        }

        new_inner.leases = r_leases(r)?;
        let mut tail = Vec::new();
        r.read_to_end(&mut tail)
            .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
        let mut pos = 0usize;
        if has_alarms && pos < tail.len() {
            new_inner.alarms = decode_alarms(&tail, &mut pos)?;
        }
        if pos + 4 <= tail.len() && tail[pos..pos + 4] == AUTH_SNAP_MAGIC {
            new_inner.auth = AuthState::decode_snapshot(&tail, &mut pos)?;
        }
        let has_nospace = new_inner
            .alarms
            .iter()
            .any(|a| a.alarm == AlarmType::NoSpace);
        let auth_enabled = new_inner.auth.enabled;

        let _ = self.cold.sync();
        let mut pinned = FxHashSet::default();
        for hist in new_inner.keys.values() {
            hist.collect_referenced_segs(&mut pinned);
        }
        new_inner.paged.collect_referenced_segs(&mut pinned);

        let mut inner = self.inner.write();
        self.apply_seq.fetch_add(1, Ordering::Release);
        *inner = new_inner;
        for (i, map) in new_points.into_iter().enumerate() {
            *self.point_shards[i].write() = map;
        }
        self.point_cache_bytes
            .store(new_point_bytes, Ordering::Release);
        self.point_cache_complete
            .store(new_point_complete, Ordering::Release);
        self.current_rev.store(cur_rev, Ordering::Release);
        self.compacted_rev.store(comp_rev, Ordering::Release);
        self.has_nospace_alarm.store(has_nospace, Ordering::Release);
        self.auth_enabled.store(auth_enabled, Ordering::Release);
        self.force_full_snapshot.store(true, Ordering::Release);
        self.pending_gc.store(true, Ordering::Release);
        self.dirty_since_snap.lock().clear();
        // Union old snapshot pins with newly written cold segments so a crash before the caller
        // persists the new local snapshot can STILL recover cleanly from the prior local snapshot!
        {
            let mut prev = self.pinned_snapshot_segs.write();
            prev.extend(pinned);
        }
        self.apply_seq.fetch_add(1, Ordering::Release);
        Ok(())
    }

    fn restore_local_full_reader<R: Read>(&self, r: &mut R, is_v3: bool) -> Result<()> {
        let cur_rev = r_i64(r)?;
        let comp_rev = r_i64(r)?;

        let mut new_inner = MvccInner::new_with_cfg(&self.cfg);
        let mut new_points: Vec<FxHashMap<Bytes, HotPointEntry>> =
            (0..NUM_SHARDS).map(|_| FxHashMap::default()).collect();
        let mut new_point_bytes = 0usize;
        let mut new_point_complete = true;
        let mut pinned = FxHashSet::default();

        if is_v3 {
            let saved_logical_bytes = r_u64(r)? as usize;
            let (runs, _paged_logical) = read_paged_runs(r)?;
            if !runs.is_empty() {
                new_point_complete = false;
            }
            new_inner.paged.runs = runs;
            new_inner.paged.recompute_meta_ram();
            new_inner.paged.collect_referenced_segs(&mut pinned);
            new_inner.hot_ram_bytes += new_inner.paged.total_meta_ram_bytes;

            loop {
                let tag = r_u8(r)?;
                if tag == 0 {
                    break;
                }
                if tag != 1 {
                    return Err(MvccError::InvalidSnapshot(format!(
                        "unknown MVC3 key tag {tag}"
                    )));
                }
                let (key, hist, _log_b, ram_b) = r_local_key_history(r)?;
                hist.collect_referenced_segs(&mut pinned);
                new_inner.hot_ram_bytes += ram_b + key.len() + 64;
                if let Some(latest) = hist.latest() {
                    let entry = HotPointEntry::from_hist(&key, latest);
                    let sz = entry.approx_bytes();
                    if new_point_bytes + sz <= self.point_cache_max_bytes {
                        new_point_bytes += sz;
                        new_points[Self::shard_index(&key)].insert(key.clone(), entry);
                    } else {
                        new_point_complete = false;
                    }
                }
                new_inner.keys.insert(key, hist);
            }
            new_inner.logical_bytes = saved_logical_bytes;
        } else {
            let key_count = r_u32(r)? as usize;
            for _ in 0..key_count {
                let (key, hist, log_b, ram_b) = r_local_key_history(r)?;
                hist.collect_referenced_segs(&mut pinned);
                new_inner.logical_bytes += log_b;
                new_inner.hot_ram_bytes += ram_b + key.len() + 64;
                if let Some(latest) = hist.latest() {
                    let entry = HotPointEntry::from_hist(&key, latest);
                    let sz = entry.approx_bytes();
                    if new_point_bytes + sz <= self.point_cache_max_bytes {
                        new_point_bytes += sz;
                        new_points[Self::shard_index(&key)].insert(key.clone(), entry);
                    } else {
                        new_point_complete = false;
                    }
                }
                new_inner.keys.insert(key, hist);
            }
        }

        let mut tail = Vec::new();
        r.read_to_end(&mut tail)
            .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
        let mut pos = 0usize;
        let (leases, alarms, rev_blocks, rev_events) =
            decode_leases_alarms_revlog(&tail, &mut pos)?;
        for rb in &rev_blocks {
            pinned.insert(rb.ptr.seg_id);
        }
        new_inner.leases = leases;
        new_inner.alarms = alarms;
        new_inner.rev_blocks = rev_blocks;
        new_inner.rev_events = rev_events;
        if pos + 4 <= tail.len() && tail[pos..pos + 4] == AUTH_SNAP_MAGIC {
            new_inner.auth = AuthState::decode_snapshot(&tail, &mut pos)?;
        }
        let has_nospace = new_inner
            .alarms
            .iter()
            .any(|a| a.alarm == AlarmType::NoSpace);
        let auth_enabled = new_inner.auth.enabled;

        let mut inner = self.inner.write();
        self.apply_seq.fetch_add(1, Ordering::Release);
        *inner = new_inner;
        for (i, map) in new_points.into_iter().enumerate() {
            *self.point_shards[i].write() = map;
        }
        self.point_cache_bytes
            .store(new_point_bytes, Ordering::Release);
        self.point_cache_complete
            .store(new_point_complete, Ordering::Release);
        self.current_rev.store(cur_rev, Ordering::Release);
        self.compacted_rev.store(comp_rev, Ordering::Release);
        self.has_nospace_alarm.store(has_nospace, Ordering::Release);
        self.auth_enabled.store(auth_enabled, Ordering::Release);
        self.force_full_snapshot.store(false, Ordering::Release);
        self.dirty_since_snap.lock().clear();
        *self.pinned_snapshot_segs.write() = pinned;
        self.apply_seq.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Applies an incremental local delta snapshot (`MVD2`) on top of an already-restored
    /// local full base snapshot (used during fast crash recovery!).
    pub fn apply_local_delta(&self, raw: &[u8]) -> Result<()> {
        if raw.len() < 24 || raw[0..4] != SNAP_MAGIC_LOCAL_DELTA {
            return Err(MvccError::InvalidSnapshot(
                "bad delta snapshot magic".into(),
            ));
        }
        let mut pos = 4usize;
        let cur_rev = snap_i64(raw, &mut pos)?;
        let comp_rev = snap_i64(raw, &mut pos)?;
        let entry_count = snap_u32(raw, &mut pos)? as usize;

        enum DeltaOp {
            Remove(Bytes),
            Set(Bytes, Box<KeyHistory>),
        }
        let mut ops = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            match snap_u8(raw, &mut pos)? {
                0 => {
                    let key = snap_bytes(raw, &mut pos)?;
                    ops.push(DeltaOp::Remove(key));
                }
                1 => {
                    let (key, hist, _, _) = decode_local_key_history(raw, &mut pos)?;
                    ops.push(DeltaOp::Set(key, Box::new(hist)));
                }
                other => {
                    return Err(MvccError::InvalidSnapshot(format!(
                        "unknown delta op tag {other}"
                    )));
                }
            }
        }
        let (leases, alarms, rev_blocks, rev_events) = decode_leases_alarms_revlog(raw, &mut pos)?;
        let auth_opt = if pos + 4 <= raw.len() && raw[pos..pos + 4] == AUTH_SNAP_MAGIC {
            Some(AuthState::decode_snapshot(raw, &mut pos)?)
        } else {
            None
        };
        let has_nospace = alarms.iter().any(|a| a.alarm == AlarmType::NoSpace);

        let mut inner = self.inner.write();
        self.apply_seq.fetch_add(1, Ordering::Release);
        for op in ops {
            match op {
                DeltaOp::Remove(k) => {
                    inner.keys.remove(&k);
                    self.point_shard_remove_locked(&k);
                }
                DeltaOp::Set(k, hist) => {
                    match hist.latest() {
                        Some(latest) => {
                            self.point_shard_insert_locked(
                                k.clone(),
                                HotPointEntry::from_hist(&k, latest),
                            );
                        }
                        None => {
                            self.point_shard_remove_locked(&k);
                        }
                    }
                    inner.keys.insert(k, *hist);
                }
            }
        }
        inner.leases = leases;
        inner.alarms = alarms;
        inner.rev_blocks = rev_blocks;
        inner.rev_events = rev_events;
        if let Some(auth_state) = auth_opt {
            self.auth_enabled
                .store(auth_state.enabled, Ordering::Release);
            inner.auth = auth_state;
        }

        // Recompute exact accounting + pinned segments (including `PagedIndex`).
        let mut log_b = 0usize;
        let mut ram_b = inner.paged.total_meta_ram_bytes;
        let mut pinned = self.pinned_snapshot_segs.read().clone();
        inner.paged.collect_referenced_segs(&mut pinned);
        for run in &inner.paged.runs {
            for b in &run.blocks {
                log_b += b.logical_bytes;
            }
        }
        for (k, hist) in &inner.keys {
            hist.collect_referenced_segs(&mut pinned);
            ram_b += k.len() + 64 + hist.ram_bytes();
            log_b += hist.logical_bytes();
        }
        for rb in &inner.rev_blocks {
            pinned.insert(rb.ptr.seg_id);
        }
        inner.logical_bytes = log_b;
        inner.hot_ram_bytes = ram_b;

        self.current_rev.store(cur_rev, Ordering::Release);
        self.compacted_rev.store(comp_rev, Ordering::Release);
        self.has_nospace_alarm.store(has_nospace, Ordering::Release);
        *self.pinned_snapshot_segs.write() = pinned;
        self.apply_seq.fetch_add(1, Ordering::Release);
        Ok(())
    }

    fn enter_snapshot_pin(&self) -> SnapshotPinGuard<'_> {
        self.active_snapshots.fetch_add(1, Ordering::AcqRel);
        SnapshotPinGuard { store: self }
    }

    fn pin_rev_min(&self, rev: i64) {
        let cur = self.snapshot_pin_rev.load(Ordering::Acquire);
        if cur == 0 {
            self.snapshot_pin_rev.store(rev, Ordering::Release);
        } else {
            self.snapshot_pin_rev.fetch_min(rev, Ordering::AcqRel);
        }
    }

    fn release_snapshot_pin(&self) {
        let prev = self.active_snapshots.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.snapshot_pin_rev.store(0, Ordering::Release);
            if self.pending_gc.swap(false, Ordering::AcqRel) {
                let _ = self.gc_cold_segments();
            }
            if self.pending_paged_flush.swap(false, Ordering::AcqRel) {
                let _ = self.relieve_memory_pressure(false);
            }
        }
    }
}

struct SnapshotPinGuard<'a> {
    store: &'a MvccStore,
}

impl Drop for SnapshotPinGuard<'_> {
    fn drop(&mut self) {
        self.store.release_snapshot_pin();
    }
}

fn set_txn_output_rev(out: &mut TxnOutput, rev: i64) {
    out.revision = rev;
    for r in &mut out.responses {
        match r {
            TxnOpResult::Range(ro) => ro.revision = rev,
            TxnOpResult::Put(po) => po.revision = rev,
            TxnOpResult::DeleteRange(do_) => do_.revision = rev,
            TxnOpResult::Txn(nested) => set_txn_output_rev(nested, rev),
        }
    }
}

fn filter_history_at_rev(
    hist: &KeyHistory,
    snap_rev: i64,
    cold: &dyn ColdBackend,
) -> Result<Option<(Vec<ColdChunkMeta>, Vec<HistoryEntry>)>> {
    let mut chunks: Vec<ColdChunkMeta> = Vec::new();
    let mut boundary_entries: Vec<HistoryEntry> = Vec::new();
    for c in &hist.cold_chunks {
        if c.max_rev <= snap_rev {
            chunks.push(c.clone());
        } else if c.min_rev <= snap_rev {
            // Chunk straddles `snap_rev` (created by a concurrent spill after snapshot pin):
            // include only its entries `<= snap_rev` ahead of `hot` to preserve exact history!
            let raw = cold
                .read_uncached(c.ptr)
                .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
            for e in decode_history_chunk(&raw)? {
                if e.mod_revision() <= snap_rev {
                    boundary_entries.push(e);
                }
            }
        }
    }
    let mut hot: Vec<HistoryEntry> = boundary_entries;
    for e in &hist.hot {
        if e.mod_revision() <= snap_rev {
            hot.push(e.clone());
        }
    }
    if chunks.is_empty() && hot.is_empty() {
        Ok(None)
    } else {
        Ok(Some((chunks, hot)))
    }
}

fn snapshot_leases_vec(leases: &FxHashMap<i64, LeaseRecord>) -> Vec<(i64, i64, Vec<Bytes>)> {
    let mut ids: Vec<i64> = leases.keys().copied().collect();
    ids.sort_unstable();
    ids.into_iter()
        .filter_map(|id| {
            let l = leases.get(&id)?;
            let mut ks: Vec<Bytes> = l.keys.iter().cloned().collect();
            ks.sort();
            Some((l.id, l.granted_ttl, ks))
        })
        .collect()
}

// ---- Binary codecs for ColdHistory chunks, RevBlocks, and Local/Portable Snapshots ----

pub(crate) fn encode_history_chunk(entries: &[HistoryEntry]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(entries.len() * 80 + 8);
    buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        match e {
            HistoryEntry::Put(hv) => {
                match &hv.value {
                    ValueSlot::Inline(val) => {
                        buf.push(1);
                        buf.extend_from_slice(&(val.len() as u32).to_le_bytes());
                        buf.extend_from_slice(val);
                    }
                    ValueSlot::Cold { ptr, len } => {
                        buf.push(3);
                        buf.extend_from_slice(&ptr.seg_id.to_le_bytes());
                        buf.extend_from_slice(&ptr.offset.to_le_bytes());
                        buf.extend_from_slice(&ptr.len.to_le_bytes());
                        buf.extend_from_slice(&(*len as u32).to_le_bytes());
                    }
                }
                buf.extend_from_slice(&hv.create_revision.to_le_bytes());
                buf.extend_from_slice(&hv.mod_revision.to_le_bytes());
                buf.extend_from_slice(&hv.version.to_le_bytes());
                buf.extend_from_slice(&hv.lease.to_le_bytes());
            }
            HistoryEntry::Delete { mod_revision } => {
                buf.push(2);
                buf.extend_from_slice(&mod_revision.to_le_bytes());
            }
        }
    }
    buf
}

pub(crate) fn decode_history_chunk(raw: &[u8]) -> Result<Vec<HistoryEntry>> {
    let mut pos = 0usize;
    let count = snap_u32(raw, &mut pos)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        match snap_u8(raw, &mut pos)? {
            1 => {
                let value = ValueSlot::Inline(snap_bytes(raw, &mut pos)?);
                let create_revision = snap_i64(raw, &mut pos)?;
                let mod_revision = snap_i64(raw, &mut pos)?;
                let version = snap_i64(raw, &mut pos)?;
                let lease = snap_i64(raw, &mut pos)?;
                out.push(HistoryEntry::Put(HistValue {
                    value,
                    create_revision,
                    mod_revision,
                    version,
                    lease,
                }));
            }
            3 => {
                let seg_id = snap_u32(raw, &mut pos)?;
                let offset = snap_u32(raw, &mut pos)?;
                let plen = snap_u32(raw, &mut pos)?;
                let len = snap_u32(raw, &mut pos)? as usize;
                let create_revision = snap_i64(raw, &mut pos)?;
                let mod_revision = snap_i64(raw, &mut pos)?;
                let version = snap_i64(raw, &mut pos)?;
                let lease = snap_i64(raw, &mut pos)?;
                out.push(HistoryEntry::Put(HistValue {
                    value: ValueSlot::Cold {
                        ptr: ColdPtr {
                            seg_id,
                            offset,
                            len: plen,
                        },
                        len,
                    },
                    create_revision,
                    mod_revision,
                    version,
                    lease,
                }));
            }
            2 => {
                let mod_revision = snap_i64(raw, &mut pos)?;
                out.push(HistoryEntry::Delete { mod_revision });
            }
            other => {
                return Err(MvccError::ColdStorage(format!(
                    "unknown cold history tag {other}"
                )));
            }
        }
    }
    Ok(out)
}

fn encode_rev_block(block: &[(i64, SmallVec<[RevEventRef; 1]>)]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(block.len() * 32 + 8);
    buf.extend_from_slice(&(block.len() as u32).to_le_bytes());
    for (rev, refs) in block {
        buf.extend_from_slice(&rev.to_le_bytes());
        buf.extend_from_slice(&(refs.len() as u32).to_le_bytes());
        for r in refs {
            buf.push(match r.kind {
                EventKind::Put => 1,
                EventKind::Delete => 2,
            });
            buf.extend_from_slice(&(r.key.len() as u32).to_le_bytes());
            buf.extend_from_slice(&r.key);
        }
    }
    buf
}

fn decode_rev_block(raw: &[u8]) -> Result<Vec<(i64, SmallVec<[RevEventRef; 1]>)>> {
    let mut pos = 0usize;
    let count = snap_u32(raw, &mut pos)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let rev = snap_i64(raw, &mut pos)?;
        let n = snap_u32(raw, &mut pos)? as usize;
        let mut refs = SmallVec::with_capacity(n);
        for _ in 0..n {
            let kind = match snap_u8(raw, &mut pos)? {
                1 => EventKind::Put,
                _ => EventKind::Delete,
            };
            let key = snap_bytes(raw, &mut pos)?;
            refs.push(RevEventRef { key, kind });
        }
        out.push((rev, refs));
    }
    Ok(out)
}

pub(crate) fn encode_local_key_history(
    key: &Bytes,
    chunks: &[ColdChunkMeta],
    hot: &[HistoryEntry],
    buf: &mut BytesMut,
) {
    buf.put_u32_le(key.len() as u32);
    buf.put_slice(key);
    buf.put_u32_le(chunks.len() as u32);
    for c in chunks {
        buf.put_i64_le(c.min_rev);
        buf.put_i64_le(c.max_rev);
        buf.put_u64_le(c.logical_bytes as u64);
        buf.put_u32_le(c.ptr.seg_id);
        buf.put_u32_le(c.ptr.offset);
        buf.put_u32_le(c.ptr.len);
        buf.put_u32_le(c.external_val_ptrs.len() as u32);
        for ep in &c.external_val_ptrs {
            buf.put_u32_le(ep.seg_id);
            buf.put_u32_le(ep.offset);
            buf.put_u32_le(ep.len);
        }
    }
    let hot_raw = encode_history_chunk(hot);
    buf.put_u32_le(hot_raw.len() as u32);
    buf.put_slice(&hot_raw);
}

pub(crate) fn decode_local_key_history(
    raw: &[u8],
    pos: &mut usize,
) -> Result<(Bytes, KeyHistory, usize, usize)> {
    let key = snap_bytes(raw, pos)?;
    let chunk_cnt = snap_u32(raw, pos)? as usize;
    let mut cold_chunks = SmallVec::with_capacity(chunk_cnt);
    let mut log_b = 0usize;
    let mut ram_b = 0usize;
    for _ in 0..chunk_cnt {
        let min_rev = snap_i64(raw, pos)?;
        let max_rev = snap_i64(raw, pos)?;
        let logical_bytes = snap_i64(raw, pos)? as usize;
        let seg_id = snap_u32(raw, pos)?;
        let offset = snap_u32(raw, pos)?;
        let len = snap_u32(raw, pos)?;
        let ext_cnt = snap_u32(raw, pos)? as usize;
        let mut external_val_ptrs = Vec::with_capacity(ext_cnt);
        for _ in 0..ext_cnt {
            external_val_ptrs.push(ColdPtr {
                seg_id: snap_u32(raw, pos)?,
                offset: snap_u32(raw, pos)?,
                len: snap_u32(raw, pos)?,
            });
        }
        log_b += logical_bytes;
        ram_b += 48 + external_val_ptrs.len() * 12;
        cold_chunks.push(ColdChunkMeta {
            min_rev,
            max_rev,
            logical_bytes,
            ptr: ColdPtr {
                seg_id,
                offset,
                len,
            },
            external_val_ptrs,
        });
    }
    let hot_len = snap_u32(raw, pos)? as usize;
    if *pos + hot_len > raw.len() {
        return Err(MvccError::InvalidSnapshot("eof reading hot entries".into()));
    }
    let hot_vec = decode_history_chunk(&raw[*pos..*pos + hot_len])?;
    *pos += hot_len;
    for e in &hot_vec {
        log_b += e.logical_bytes();
        ram_b += e.ram_bytes();
    }
    let hist = KeyHistory {
        cold_chunks,
        hot: SmallVec::from_vec(hot_vec),
    };
    Ok((key, hist, log_b, ram_b))
}

fn encode_leases(leases: &[(i64, i64, Vec<Bytes>)], buf: &mut BytesMut) {
    buf.put_u32_le(leases.len() as u32);
    for (id, ttl, keys) in leases {
        buf.put_i64_le(*id);
        buf.put_i64_le(*ttl);
        buf.put_u32_le(keys.len() as u32);
        for k in keys {
            buf.put_u32_le(k.len() as u32);
            buf.put_slice(k);
        }
    }
}

fn decode_leases(raw: &[u8], pos: &mut usize) -> Result<FxHashMap<i64, LeaseRecord>> {
    let lease_count = snap_u32(raw, pos)? as usize;
    let mut out = FxHashMap::default();
    for _ in 0..lease_count {
        let id = snap_i64(raw, pos)?;
        let granted_ttl = snap_i64(raw, pos)?;
        let kcount = snap_u32(raw, pos)? as usize;
        let mut keys = FxHashSet::default();
        for _ in 0..kcount {
            keys.insert(snap_bytes(raw, pos)?);
        }
        out.insert(
            id,
            LeaseRecord {
                id,
                granted_ttl,
                keys,
            },
        );
    }
    Ok(out)
}

fn encode_alarms(alarms: &[AlarmMember], buf: &mut BytesMut) {
    buf.put_u32_le(alarms.len() as u32);
    for a in alarms {
        buf.put_u64_le(a.member_id);
        buf.put_u8(a.alarm as u8);
    }
}

fn decode_alarms(raw: &[u8], pos: &mut usize) -> Result<BTreeSet<AlarmMember>> {
    let n = snap_u32(raw, pos)? as usize;
    let mut out = BTreeSet::new();
    for _ in 0..n {
        let member_id = snap_i64(raw, pos)? as u64;
        let alarm = AlarmType::from_u8(snap_u8(raw, pos)?);
        out.insert(AlarmMember { member_id, alarm });
    }
    Ok(out)
}

fn encode_leases_alarms_revlog(
    leases: &[(i64, i64, Vec<Bytes>)],
    alarms: &[AlarmMember],
    rev_blocks: &[RevBlockMeta],
    rev_events: &[(i64, SmallVec<[RevEventRef; 1]>)],
    buf: &mut BytesMut,
) {
    encode_leases(leases, buf);
    encode_alarms(alarms, buf);
    buf.put_u32_le(rev_blocks.len() as u32);
    for rb in rev_blocks {
        buf.put_i64_le(rb.min_rev);
        buf.put_i64_le(rb.max_rev);
        buf.put_u32_le(rb.ptr.seg_id);
        buf.put_u32_le(rb.ptr.offset);
        buf.put_u32_le(rb.ptr.len);
    }
    let rev_raw = encode_rev_block(rev_events);
    buf.put_u32_le(rev_raw.len() as u32);
    buf.put_slice(&rev_raw);
}

#[allow(clippy::type_complexity)]
fn decode_leases_alarms_revlog(
    raw: &[u8],
    pos: &mut usize,
) -> Result<(
    FxHashMap<i64, LeaseRecord>,
    BTreeSet<AlarmMember>,
    VecDeque<RevBlockMeta>,
    VecDeque<(i64, SmallVec<[RevEventRef; 1]>)>,
)> {
    let leases = decode_leases(raw, pos)?;
    let alarms = decode_alarms(raw, pos)?;
    let rb_cnt = snap_u32(raw, pos)? as usize;
    let mut rev_blocks = VecDeque::with_capacity(rb_cnt);
    for _ in 0..rb_cnt {
        rev_blocks.push_back(RevBlockMeta {
            min_rev: snap_i64(raw, pos)?,
            max_rev: snap_i64(raw, pos)?,
            ptr: ColdPtr {
                seg_id: snap_u32(raw, pos)?,
                offset: snap_u32(raw, pos)?,
                len: snap_u32(raw, pos)?,
            },
        });
    }
    let re_len = snap_u32(raw, pos)? as usize;
    if *pos + re_len > raw.len() {
        return Err(MvccError::InvalidSnapshot("eof reading rev_events".into()));
    }
    let rev_events = VecDeque::from(decode_rev_block(&raw[*pos..*pos + re_len])?);
    *pos += re_len;
    Ok((leases, alarms, rev_blocks, rev_events))
}

fn snap_u8(raw: &[u8], pos: &mut usize) -> Result<u8> {
    if *pos >= raw.len() {
        return Err(MvccError::InvalidSnapshot("eof reading u8".into()));
    }
    let v = raw[*pos];
    *pos += 1;
    Ok(v)
}

fn snap_u32(raw: &[u8], pos: &mut usize) -> Result<u32> {
    if *pos + 4 > raw.len() {
        return Err(MvccError::InvalidSnapshot("eof reading u32".into()));
    }
    let v = u32::from_le_bytes(raw[*pos..*pos + 4].try_into().unwrap_or([0; 4]));
    *pos += 4;
    Ok(v)
}

fn snap_i64(raw: &[u8], pos: &mut usize) -> Result<i64> {
    if *pos + 8 > raw.len() {
        return Err(MvccError::InvalidSnapshot("eof reading i64".into()));
    }
    let v = i64::from_le_bytes(raw[*pos..*pos + 8].try_into().unwrap_or([0; 8]));
    *pos += 8;
    Ok(v)
}

fn snap_bytes(raw: &[u8], pos: &mut usize) -> Result<Bytes> {
    let len = snap_u32(raw, pos)? as usize;
    if *pos + len > raw.len() {
        return Err(MvccError::InvalidSnapshot("eof reading bytes".into()));
    }
    let b = Bytes::copy_from_slice(&raw[*pos..*pos + len]);
    *pos += len;
    Ok(b)
}

// ---- Streaming Read / Write codec helpers (O(1) RAM) ----

fn w_raw<W: Write>(w: &mut W, bytes: &[u8]) -> Result<()> {
    w.write_all(bytes)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))
}

fn w_u8<W: Write>(w: &mut W, v: u8) -> Result<()> {
    w_raw(w, &[v])
}

fn w_u32<W: Write>(w: &mut W, v: u32) -> Result<()> {
    w_raw(w, &v.to_le_bytes())
}

fn w_i64<W: Write>(w: &mut W, v: i64) -> Result<()> {
    w_raw(w, &v.to_le_bytes())
}

fn w_u64<W: Write>(w: &mut W, v: u64) -> Result<()> {
    w_raw(w, &v.to_le_bytes())
}

fn w_bytes<W: Write>(w: &mut W, b: &[u8]) -> Result<()> {
    w_u32(w, b.len() as u32)?;
    w_raw(w, b)
}

fn r_u8<R: Read>(r: &mut R) -> Result<u8> {
    let mut buf = [0u8; 1];
    r.read_exact(&mut buf)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
    Ok(buf[0])
}

fn r_u32<R: Read>(r: &mut R) -> Result<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
    Ok(u32::from_le_bytes(buf))
}

fn r_i64<R: Read>(r: &mut R) -> Result<i64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
    Ok(i64::from_le_bytes(buf))
}

fn r_u64<R: Read>(r: &mut R) -> Result<u64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
    Ok(u64::from_le_bytes(buf))
}

fn r_bytes<R: Read>(r: &mut R) -> Result<Bytes> {
    let len = r_u32(r)? as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
    Ok(Bytes::from(buf))
}

fn r_leases<R: Read>(r: &mut R) -> Result<FxHashMap<i64, LeaseRecord>> {
    let lease_count = r_u32(r)? as usize;
    let mut out = FxHashMap::default();
    for _ in 0..lease_count {
        let id = r_i64(r)?;
        let granted_ttl = r_i64(r)?;
        let kcount = r_u32(r)? as usize;
        let mut keys = FxHashSet::default();
        for _ in 0..kcount {
            keys.insert(r_bytes(r)?);
        }
        out.insert(
            id,
            LeaseRecord {
                id,
                granted_ttl,
                keys,
            },
        );
    }
    Ok(out)
}

fn r_local_key_history<R: Read>(r: &mut R) -> Result<(Bytes, KeyHistory, usize, usize)> {
    let key = r_bytes(r)?;
    let chunk_cnt = r_u32(r)? as usize;
    let mut cold_chunks = SmallVec::with_capacity(chunk_cnt);
    let mut log_b = 0usize;
    let mut ram_b = 0usize;
    for _ in 0..chunk_cnt {
        let min_rev = r_i64(r)?;
        let max_rev = r_i64(r)?;
        let logical_bytes = r_u64(r)? as usize;
        let seg_id = r_u32(r)?;
        let offset = r_u32(r)?;
        let len = r_u32(r)?;
        let ext_cnt = r_u32(r)? as usize;
        let mut external_val_ptrs = Vec::with_capacity(ext_cnt);
        for _ in 0..ext_cnt {
            external_val_ptrs.push(ColdPtr {
                seg_id: r_u32(r)?,
                offset: r_u32(r)?,
                len: r_u32(r)?,
            });
        }
        log_b += logical_bytes;
        ram_b += 48 + external_val_ptrs.len() * 12;
        cold_chunks.push(ColdChunkMeta {
            min_rev,
            max_rev,
            logical_bytes,
            ptr: ColdPtr {
                seg_id,
                offset,
                len,
            },
            external_val_ptrs,
        });
    }
    let hot_raw = r_bytes(r)?;
    let hot_vec = decode_history_chunk(&hot_raw)?;
    for e in &hot_vec {
        log_b += e.logical_bytes();
        ram_b += e.ram_bytes();
    }
    let hist = KeyHistory {
        cold_chunks,
        hot: SmallVec::from_vec(hot_vec),
    };
    Ok((key, hist, log_b, ram_b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_range::prefix_end;
    use kvox_storage::{ColdLogConfig, DiskColdLog, SyncMode};
    use proptest::prelude::*;
    use tempfile::tempdir;

    fn put_cmd(k: &'static [u8], v: &'static [u8]) -> StateMachineCommand {
        StateMachineCommand::Put(PutCmd {
            key: Bytes::from_static(k),
            value: Bytes::from_static(v),
            lease: 0,
            prev_kv: true,
            ignore_value: false,
            ignore_lease: false,
        })
    }

    fn range_single(k: &'static [u8], rev: i64) -> RangeCmd {
        RangeCmd {
            key: Bytes::from_static(k),
            range_end: Bytes::new(),
            limit: 0,
            revision: rev,
            sort_order: 0,
            sort_target: 0,
            keys_only: false,
            count_only: false,
            min_mod_revision: 0,
            max_mod_revision: 0,
            min_create_revision: 0,
            max_create_revision: 0,
        }
    }

    #[test]
    fn test_mvcc_put_range_history_compact_delete() {
        let store = MvccStore::new();
        assert_eq!(store.current_revision(), 1);

        let r1 = store.apply(&put_cmd(b"a", b"v1")).expect("put v1");
        assert_eq!(r1.revision, 2);
        let r2 = store.apply(&put_cmd(b"a", b"v2")).expect("put v2");
        assert_eq!(r2.revision, 3);
        let r3 = store.apply(&put_cmd(b"b", b"vb")).expect("put b");
        assert_eq!(r3.revision, 4);

        let hist = store.range(&range_single(b"a", 2)).expect("range rev 2");
        assert_eq!(hist.kvs.len(), 1);
        assert_eq!(hist.kvs[0].value, Bytes::from_static(b"v1"));
        assert_eq!(hist.kvs[0].version, 1);

        let latest = store.range(&range_single(b"a", 0)).expect("range latest");
        assert_eq!(latest.kvs[0].value, Bytes::from_static(b"v2"));
        assert_eq!(latest.kvs[0].version, 2);
        assert_eq!(latest.kvs[0].create_revision, 2);
        assert_eq!(latest.kvs[0].mod_revision, 3);

        let d0 = store
            .apply(&StateMachineCommand::DeleteRange(DeleteRangeCmd {
                key: Bytes::from_static(b"missing"),
                range_end: Bytes::new(),
                prev_kv: false,
            }))
            .expect("delete missing");
        assert_eq!(d0.revision, 4);

        store
            .apply(&StateMachineCommand::Compact { revision: 3 })
            .expect("compact 3");
        assert_eq!(
            store.range(&range_single(b"a", 2)).unwrap_err(),
            MvccError::Compacted(3)
        );
        let at3 = store.range(&range_single(b"a", 3)).expect("range rev 3");
        assert_eq!(at3.kvs[0].value, Bytes::from_static(b"v2"));

        let pref = store
            .range(&RangeCmd {
                key: Bytes::from_static(b"a"),
                range_end: prefix_end(b"a"),
                limit: 0,
                revision: 0,
                sort_order: 0,
                sort_target: 0,
                keys_only: false,
                count_only: false,
                min_mod_revision: 0,
                max_mod_revision: 0,
                min_create_revision: 0,
                max_create_revision: 0,
            })
            .expect("prefix");
        assert_eq!(pref.count, 1);
    }

    #[test]
    fn test_tiered_cold_history_large_values_compact_defrag_and_delta_snap() {
        let dir = tempdir().expect("tempdir");
        let mut ccfg = ColdLogConfig::new(dir.path(), SyncMode::Fsync);
        ccfg.segment_bytes = 4096;
        ccfg.cache_bytes = 8192;
        let cold = Arc::new(DiskColdLog::open(ccfg.clone()).expect("open cold"));
        let mcfg = MvccConfig {
            large_value_threshold: 256,
            hot_history_spill_len: 4,
            hot_rev_events_limit: 8,
            rev_event_block_size: 4,
            ..MvccConfig::default()
        };
        let store = MvccStore::with_cold_backend(cold.clone(), mcfg.clone());

        // Write 50 versions of a hot key + 5 large values (>256B) to force cold spills & rotations.
        for i in 1..=50i64 {
            store
                .apply(&StateMachineCommand::Put(PutCmd {
                    key: Bytes::from_static(b"hot/k"),
                    value: Bytes::from(format!("val-{i:04}")),
                    lease: 0,
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                }))
                .expect("put hot");
        }
        let big_payload = Bytes::from(vec![0x5Au8; 1024]);
        store
            .apply(&StateMachineCommand::Put(PutCmd {
                key: Bytes::from_static(b"big/obj"),
                value: big_payload.clone(),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .expect("put big");

        // Verify historical read from spilled cold chunks AND fast read of large cold value!
        let hist_10 = store.range(&range_single(b"hot/k", 11)).expect("rev 11");
        assert_eq!(hist_10.kvs[0].value, Bytes::from_static(b"val-0010"));
        let (_, big_got) = store.fast_point_read_slice(b"big/obj").expect("fast big");
        assert_eq!(big_got.expect("big some").value, big_payload);

        // Verify historical Watch replay across spilled rev_blocks!
        let (_, evs) = store
            .events_since(5, &KeyRange::single(Bytes::from_static(b"hot/k")))
            .expect("events_since");
        assert_eq!(evs.len(), 47); // revs 5..=51

        // Capture local full snapshot, mutate more keys, capture incremental local delta!
        let full_snap = store.snapshot_local_full().expect("local full");
        store.set_pinned_snapshot_segs(full_snap.referenced_cold_segs.clone());

        store.apply(&put_cmd(b"delta/k1", b"dv1")).expect("put d1");
        store
            .apply(&put_cmd(b"hot/k", b"val-after-full"))
            .expect("put d2");
        let delta_snap = store.snapshot_local_delta().expect("local delta");

        // Restore full + delta into a fresh MvccStore sharing the same DiskColdLog -> exact hash!
        let (h_orig, r_orig, _) = store.hash_kv(0).expect("hash orig");
        let restored = MvccStore::with_cold_backend(cold.clone(), mcfg.clone());
        restored
            .restore_snapshot(&full_snap.data)
            .expect("restore full");
        restored
            .apply_local_delta(&delta_snap.data)
            .expect("apply delta");
        let (h_rest, r_rest, _) = restored.hash_kv(0).expect("hash rest");
        assert_eq!(h_orig, h_rest);
        assert_eq!(r_orig, r_rest);
        assert_eq!(
            restored
                .range(&range_single(b"hot/k", 11))
                .expect("hist after restore")
                .kvs[0]
                .value,
            Bytes::from_static(b"val-0010")
        );
        assert_eq!(
            restored
                .range(&range_single(b"delta/k1", 0))
                .expect("delta k1")
                .kvs[0]
                .value,
            Bytes::from_static(b"dv1")
        );

        // Compact + Defragment must reclaim cold disk space while preserving latest keys!
        let cur = store.current_revision();
        let bytes_before = store.cold_disk_bytes();
        store
            .apply(&StateMachineCommand::Compact { revision: cur })
            .expect("compact");
        store.defragment().expect("defrag");
        let bytes_after = store.cold_disk_bytes();
        assert!(
            bytes_after < bytes_before,
            "expected defragment to shrink cold bytes ({bytes_before} -> {bytes_after})"
        );
        assert_eq!(
            store
                .range(&range_single(b"big/obj", 0))
                .expect("big after defrag")
                .kvs[0]
                .value,
            big_payload
        );
    }

    #[test]
    fn test_k8s_txn_compare_value_missing_key_and_alarms() {
        let store = MvccStore::new();
        // Compare VALUE != "foo" on missing key MUST evaluate to FALSE (exact etcd semantics!).
        let txn = TxnCmd {
            compare: vec![CompareCmd {
                op: CompareOp::NotEqual,
                key: Bytes::from_static(b"nonexistent"),
                range_end: Bytes::new(),
                target: CompareTargetValue::Value(Bytes::from_static(b"foo")),
            }],
            success: vec![TxnOp::Range(range_single(b"nonexistent", 0))],
            failure: vec![TxnOp::Range(range_single(b"nonexistent", 0))],
        };
        assert!(txn.is_readonly());
        let ro_out = store.eval_readonly_txn(&txn).expect("readonly txn");
        assert!(!ro_out.succeeded);

        // Test Alarm activate -> get -> deactivate!
        assert!(!store.has_nospace_alarm());
        store
            .apply(&StateMachineCommand::Alarm {
                action: AlarmAction::Activate,
                member_id: 1,
                alarm: AlarmType::NoSpace,
            })
            .expect("activate");
        assert!(store.has_nospace_alarm());
        assert_eq!(store.alarms().len(), 1);
        store
            .apply(&StateMachineCommand::Alarm {
                action: AlarmAction::Deactivate,
                member_id: 0,
                alarm: AlarmType::NoSpace,
            })
            .expect("deactivate");
        assert!(!store.has_nospace_alarm());
        assert!(store.alarms().is_empty());
    }

    #[test]
    fn test_txn_cas_and_single_revision_and_lease_revoke() {
        let store = MvccStore::new();
        store
            .apply(&StateMachineCommand::LeaseGrant { id: 42, ttl: 10 })
            .expect("grant");

        let txn = StateMachineCommand::Txn(TxnCmd {
            compare: vec![CompareCmd {
                op: CompareOp::Equal,
                key: Bytes::from_static(b"k1"),
                range_end: Bytes::new(),
                target: CompareTargetValue::Version(0),
            }],
            success: vec![
                TxnOp::Put(PutCmd {
                    key: Bytes::from_static(b"k1"),
                    value: Bytes::from_static(b"1"),
                    lease: 42,
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                }),
                TxnOp::Put(PutCmd {
                    key: Bytes::from_static(b"k2"),
                    value: Bytes::from_static(b"2"),
                    lease: 42,
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                }),
            ],
            failure: vec![],
        });
        let out = store.apply(&txn).expect("txn");
        assert_eq!(out.revision, 2);
        assert_eq!(out.events.len(), 2);
        assert_eq!(
            store.range(&range_single(b"k1", 0)).expect("k1").kvs[0].mod_revision,
            2
        );
        assert_eq!(
            store.range(&range_single(b"k2", 0)).expect("k2").kvs[0].mod_revision,
            2
        );

        let rev_out = store
            .apply(&StateMachineCommand::LeaseRevoke { id: 42 })
            .expect("revoke");
        assert_eq!(rev_out.revision, 3);
        assert_eq!(rev_out.events.len(), 2);
        assert!(store
            .range(&range_single(b"k1", 0))
            .expect("k1")
            .kvs
            .is_empty());
        assert!(store
            .range(&range_single(b"k2", 0))
            .expect("k2")
            .kvs
            .is_empty());
    }

    #[test]
    fn test_snapshot_restore_preserves_hash_and_fast_shards() {
        let store = MvccStore::new();
        store.apply(&put_cmd(b"k1", b"v1")).expect("p1");
        store.apply(&put_cmd(b"k2", b"v2")).expect("p2");
        store.apply(&put_cmd(b"k1", b"v1b")).expect("p3");

        let (h1, rev1, _) = store.hash_kv(0).expect("hash1");
        let snap = store.snapshot_bytes();

        let restored = MvccStore::new();
        restored.restore_snapshot(&snap).expect("restore");
        let (h2, rev2, _) = restored.hash_kv(0).expect("hash2");
        assert_eq!(h1, h2);
        assert_eq!(rev1, rev2);
        assert_eq!(
            restored.range(&range_single(b"k1", 0)).expect("r").kvs[0].value,
            Bytes::from_static(b"v1b")
        );
    }

    proptest! {
        #[test]
        fn prop_mvcc_point_shards_match_btree_and_snapshot(
            ops in prop::collection::vec((0u8..4, 0u8..8, 0u8..100), 1..80)
        ) {
            let cold = Arc::new(MemColdLog::new(2048));
            let cfg = MvccConfig {
                large_value_threshold: 32,
                hot_history_spill_len: 3,
                hot_rev_events_limit: 4,
                rev_event_block_size: 4,
                ..MvccConfig::default()
            };
            let store = MvccStore::with_cold_backend(cold, cfg.clone());
            let mut model: BTreeMap<Bytes, Bytes> = BTreeMap::new();

            for (op, kidx, v) in ops {
                let key = Bytes::from(format!("k{kidx}"));
                match op {
                    0 | 1 => {
                        let val = if v % 5 == 0 {
                            Bytes::from(format!("big-{v:03}-{}", "z".repeat(48)))
                        } else {
                            Bytes::from(format!("v{v}"))
                        };
                        store.apply(&StateMachineCommand::Put(PutCmd {
                            key: key.clone(),
                            value: val.clone(),
                            lease: 0,
                            prev_kv: false,
                            ignore_value: false,
                            ignore_lease: false,
                        })).expect("put");
                        model.insert(key, val);
                    }
                    2 => {
                        store.apply(&StateMachineCommand::DeleteRange(DeleteRangeCmd {
                            key: key.clone(),
                            range_end: Bytes::new(),
                            prev_kv: false,
                        })).expect("del");
                        model.remove(&key);
                    }
                    _ => {
                        let cur = store.current_revision();
                        if cur > 1 {
                            let _ = store.apply(&StateMachineCommand::Compact { revision: cur - 1 });
                        }
                    }
                }
            }

            // Verify fast shards match model for every key!
            for kidx in 0..8u8 {
                let key = Bytes::from(format!("k{kidx}"));
                let got = store.fast_point_read_slice(&key).expect("fast").1.map(|kv| kv.value);
                prop_assert_eq!(got, model.get(&key).cloned());
            }

            // Verify portable snapshot roundtrip preserves exact state & hash!
            let (h1, r1, _) = store.hash_kv(0).expect("h1");
            let snap = store.snapshot_bytes();
            let restored = MvccStore::with_cold_backend(Arc::new(MemColdLog::new(2048)), cfg);
            restored.restore_snapshot(&snap).expect("restore");
            let (h2, r2, _) = restored.hash_kv(0).expect("h2");
            prop_assert_eq!(h1, h2);
            prop_assert_eq!(r1, r2);
        }
    }

    #[test]
    fn test_adaptive_paged_index_bounded_cache_spill_compact_defrag_and_streaming_snaps() {
        let dir = tempdir().expect("tempdir");
        let mut ccfg = ColdLogConfig::new(dir.path(), SyncMode::Fsync);
        ccfg.segment_bytes = 64 * 1024;
        ccfg.cache_bytes = 32 * 1024;
        let cold = Arc::new(DiskColdLog::open(ccfg).expect("open cold"));

        // Tight 256 KiB memory budget so 2,000 keys with 512 B values (~1 MiB dataset)
        // MUST trigger 0 B value spilling, bounded point_shards eviction, and Hybrid PagedIndex flushes!
        let mcfg = MvccConfig {
            large_value_threshold: 4096,
            hot_history_spill_len: 4,
            hot_rev_events_limit: 64,
            rev_event_block_size: 16,
            memory_budget_bytes: 256 * 1024,
            point_cache_max_bytes: 48 * 1024,
            paged_block_cache_bytes: 32 * 1024,
            paged_block_target_bytes: 4 * 1024,
            max_range_response_bytes: 16 * 1024,
        };
        let store = MvccStore::with_cold_backend(cold.clone(), mcfg.clone());
        let mut expected: BTreeMap<Bytes, Bytes> = BTreeMap::new();

        for i in 0..2_000usize {
            let key = Bytes::from(format!("paged/k/{i:05}"));
            let val = Bytes::from(format!("v-{i:05}-{}", "x".repeat(480)));
            store
                .apply(&StateMachineCommand::Put(PutCmd {
                    key: key.clone(),
                    value: val.clone(),
                    lease: 0,
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                }))
                .expect("put");
            expected.insert(key, val);
        }

        // Verify all 3 OOM protections triggered automatically!
        assert!(
            store.paged_flushes_total() > 0,
            "expected Hybrid PagedIndex flush under tight RAM budget"
        );
        assert!(
            store.paged_block_count() > 0,
            "expected on-disk SST index blocks"
        );
        assert!(
            store.value_spills_under_pressure_total() > 0,
            "expected 0B pressure value spilling for 490B values (< 4KiB normal threshold)"
        );
        assert!(
            store.point_cache_bytes() <= mcfg.point_cache_max_bytes,
            "point cache exceeded cap: {} > {}",
            store.point_cache_bytes(),
            mcfg.point_cache_max_bytes
        );
        assert!(
            store.hot_ram_bytes() < mcfg.memory_budget_bytes,
            "hot RAM must remain strictly capped below budget: {} >= {}",
            store.hot_ram_bytes(),
            mcfg.memory_budget_bytes
        );

        // Shadow overwrite + delete + range delete across paged & mem keys!
        for i in (0..200).step_by(2) {
            let key = Bytes::from(format!("paged/k/{i:05}"));
            let val = Bytes::from(format!("updated-{i:05}"));
            store
                .apply(&StateMachineCommand::Put(PutCmd {
                    key: key.clone(),
                    value: val.clone(),
                    lease: 0,
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                }))
                .expect("update shadowed");
            expected.insert(key, val);
        }
        // Delete range [paged/k/00500, paged/k/00700)
        let del_out = store
            .apply(&StateMachineCommand::DeleteRange(DeleteRangeCmd {
                key: Bytes::from_static(b"paged/k/00500"),
                range_end: Bytes::from_static(b"paged/k/00700"),
                prev_kv: false,
            }))
            .expect("delete range across paged");
        if let CommandResult::DeleteRange(dro) = del_out.result {
            assert_eq!(dro.deleted, 200);
        } else {
            panic!("expected DeleteRange");
        }
        for i in 500..700 {
            expected.remove(&Bytes::from(format!("paged/k/{i:05}")));
        }

        // Verify point lookups (both cache hit & cache miss fallback to PagedIndex)!
        for i in [0usize, 1, 100, 499, 500, 699, 700, 1500, 1999] {
            let key = Bytes::from(format!("paged/k/{i:05}"));
            let got = store
                .fast_point_read_slice(&key)
                .expect("fast")
                .1
                .map(|kv| kv.value);
            assert_eq!(got, expected.get(&key).cloned(), "mismatch at key {i}");
        }

        // Verify multi-key Range response byte fuse trips on unbounded range (16 KiB limit),
        // while paginated range & single-key large value succeed!
        let full_range = RangeCmd {
            key: Bytes::from_static(b"paged/"),
            range_end: prefix_end(b"paged/"),
            limit: 0,
            revision: 0,
            sort_order: 0,
            sort_target: 0,
            keys_only: false,
            count_only: false,
            min_mod_revision: 0,
            max_mod_revision: 0,
            min_create_revision: 0,
            max_create_revision: 0,
        };
        assert!(matches!(
            store.range(&full_range),
            Err(MvccError::ResponseTooLarge(_))
        ));
        let unlimited = store
            .range_with_byte_limit(&full_range, 0)
            .expect("unlimited range");
        assert_eq!(unlimited.kvs.len(), expected.len());
        for (kv, (ek, ev)) in unlimited.kvs.iter().zip(expected.iter()) {
            assert_eq!(&kv.key, ek);
            assert_eq!(&kv.value, ev);
        }

        // Verify streaming MVC3 local full snapshot roundtrip!
        let (h_before, rev_before, _) = store.hash_kv(0).expect("hash before");
        let mut local_v3 = Vec::new();
        let (srev, segs) = store
            .stream_local_full(&mut local_v3)
            .expect("stream local v3");
        assert_eq!(srev, rev_before);
        assert_eq!(&local_v3[0..4], b"MVC3");
        store.set_pinned_snapshot_segs(segs);

        let local_restored = MvccStore::with_cold_backend(cold.clone(), mcfg.clone());
        local_restored
            .restore_snapshot_reader(&mut Cursor::new(&local_v3))
            .expect("restore mvc3");
        let (h_local, rev_local, _) = local_restored.hash_kv(0).expect("hash local");
        assert_eq!(h_local, h_before);
        assert_eq!(rev_local, rev_before);

        // Verify streaming MVCS portable snapshot + exact kv_hash + mid-restore PagedIndex flush!
        let mut portable_stream = Vec::new();
        let meta = store
            .stream_portable_snapshot(&mut portable_stream)
            .expect("stream portable");
        assert_eq!(&portable_stream[0..4], b"MVCS");
        assert_eq!(meta.revision, rev_before);
        assert_eq!(meta.key_count as usize, expected.len());
        assert_eq!(meta.kv_hash, h_before);

        let dir2 = tempdir().expect("tempdir2");
        let cold2 = Arc::new(
            DiskColdLog::open(ColdLogConfig::new(dir2.path(), SyncMode::Fsync)).expect("cold2"),
        );
        let portable_restored = MvccStore::with_cold_backend(cold2, mcfg.clone());
        portable_restored
            .restore_snapshot_reader(&mut Cursor::new(&portable_stream))
            .expect("restore mvcs");
        let (h_port, rev_port, _) = portable_restored.hash_kv(0).expect("hash port");
        assert_eq!(h_port, h_before);
        assert_eq!(rev_port, rev_before);
        assert!(
            portable_restored.paged_flushes_total() > 0,
            "expected mid-restore PagedIndex flush under tight budget"
        );

        // Verify Compact + Defragment on Hybrid PagedIndex reclaims dead deleted keys & remaps pointers cleanly!
        let cur = store.current_revision();
        store
            .apply(&StateMachineCommand::Compact { revision: cur })
            .expect("compact paged");
        store.defragment().expect("defrag paged");
        let (h_after_defrag, _, _) = store.hash_kv(0).expect("hash after defrag");
        assert_eq!(h_after_defrag, h_before);
        // Verify deleted key is truly gone even after compact + defrag!
        assert!(store
            .fast_point_read_slice(b"paged/k/00550")
            .expect("deleted check")
            .1
            .is_none());
        // Verify surviving paged key (including cached ColdPtr!) reads cleanly after defrag!
        assert_eq!(
            store
                .fast_point_read_slice(b"paged/k/01500")
                .expect("surviving check")
                .1
                .expect("some")
                .value,
            expected[&Bytes::from_static(b"paged/k/01500")]
        );
    }
}
