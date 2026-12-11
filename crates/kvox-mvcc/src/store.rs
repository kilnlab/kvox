use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{Hash, Hasher};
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

const NUM_SHARDS: usize = 64;
const SNAP_MAGIC_V1: [u8; 4] = *b"MVCC";
const SNAP_MAGIC_PORTABLE: [u8; 4] = *b"MVCP";
const SNAP_MAGIC_LOCAL_FULL: [u8; 4] = *b"MVC2";
const SNAP_MAGIC_LOCAL_DELTA: [u8; 4] = *b"MVD2";
const MAX_TXN_OPS: usize = 128;
const MAX_LEASE_TTL: i64 = 9_000_000_000;
const SNAP_MICRO_BATCH_KEYS: usize = 256;

/// Configuration knobs for cold/hot hybrid tiering in [`MvccStore`].
/// Revision-grouped events returned by [`MvccStore::events_batch`]:
/// `(scanned_through_rev, current_rev, Vec<(revision, events_at_revision)>)`.
pub type EventsBatchResult = (i64, i64, Vec<(i64, Vec<MvccEvent>)>);

#[derive(Debug, Clone)]
pub struct MvccConfig {
    /// Values larger than this threshold (bytes) are stored in the cold ValueLog on `Put`,
    /// keeping hot point-lookup memory bounded even for multi-MiB K8s objects.
    pub large_value_threshold: usize,
    /// When a key accumulates more than this many hot history entries, older versions
    /// spill into one compact cold chunk on `ColdBackend`.
    pub hot_history_spill_len: usize,
    /// Maximum recent revisions retained hot in `rev_events`; older blocks of 256
    /// revisions spill into `ColdBackend`.
    pub hot_rev_events_limit: usize,
    /// Number of revisions grouped per cold `rev_events` block.
    pub rev_event_block_size: usize,
}

impl Default for MvccConfig {
    fn default() -> Self {
        Self {
            large_value_threshold: 4 * 1024,
            hot_history_spill_len: 12,
            hot_rev_events_limit: 1024,
            rev_event_block_size: 256,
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
enum ValueSlot {
    Inline(Bytes),
    Cold { ptr: ColdPtr, len: usize },
}

impl ValueSlot {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Inline(b) => b.len(),
            Self::Cold { len, .. } => *len,
        }
    }

    #[inline]
    fn ram_bytes(&self) -> usize {
        match self {
            Self::Inline(b) => b.len(),
            Self::Cold { .. } => 24,
        }
    }

    #[inline]
    fn resolve(&self, cold: &dyn ColdBackend) -> Result<Bytes> {
        match self {
            Self::Inline(b) => Ok(b.clone()),
            Self::Cold { ptr, .. } => cold
                .read(*ptr)
                .map_err(|e| MvccError::ColdStorage(e.to_string())),
        }
    }
}

#[derive(Debug, Clone)]
struct HistValue {
    value: ValueSlot,
    create_revision: i64,
    mod_revision: i64,
    version: i64,
    lease: i64,
}

impl HistValue {
    #[inline]
    fn to_stored(&self, key: &Bytes, keys_only: bool, cold: &dyn ColdBackend) -> Result<StoredKv> {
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
    fn logical_bytes(&self) -> usize {
        self.value.len() + 40
    }

    #[inline]
    fn ram_bytes(&self) -> usize {
        self.value.ram_bytes() + 48
    }
}

#[derive(Debug, Clone)]
enum HistoryEntry {
    Put(HistValue),
    Delete { mod_revision: i64 },
}

impl HistoryEntry {
    #[inline]
    fn mod_revision(&self) -> i64 {
        match self {
            Self::Put(kv) => kv.mod_revision,
            Self::Delete { mod_revision } => *mod_revision,
        }
    }

    #[inline]
    fn logical_bytes(&self) -> usize {
        match self {
            Self::Put(kv) => kv.logical_bytes(),
            Self::Delete { .. } => 16,
        }
    }

    #[inline]
    fn ram_bytes(&self) -> usize {
        match self {
            Self::Put(kv) => kv.ram_bytes(),
            Self::Delete { .. } => 16,
        }
    }
}

/// Compact in-memory descriptor for a spilled chunk of ~30 superseded `HistoryEntry` versions.
#[derive(Debug, Clone)]
struct ColdChunkMeta {
    min_rev: i64,
    max_rev: i64,
    logical_bytes: usize,
    ptr: ColdPtr,
    /// Non-empty only when entries inside this chunk reference external large `ValueSlot::Cold` records.
    external_val_ptrs: Vec<ColdPtr>,
}

#[derive(Debug, Clone, Default)]
struct KeyHistory {
    /// Sealed immutable cold chunks sorted strictly ascending by `(min_rev, max_rev)`.
    cold_chunks: SmallVec<[ColdChunkMeta; 1]>,
    /// Most recent hot entries sorted strictly ascending by `mod_revision`.
    hot: SmallVec<[HistoryEntry; 2]>,
}

impl KeyHistory {
    #[inline]
    fn latest(&self) -> Option<&HistValue> {
        match self.hot.last()? {
            HistoryEntry::Put(kv) => Some(kv),
            HistoryEntry::Delete { .. } => None,
        }
    }

    fn is_empty(&self) -> bool {
        self.cold_chunks.is_empty() && self.hot.is_empty()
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
    fn compact(&mut self, compact_rev: i64, cold: &dyn ColdBackend) -> Result<(usize, usize)> {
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

    fn collect_live_cold_ptrs(&self, out: &mut Vec<ColdPtr>) {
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

    fn collect_referenced_segs(&self, out: &mut FxHashSet<u32>) {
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
    /// Spilled cold blocks of revision -> touched keys (256 revs/block -> ~28B/256 revs!).
    rev_blocks: VecDeque<RevBlockMeta>,
    /// Hot tail of recent revisions for fast Watch replay.
    rev_events: VecDeque<(i64, SmallVec<[RevEventRef; 1]>)>,
    leases: FxHashMap<i64, LeaseRecord>,
    alarms: BTreeSet<AlarmMember>,
    auth: AuthState,
    /// Logical in-use bytes (live + uncompacted versions).
    logical_bytes: usize,
    /// Approximate live hot RAM bytes (excluding cold disk segments).
    hot_ram_bytes: usize,
}

/// Captured snapshot metadata + payload produced by non-blocking local snapshot capture.
pub struct CapturedLocalSnapshot {
    pub data: Bytes,
    pub referenced_cold_segs: FxHashSet<u32>,
    pub rev: i64,
}

/// High-concurrency hybrid cold/hot zero-copy MVCC KV, Lease & Alarm state machine.
///
/// - Latest small single-key `Range` queries execute via a 64-shard `FxHashMap` guarded
///   by a lock-free `apply_seq` seqlock — zero global lock contention, ~1M QPS across cores.
/// - Superseded historical versions, large values (> 4 KiB), and old Watch revision logs
///   spill automatically into a segmented CRC32C-protected `ColdBackend` with bounded LRU
///   caching, keeping RSS tiny even under 650k+ uncompacted writes.
pub struct MvccStore {
    cfg: MvccConfig,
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
    /// Forces the next local snapshot to be a Full base (set after Compact/Defragment/Restore).
    force_full_snapshot: AtomicBool,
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
            cold,
            apply_seq: AtomicU64::new(0),
            current_rev: AtomicI64::new(1),
            compacted_rev: AtomicI64::new(0),
            has_nospace_alarm: AtomicBool::new(false),
            auth_enabled: AtomicBool::new(false),
            active_snapshots: AtomicUsize::new(0),
            snapshot_pin_rev: AtomicI64::new(0),
            pending_gc: AtomicBool::new(false),
            force_full_snapshot: AtomicBool::new(true),
            dirty_since_snap: Mutex::new(FxHashSet::default()),
            pinned_snapshot_segs: RwLock::new(FxHashSet::default()),
            point_shards,
            inner: RwLock::new(MvccInner::default()),
        }
    }

    pub fn cold_backend(&self) -> &Arc<dyn ColdBackend> {
        &self.cold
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
            for rb in &inner.rev_blocks {
                referenced.insert(rb.ptr.seg_id);
            }
        }
        self.cold
            .reclaim_unreferenced(&referenced)
            .map_err(|e| MvccError::ColdStorage(e.to_string()))
    }

    /// Phase 1 of crash-atomic online defragmentation: rewrites all live cold records into
    /// fresh synced segments and remaps every `ColdPtr` in memory WITHOUT deleting old
    /// segments yet. Callers with an on-disk snapshot store must commit a fresh local full
    /// snapshot and call `set_pinned_snapshot_segs` (which immediately reclaims old segments!).
    pub fn defragment_rewrite(&self) -> Result<()> {
        let mut inner = self.inner.write();
        self.apply_seq.fetch_add(1, Ordering::Release);

        let mut live_ptrs = Vec::new();
        for hist in inner.keys.values() {
            hist.collect_live_cold_ptrs(&mut live_ptrs);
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

        for (k, hist) in &mut inner.keys {
            for chunk in &mut hist.cold_chunks {
                if !chunk.external_val_ptrs.is_empty() {
                    let cur_ptr = remap.get(&chunk.ptr).copied().unwrap_or(chunk.ptr);
                    if let Ok(raw) = self.cold.read(cur_ptr) {
                        if let Ok(mut entries) = decode_history_chunk(&raw) {
                            for e in &mut entries {
                                if let HistoryEntry::Put(hv) = e {
                                    if let ValueSlot::Cold { ptr, .. } = &mut hv.value {
                                        if let Some(&np) = remap.get(ptr) {
                                            *ptr = np;
                                        }
                                    }
                                }
                            }
                            let reencoded = encode_history_chunk(&entries);
                            if let Ok(np) = self.cold.append(&reencoded) {
                                chunk.ptr = np;
                            }
                        }
                    }
                    for ep in &mut chunk.external_val_ptrs {
                        if let Some(&np) = remap.get(ep) {
                            *ep = np;
                        }
                    }
                } else if let Some(&np) = remap.get(&chunk.ptr) {
                    chunk.ptr = np;
                }
            }
            let mut latest_remapped = false;
            for e in &mut hist.hot {
                if let HistoryEntry::Put(hv) = e {
                    if let ValueSlot::Cold { ptr, .. } = &mut hv.value {
                        if let Some(&np) = remap.get(ptr) {
                            *ptr = np;
                            latest_remapped = true;
                        }
                    }
                }
            }
            if latest_remapped {
                if let Some(latest) = hist.latest() {
                    self.point_shards[Self::shard_index(k)]
                        .write()
                        .insert(k.clone(), HotPointEntry::from_hist(k, latest));
                }
            }
            hist.hot.shrink_to_fit();
            hist.cold_chunks.shrink_to_fit();
        }
        for rb in &mut inner.rev_blocks {
            if let Some(&np) = remap.get(&rb.ptr) {
                rb.ptr = np;
            }
        }
        inner.rev_blocks.shrink_to_fit();
        inner.rev_events.shrink_to_fit();
        for shard in self.point_shards.iter() {
            let mut s = shard.write();
            if s.capacity() > s.len().saturating_mul(2).max(64) {
                s.shrink_to_fit();
            }
        }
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
                    None => return Ok((rev, None)),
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
                Some(hv) => Some(hv.to_stored(k, false, self.cold.as_ref())?),
                None => None,
            },
            None => None,
        };
        Ok((rev, found))
    }

    /// Executes a `Range` read query (latest single-key fast path + general ordered scan).
    pub fn range(&self, req: &RangeCmd) -> Result<RangeOutput> {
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
        Self::range_with_inner(&inner, self.cold.as_ref(), cur_rev, comp_rev, req)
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
            None => Some(RangeOutput {
                revision: rev,
                kvs: Vec::new(),
                more: false,
                count: 0,
            }),
        }
    }

    fn range_with_inner(
        inner: &MvccInner,
        cold: &dyn ColdBackend,
        cur_rev: i64,
        comp_rev: i64,
        req: &RangeCmd,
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

        let needs_sort = req.sort_order != 0 && !(req.sort_order == 1 && req.sort_target == 0);
        let limit = if req.limit > 0 {
            Some(req.limit as usize)
        } else {
            None
        };
        let keys_only_load = req.keys_only && req.sort_target != 4;

        match &kr {
            KeyRange::Single(k) => {
                if let Some((stored_k, hist)) = inner.keys.get_key_value(k) {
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
                                matched.push(kv.to_stored(stored_k, keys_only_load, cold)?);
                            }
                        }
                    }
                }
            }
            _ => {
                let bounds = kr.bounds();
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
                                matched.push(kv.to_stored(stored_k, keys_only_load, cold)?);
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
                Self::validate_txn_path(inner, t, &path, &mut check_cursor)?;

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
                inner.hot_ram_bytes = inner.hot_ram_bytes.saturating_sub(ram_freed_total);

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

        let value_slot = if p.ignore_value {
            existing_hv
                .as_ref()
                .map_or_else(|| ValueSlot::Inline(Bytes::new()), |e| e.value.clone())
        } else if p.value.len() > self.cfg.large_value_threshold {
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

        // Update 64-shard point lookup map.
        self.point_shards[Self::shard_index(&canonical_key)]
            .write()
            .insert(canonical_key.clone(), hot_entry);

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
        self.point_shards[Self::shard_index(&canonical_key)]
            .write()
            .remove(&canonical_key);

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
                if inner.keys.get(k).and_then(|h| h.latest()).is_some() {
                    vec![k.clone()]
                } else {
                    Vec::new()
                }
            }
            _ => inner
                .keys
                .range(kr.bounds())
                .filter_map(|(k, h)| h.latest().map(|_| k.clone()))
                .collect(),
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
                    let exists = inner.keys.get(&p.key).and_then(|h| h.latest());
                    if (p.ignore_value || p.ignore_lease) && exists.is_none() {
                        return Err(MvccError::KeyNotFound);
                    }
                    let target_lease = if p.ignore_lease {
                        exists.map_or(0, |e| e.lease)
                    } else {
                        p.lease
                    };
                    if target_lease != 0 && !inner.leases.contains_key(&target_lease) {
                        return Err(MvccError::LeaseNotFound(target_lease));
                    }
                }
                TxnOp::Txn(nested) => {
                    Self::validate_txn_path(inner, nested, path, cursor)?;
                }
                TxnOp::Range(_) | TxnOp::DeleteRange(_) => {}
            }
        }
        Ok(())
    }

    fn exec_readonly_txn_with_path(
        inner: &MvccInner,
        cold: &dyn ColdBackend,
        cur_rev: i64,
        comp_rev: i64,
        t: &TxnCmd,
        path: &[bool],
        cursor: &mut usize,
    ) -> Result<TxnOutput> {
        let succeeded = path[*cursor];
        *cursor += 1;
        let ops = if succeeded { &t.success } else { &t.failure };
        let mut responses = Vec::with_capacity(ops.len());
        for op in ops {
            match op {
                TxnOp::Range(r) => {
                    let out = Self::range_with_inner(inner, cold, cur_rev, comp_rev, r)?;
                    responses.push(TxnOpResult::Range(out));
                }
                TxnOp::Txn(nested) => {
                    let out = Self::exec_readonly_txn_with_path(
                        inner, cold, cur_rev, comp_rev, nested, path, cursor,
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
                    let out =
                        Self::range_with_inner(inner, self.cold.as_ref(), eff_rev, comp_rev, r)?;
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
            let kv = inner.keys.get(&c.key).and_then(|h| h.latest());
            eval_single(kv)
        } else {
            let kr = KeyRange::from_etcd(c.key.clone(), c.range_end.clone());
            let mut found_any = false;
            for (_k, h) in inner.keys.range(kr.bounds()) {
                if let Some(kv) = h.latest() {
                    found_any = true;
                    if !eval_single(Some(kv))? {
                        return Ok(false);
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
                let prev_kv = match inner.keys.get(&r.key) {
                    Some(h) => match h.at_revision(rev - 1, self.cold.as_ref())? {
                        Some(hv) => Some(hv.to_stored(&r.key, false, self.cold.as_ref())?),
                        None => None,
                    },
                    None => None,
                };
                let kv = match r.kind {
                    EventKind::Put => match inner.keys.get(&r.key) {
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
                let prev_kv = match inner.keys.get(&r.key) {
                    Some(h) => match h.at_revision(rev - 1, self.cold.as_ref())? {
                        Some(hv) => Some(hv.to_stored(&r.key, false, self.cold.as_ref())?),
                        None => None,
                    },
                    None => None,
                };
                let kv = match r.kind {
                    EventKind::Put => match inner.keys.get(&r.key) {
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
        Ok((hasher.finalize(), cur_rev, comp_rev))
    }

    /// Captures a **non-blocking local full snapshot** referencing immutable `ColdBackend`
    /// segments by compact 12-byte `ColdPtr`s (typically < 500 KB even with 650k cold versions!).
    /// Acquires `inner.read()` only in micro-batches of 256 keys so `apply_batch()` is never stalled.
    pub fn snapshot_local_full(&self) -> Result<CapturedLocalSnapshot> {
        let _guard = self.enter_snapshot_pin();
        let (snap_rev, comp_rev, leases, alarms, auth_snap, rev_blocks, rev_events) = {
            let inner = self.inner.read();
            let rev = self.current_rev.load(Ordering::Acquire);
            self.snapshot_pin_rev.store(rev, Ordering::Release);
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
        // Clear dirty set for upcoming delta snapshots.
        self.dirty_since_snap.lock().clear();

        let mut referenced_segs = FxHashSet::default();
        for rb in &rev_blocks {
            referenced_segs.insert(rb.ptr.seg_id);
        }

        // Micro-batch scan of `inner.keys` (256 keys per lock grab, < 30µs each!).
        let mut serialized_keys = BytesMut::with_capacity(64 * 1024);
        let mut key_count = 0u32;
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
            for (k, hist) in chunk {
                let Some((chunks_at, hot_at)) = filter_history_at_rev(&hist, snap_rev) else {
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
                encode_local_key_history(&k, &chunks_at, &hot_at, &mut serialized_keys);
                key_count += 1;
            }
        }

        // Ensure every referenced cold segment is durably synced BEFORE snapshot commit!
        self.cold
            .sync()
            .map_err(|e| MvccError::ColdStorage(e.to_string()))?;

        let mut buf = BytesMut::with_capacity(serialized_keys.len() + 4096);
        buf.put_slice(&SNAP_MAGIC_LOCAL_FULL);
        buf.put_i64_le(snap_rev);
        buf.put_i64_le(comp_rev);
        buf.put_u32_le(key_count);
        buf.put_slice(&serialized_keys);
        encode_leases_alarms_revlog(&leases, &alarms, &rev_blocks, &rev_events, &mut buf);
        if auth_snap.is_non_default() {
            auth_snap.encode_snapshot(&mut buf);
        }

        self.force_full_snapshot.store(false, Ordering::Release);
        Ok(CapturedLocalSnapshot {
            data: buf.freeze(),
            referenced_cold_segs: referenced_segs,
            rev: snap_rev,
        })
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
            self.snapshot_pin_rev.store(rev, Ordering::Release);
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

        let mut referenced_segs = self.pinned_snapshot_segs.read().clone();
        for rb in &rev_blocks {
            referenced_segs.insert(rb.ptr.seg_id);
        }

        let mut serialized = BytesMut::with_capacity(dirty_keys.len() * 128 + 1024);
        let mut entry_count = 0u32;

        for batch in dirty_keys.chunks(SNAP_MICRO_BATCH_KEYS) {
            let fetched: Vec<(Bytes, Option<KeyHistory>)> = {
                let inner = self.inner.read();
                batch
                    .iter()
                    .map(|k| (k.clone(), inner.keys.get(k).cloned()))
                    .collect()
            };
            for (k, hist_opt) in fetched {
                match hist_opt.and_then(|h| filter_history_at_rev(&h, snap_rev)) {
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
        encode_leases_alarms_revlog(&leases, &alarms, &rev_blocks, &rev_events, &mut buf);
        if auth_snap.is_non_default() {
            auth_snap.encode_snapshot(&mut buf);
        }

        Ok(CapturedLocalSnapshot {
            data: buf.freeze(),
            referenced_cold_segs: referenced_segs,
            rev: snap_rev,
        })
    }

    /// Produces a deterministic **portable self-contained** binary snapshot of the entire
    /// MVCC + Lease + Alarm state (inlining cold values & chunks for remote `InstallSnapshotReq`,
    /// `Maintenance.Snapshot`, and DST). Uses non-blocking micro-batch reads.
    pub fn snapshot_bytes(&self) -> Bytes {
        let _guard = self.enter_snapshot_pin();
        let (snap_rev, comp_rev, leases, alarms, auth_snap) = {
            let inner = self.inner.read();
            let rev = self.current_rev.load(Ordering::Acquire);
            self.snapshot_pin_rev.store(rev, Ordering::Release);
            let comp = self.compacted_rev.load(Ordering::Acquire);
            let leases = snapshot_leases_vec(&inner.leases);
            let alarms: Vec<AlarmMember> = inner.alarms.iter().copied().collect();
            let auth_snap = inner.auth.clone();
            (rev, comp, leases, alarms, auth_snap)
        };

        let mut keys_buf = BytesMut::with_capacity(64 * 1024);
        let mut key_count = 0u32;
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

            for (k, hist) in chunk {
                let Some((chunks_at, hot_at)) = filter_history_at_rev(&hist, snap_rev) else {
                    continue;
                };
                let mut all_entries = Vec::new();
                for cm in &chunks_at {
                    if let Ok(raw) = self.cold.read(cm.ptr) {
                        if let Ok(decoded) = decode_history_chunk(&raw) {
                            for e in decoded {
                                if e.mod_revision() <= snap_rev {
                                    all_entries.push(e);
                                }
                            }
                        }
                    }
                }
                all_entries.extend(hot_at);
                if all_entries.is_empty() {
                    continue;
                }
                keys_buf.put_u32_le(k.len() as u32);
                keys_buf.put_slice(&k);
                keys_buf.put_u32_le(all_entries.len() as u32);
                for e in &all_entries {
                    match e {
                        HistoryEntry::Put(kv) => {
                            let val = kv.value.resolve(self.cold.as_ref()).unwrap_or_default();
                            keys_buf.put_u8(1);
                            keys_buf.put_u32_le(val.len() as u32);
                            keys_buf.put_slice(&val);
                            keys_buf.put_i64_le(kv.create_revision);
                            keys_buf.put_i64_le(kv.mod_revision);
                            keys_buf.put_i64_le(kv.version);
                            keys_buf.put_i64_le(kv.lease);
                        }
                        HistoryEntry::Delete { mod_revision } => {
                            keys_buf.put_u8(2);
                            keys_buf.put_i64_le(*mod_revision);
                        }
                    }
                }
                key_count += 1;
            }
        }

        let mut buf = BytesMut::with_capacity(keys_buf.len() + 1024);
        buf.put_slice(&SNAP_MAGIC_PORTABLE);
        buf.put_i64_le(snap_rev);
        buf.put_i64_le(comp_rev);
        buf.put_u32_le(key_count);
        buf.put_slice(&keys_buf);
        encode_leases(&leases, &mut buf);
        encode_alarms(&alarms, &mut buf);
        if auth_snap.is_non_default() {
            auth_snap.encode_snapshot(&mut buf);
        }
        buf.freeze()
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

    /// Restores MVCC + Lease + Alarm state from either a portable (`MVCP`/`MVCC`) or local
    /// full (`MVC2`) snapshot.
    pub fn restore_snapshot(&self, raw: &[u8]) -> Result<()> {
        if raw.len() < 24 {
            return Err(MvccError::InvalidSnapshot("snapshot too short".into()));
        }
        let magic = &raw[0..4];
        if magic == SNAP_MAGIC_LOCAL_FULL {
            return self.restore_local_full(raw);
        }
        let has_alarms = if magic == SNAP_MAGIC_PORTABLE {
            true
        } else if magic == SNAP_MAGIC_V1 {
            false
        } else {
            return Err(MvccError::InvalidSnapshot("bad magic".into()));
        };

        self.cold
            .clear()
            .map_err(|e| MvccError::ColdStorage(e.to_string()))?;

        let mut pos = 4usize;
        let cur_rev = snap_i64(raw, &mut pos)?;
        let comp_rev = snap_i64(raw, &mut pos)?;
        let key_count = snap_u32(raw, &mut pos)? as usize;

        let mut new_inner = MvccInner::default();
        let mut new_points: Vec<FxHashMap<Bytes, HotPointEntry>> =
            (0..NUM_SHARDS).map(|_| FxHashMap::default()).collect();

        for _ in 0..key_count {
            let key = snap_bytes(raw, &mut pos)?;
            let entry_count = snap_u32(raw, &mut pos)? as usize;
            let mut hist = KeyHistory::default();
            new_inner.hot_ram_bytes += key.len() + 64;
            for _ in 0..entry_count {
                let kind = snap_u8(raw, &mut pos)?;
                match kind {
                    1 => {
                        let val_raw = snap_bytes(raw, &mut pos)?;
                        let create_revision = snap_i64(raw, &mut pos)?;
                        let mod_revision = snap_i64(raw, &mut pos)?;
                        let version = snap_i64(raw, &mut pos)?;
                        let lease = snap_i64(raw, &mut pos)?;
                        let value = if val_raw.len() > self.cfg.large_value_threshold {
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
                        let mod_revision = snap_i64(raw, &mut pos)?;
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
                let idx = Self::shard_index(&key);
                new_points[idx].insert(key.clone(), HotPointEntry::from_hist(&key, latest));
            }
            new_inner.keys.insert(key, hist);
        }

        new_inner.leases = decode_leases(raw, &mut pos)?;
        if has_alarms && pos < raw.len() {
            new_inner.alarms = decode_alarms(raw, &mut pos)?;
        }
        if pos + 4 <= raw.len() && raw[pos..pos + 4] == AUTH_SNAP_MAGIC {
            new_inner.auth = AuthState::decode_snapshot(raw, &mut pos)?;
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

        let mut inner = self.inner.write();
        self.apply_seq.fetch_add(1, Ordering::Release);
        *inner = new_inner;
        for (i, map) in new_points.into_iter().enumerate() {
            *self.point_shards[i].write() = map;
        }
        self.current_rev.store(cur_rev, Ordering::Release);
        self.compacted_rev.store(comp_rev, Ordering::Release);
        self.has_nospace_alarm.store(has_nospace, Ordering::Release);
        self.auth_enabled.store(auth_enabled, Ordering::Release);
        self.force_full_snapshot.store(true, Ordering::Release);
        self.dirty_since_snap.lock().clear();
        *self.pinned_snapshot_segs.write() = pinned;
        self.apply_seq.fetch_add(1, Ordering::Release);
        Ok(())
    }

    fn restore_local_full(&self, raw: &[u8]) -> Result<()> {
        let mut pos = 4usize;
        let cur_rev = snap_i64(raw, &mut pos)?;
        let comp_rev = snap_i64(raw, &mut pos)?;
        let key_count = snap_u32(raw, &mut pos)? as usize;

        let mut new_inner = MvccInner::default();
        let mut new_points: Vec<FxHashMap<Bytes, HotPointEntry>> =
            (0..NUM_SHARDS).map(|_| FxHashMap::default()).collect();
        let mut pinned = FxHashSet::default();

        for _ in 0..key_count {
            let (key, hist, log_b, ram_b) = decode_local_key_history(raw, &mut pos)?;
            hist.collect_referenced_segs(&mut pinned);
            new_inner.logical_bytes += log_b;
            new_inner.hot_ram_bytes += ram_b + key.len() + 64;
            if let Some(latest) = hist.latest() {
                let idx = Self::shard_index(&key);
                new_points[idx].insert(key.clone(), HotPointEntry::from_hist(&key, latest));
            }
            new_inner.keys.insert(key, hist);
        }

        let (leases, alarms, rev_blocks, rev_events) = decode_leases_alarms_revlog(raw, &mut pos)?;
        for rb in &rev_blocks {
            pinned.insert(rb.ptr.seg_id);
        }
        new_inner.leases = leases;
        new_inner.alarms = alarms;
        new_inner.rev_blocks = rev_blocks;
        new_inner.rev_events = rev_events;
        if pos + 4 <= raw.len() && raw[pos..pos + 4] == AUTH_SNAP_MAGIC {
            new_inner.auth = AuthState::decode_snapshot(raw, &mut pos)?;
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
                    self.point_shards[Self::shard_index(&k)].write().remove(&k);
                }
                DeltaOp::Set(k, hist) => {
                    match hist.latest() {
                        Some(latest) => {
                            self.point_shards[Self::shard_index(&k)]
                                .write()
                                .insert(k.clone(), HotPointEntry::from_hist(&k, latest));
                        }
                        None => {
                            self.point_shards[Self::shard_index(&k)].write().remove(&k);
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

        // Recompute exact accounting + pinned segments.
        let mut log_b = 0usize;
        let mut ram_b = 0usize;
        let mut pinned = self.pinned_snapshot_segs.read().clone();
        for (k, hist) in &inner.keys {
            hist.collect_referenced_segs(&mut pinned);
            ram_b += k.len() + 64;
            for c in &hist.cold_chunks {
                log_b += c.logical_bytes;
                ram_b += 48 + c.external_val_ptrs.len() * 12;
            }
            for e in &hist.hot {
                log_b += e.logical_bytes();
                ram_b += e.ram_bytes();
            }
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
}

struct SnapshotPinGuard<'a> {
    store: &'a MvccStore,
}

impl Drop for SnapshotPinGuard<'_> {
    fn drop(&mut self) {
        let prev = self.store.active_snapshots.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.store.snapshot_pin_rev.store(0, Ordering::Release);
            if self.store.pending_gc.swap(false, Ordering::AcqRel) {
                let _ = self.store.gc_cold_segments();
            }
        }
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
) -> Option<(Vec<ColdChunkMeta>, Vec<HistoryEntry>)> {
    let chunks: Vec<ColdChunkMeta> = hist
        .cold_chunks
        .iter()
        .filter(|c| c.max_rev <= snap_rev)
        .cloned()
        .collect();
    let hot: Vec<HistoryEntry> = hist
        .hot
        .iter()
        .filter(|e| e.mod_revision() <= snap_rev)
        .cloned()
        .collect();
    if chunks.is_empty() && hot.is_empty() {
        None
    } else {
        Some((chunks, hot))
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

fn encode_history_chunk(entries: &[HistoryEntry]) -> Vec<u8> {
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

fn decode_history_chunk(raw: &[u8]) -> Result<Vec<HistoryEntry>> {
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

fn encode_local_key_history(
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

fn decode_local_key_history(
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
}
