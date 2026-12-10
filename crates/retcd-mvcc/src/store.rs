use std::collections::{BTreeMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{fence, AtomicI64, AtomicU64, Ordering};

use bytes::{BufMut, Bytes, BytesMut};
use parking_lot::RwLock;
use retcd_proto::mvccpb;
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};
use smallvec::SmallVec;

use crate::command::{
    ApplyOutput, CommandResult, CompareCmd, CompareOp, CompareTargetValue, DeleteRangeCmd,
    DeleteRangeOutput, PutCmd, PutOutput, RangeCmd, RangeOutput, StateMachineCommand, TxnCmd,
    TxnOp, TxnOpResult, TxnOutput,
};
use crate::error::{MvccError, Result};
use crate::key_range::KeyRange;

const NUM_SHARDS: usize = 64;
const SNAP_MAGIC: [u8; 4] = *b"MVCC";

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

#[derive(Debug, Clone)]
struct HistValue {
    value: Bytes,
    create_revision: i64,
    mod_revision: i64,
    version: i64,
    lease: i64,
}

impl HistValue {
    #[inline]
    fn to_stored(&self, key: &Bytes) -> StoredKv {
        StoredKv {
            key: key.clone(),
            value: self.value.clone(),
            create_revision: self.create_revision,
            mod_revision: self.mod_revision,
            version: self.version,
            lease: self.lease,
        }
    }

    #[inline]
    fn approx_size(&self) -> usize {
        self.value.len() + 40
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
}

#[derive(Debug, Clone, Default)]
struct KeyHistory {
    /// Sorted strictly ascending by `mod_revision`.
    entries: SmallVec<[HistoryEntry; 2]>,
}

impl KeyHistory {
    #[inline]
    fn latest(&self) -> Option<&HistValue> {
        match self.entries.last()? {
            HistoryEntry::Put(kv) => Some(kv),
            HistoryEntry::Delete { .. } => None,
        }
    }

    fn at_revision(&self, rev: i64) -> Option<&HistValue> {
        let idx = self.entries.partition_point(|e| e.mod_revision() <= rev);
        if idx == 0 {
            return None;
        }
        match &self.entries[idx - 1] {
            HistoryEntry::Put(kv) => Some(kv),
            HistoryEntry::Delete { .. } => None,
        }
    }

    fn compact(&mut self, compact_rev: i64) -> usize {
        let idx = self
            .entries
            .partition_point(|e| e.mod_revision() <= compact_rev);
        if idx == 0 {
            return 0;
        }
        let keep_from = match &self.entries[idx - 1] {
            HistoryEntry::Put(_) => idx - 1,
            HistoryEntry::Delete { .. } => idx,
        };
        if keep_from == 0 {
            return 0;
        }
        let mut freed = 0usize;
        for e in self.entries.drain(0..keep_from) {
            if let HistoryEntry::Put(kv) = e {
                freed += kv.approx_size();
            } else {
                freed += 16;
            }
        }
        freed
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

#[derive(Default)]
struct MvccInner {
    keys: BTreeMap<Bytes, KeyHistory>,
    /// Compact revision -> touched keys index (25B/entry vs 220B/entry full MvccEvent!).
    /// Historical Watch replay reconstructs exact `kv` & `prev_kv` from `keys` on demand.
    rev_events: VecDeque<(i64, SmallVec<[RevEventRef; 1]>)>,
    leases: FxHashMap<i64, LeaseRecord>,
    approx_bytes: usize,
}

/// High-concurrency zero-copy MVCC KV & Lease state machine.
///
/// - Latest single-key `Range` queries execute via a 64-shard `FxHashMap` guarded
///   by a lock-free `apply_seq` seqlock — zero global lock contention across cores.
/// - Range scans, historical MVCC queries, and atomic multi-op `Txn`s execute over
///   an ordered `BTreeMap` index.
pub struct MvccStore {
    apply_seq: AtomicU64,
    current_rev: AtomicI64,
    compacted_rev: AtomicI64,
    point_shards: Box<[RwLock<FxHashMap<Bytes, StoredKv>>; NUM_SHARDS]>,
    inner: RwLock<MvccInner>,
}

impl Default for MvccStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MvccStore {
    pub fn new() -> Self {
        let shards: Vec<RwLock<FxHashMap<Bytes, StoredKv>>> = (0..NUM_SHARDS)
            .map(|_| RwLock::new(FxHashMap::default()))
            .collect();
        let point_shards: Box<[RwLock<FxHashMap<Bytes, StoredKv>>; NUM_SHARDS]> =
            match shards.into_boxed_slice().try_into() {
                Ok(b) => b,
                Err(_) => unreachable!("NUM_SHARDS is constant 64"),
            };
        Self {
            apply_seq: AtomicU64::new(0),
            current_rev: AtomicI64::new(1),
            compacted_rev: AtomicI64::new(0),
            point_shards,
            inner: RwLock::new(MvccInner::default()),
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

    pub fn approx_db_size(&self) -> i64 {
        self.inner.read().approx_bytes as i64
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
                return Ok((rev, found));
            }
        }
        let inner = self.inner.read();
        let rev = self.current_rev.load(Ordering::Acquire);
        let found = inner
            .keys
            .get_key_value(key)
            .and_then(|(k, h)| h.latest().map(|hv| hv.to_stored(k)));
        Ok((rev, found))
    }

    /// Executes a `Range` read query (latest single-key fast path + general ordered scan).
    pub fn range(&self, req: &RangeCmd) -> Result<RangeOutput> {
        if req.key.is_empty() {
            return Err(MvccError::EmptyKey);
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
        Self::range_with_inner(&inner, cur_rev, comp_rev, req)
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
            Some(mut kv) => {
                if count_only {
                    Some(RangeOutput {
                        revision: rev,
                        kvs: Vec::new(),
                        more: false,
                        count: 1,
                    })
                } else {
                    if keys_only {
                        kv.value = Bytes::new();
                    }
                    Some(RangeOutput {
                        revision: rev,
                        kvs: vec![kv],
                        more: false,
                        count: 1,
                    })
                }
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
        cur_rev: i64,
        comp_rev: i64,
        req: &RangeCmd,
    ) -> Result<RangeOutput> {
        if req.key.is_empty() {
            return Err(MvccError::EmptyKey);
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

        let needs_sort = req.sort_order != 0 && !(req.sort_order == 1 && req.sort_target == 0);
        let limit = if req.limit > 0 {
            Some(req.limit as usize)
        } else {
            None
        };

        match &kr {
            KeyRange::Single(k) => {
                if let Some((stored_k, hist)) = inner.keys.get_key_value(k) {
                    let kv_opt = if target_rev == cur_rev {
                        hist.latest()
                    } else {
                        hist.at_revision(target_rev)
                    };
                    if let Some(kv) = kv_opt {
                        if matches_filters(kv) {
                            total_count = 1;
                            if !req.count_only {
                                let mut c = kv.to_stored(stored_k);
                                if req.keys_only {
                                    c.value = Bytes::new();
                                }
                                matched.push(c);
                            }
                        }
                    }
                }
            }
            _ => {
                let bounds = kr.bounds();
                for (stored_k, hist) in inner.keys.range(bounds) {
                    let kv_opt = if target_rev == cur_rev {
                        hist.latest()
                    } else {
                        hist.at_revision(target_rev)
                    };
                    if let Some(kv) = kv_opt {
                        if matches_filters(kv) {
                            total_count += 1;
                            if !req.count_only
                                && (needs_sort || limit.is_none_or(|lim| matched.len() < lim))
                            {
                                let mut c = kv.to_stored(stored_k);
                                if req.keys_only && req.sort_target != 4 {
                                    c.value = Bytes::new();
                                }
                                matched.push(c);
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
            !req.count_only && (total_count as usize) > lim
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
    ///
    /// When `emit_events` is `false` (no active live Watch streams), skips building full
    /// `MvccEvent` payloads while still recording the compact `rev_events` index for
    /// future historical Watch replays.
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

        self.apply_seq.fetch_add(1, Ordering::Release);
        for cmd in cmds {
            let cur_rev = self.current_rev.load(Ordering::Relaxed);
            let comp_rev = self.compacted_rev.load(Ordering::Relaxed);
            results.push(self.apply_locked(&mut inner, cur_rev, comp_rev, cmd, emit_events));
        }
        self.apply_seq.fetch_add(1, Ordering::Release);
        results
    }

    /// Applies one committed deterministic command to the MVCC store.
    pub fn apply(&self, cmd: &StateMachineCommand) -> Result<ApplyOutput> {
        let mut inner = self.inner.write();
        let cur_rev = self.current_rev.load(Ordering::Relaxed);
        let comp_rev = self.compacted_rev.load(Ordering::Relaxed);

        // Begin seqlock write section (odd).
        self.apply_seq.fetch_add(1, Ordering::Release);
        let res = self.apply_locked(&mut inner, cur_rev, comp_rev, cmd, true);
        // End seqlock write section (even).
        self.apply_seq.fetch_add(1, Ordering::Release);

        res
    }

    fn apply_locked(
        &self,
        inner: &mut MvccInner,
        cur_rev: i64,
        comp_rev: i64,
        cmd: &StateMachineCommand,
        emit_events: bool,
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
                )?;
                let final_rev = rev_slot.unwrap_or(cur_rev);
                self.finish_events(inner, final_rev, rev_refs);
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
                )?;
                let final_rev = rev_slot.unwrap_or(cur_rev);
                self.finish_events(inner, final_rev, rev_refs);
                Ok(ApplyOutput {
                    revision: final_rev,
                    result: CommandResult::DeleteRange(out),
                    events,
                })
            }
            StateMachineCommand::Txn(t) => {
                let mut rev_slot = None;
                let mut modified_keys = FxHashSet::default();
                let out = self.exec_txn(
                    inner,
                    cur_rev,
                    comp_rev,
                    &mut rev_slot,
                    &mut modified_keys,
                    t,
                    emit_events,
                    &mut events,
                    &mut rev_refs,
                )?;
                let final_rev = rev_slot.unwrap_or(cur_rev);
                self.finish_events(inner, final_rev, rev_refs);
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
                let mut empty_keys = Vec::new();
                let mut freed_total = 0usize;
                for (k, hist) in &mut inner.keys {
                    freed_total += hist.compact(*revision);
                    if hist.entries.is_empty() {
                        empty_keys.push(k.clone());
                    } else {
                        hist.entries.shrink_to_fit();
                    }
                }
                for k in empty_keys {
                    inner.keys.remove(&k);
                }
                inner.approx_bytes = inner.approx_bytes.saturating_sub(freed_total);
                while let Some((ev_rev, _)) = inner.rev_events.front() {
                    if *ev_rev < *revision {
                        inner.rev_events.pop_front();
                    } else {
                        break;
                    }
                }
                inner.rev_events.shrink_to_fit();
                Ok(ApplyOutput {
                    revision: cur_rev,
                    result: CommandResult::Compact { revision: cur_rev },
                    events,
                })
            }
            StateMachineCommand::LeaseGrant { id, ttl } => {
                if inner.leases.contains_key(id) {
                    return Err(MvccError::LeaseAlreadyExists(*id));
                }
                inner.leases.insert(
                    *id,
                    LeaseRecord {
                        id: *id,
                        granted_ttl: (*ttl).max(1),
                        keys: FxHashSet::default(),
                    },
                );
                Ok(ApplyOutput {
                    revision: cur_rev,
                    result: CommandResult::LeaseGrant {
                        id: *id,
                        ttl: (*ttl).max(1),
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
                    );
                }
                let final_rev = rev_slot.unwrap_or(cur_rev);
                self.finish_events(inner, final_rev, rev_refs);
                Ok(ApplyOutput {
                    revision: final_rev,
                    result: CommandResult::LeaseRevoke {
                        revision: final_rev,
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
    ) {
        if !rev_refs.is_empty() {
            self.current_rev.store(final_rev, Ordering::Release);
            inner.rev_events.push_back((final_rev, rev_refs));
        }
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
    ) -> Result<PutOutput> {
        if p.key.is_empty() {
            return Err(MvccError::EmptyKey);
        }
        let existing_hv = inner.keys.get(&p.key).and_then(|h| h.latest()).cloned();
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
        let target_val = if p.ignore_value {
            existing_hv
                .as_ref()
                .map_or_else(Bytes::new, |e| e.value.clone())
        } else {
            p.value.clone()
        };

        // Detach old lease if changed.
        if let Some(ref prev) = existing_hv {
            if prev.lease != 0 && prev.lease != target_lease {
                if let Some(old_l) = inner.leases.get_mut(&prev.lease) {
                    old_l.keys.remove(&p.key);
                }
            }
        }
        // Attach new lease.
        if target_lease != 0 {
            if let Some(new_l) = inner.leases.get_mut(&target_lease) {
                new_l.keys.insert(p.key.clone());
            }
        }

        let (create_rev, version) = match &existing_hv {
            Some(prev) => (prev.create_revision, prev.version + 1),
            None => (new_rev, 1),
        };

        let hist_val = HistValue {
            value: target_val,
            create_revision: create_rev,
            mod_revision: new_rev,
            version,
            lease: target_lease,
        };
        let stored = hist_val.to_stored(&p.key);

        inner.approx_bytes += hist_val.approx_size();
        inner
            .keys
            .entry(p.key.clone())
            .or_default()
            .entries
            .push(HistoryEntry::Put(hist_val));

        // Update 64-shard point lookup map.
        self.point_shards[Self::shard_index(&p.key)]
            .write()
            .insert(p.key.clone(), stored.clone());

        rev_refs.push(RevEventRef {
            key: p.key.clone(),
            kind: EventKind::Put,
        });

        let prev_stored = if p.prev_kv || emit_events {
            existing_hv.as_ref().map(|e| e.to_stored(&p.key))
        } else {
            None
        };

        if emit_events {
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
    ) -> Option<StoredKv> {
        let prev = inner
            .keys
            .get(key)
            .and_then(|h| h.latest())
            .map(|hv| hv.to_stored(key))?;
        let new_rev = Self::allocate_rev(cur_rev, rev_slot);

        if prev.lease != 0 {
            if let Some(l) = inner.leases.get_mut(&prev.lease) {
                l.keys.remove(key);
            }
        }
        if let Some(hist) = inner.keys.get_mut(key) {
            hist.entries.push(HistoryEntry::Delete {
                mod_revision: new_rev,
            });
            inner.approx_bytes += 16;
        }
        self.point_shards[Self::shard_index(key)]
            .write()
            .remove(key);

        rev_refs.push(RevEventRef {
            key: key.clone(),
            kind: EventKind::Delete,
        });

        if emit_events {
            let del_kv = StoredKv {
                key: key.clone(),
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
        Some(prev)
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
            if let Some(prev) =
                self.delete_single_key(inner, cur_rev, rev_slot, &k, emit_events, events, rev_refs)
            {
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

    #[allow(clippy::too_many_arguments)]
    fn exec_txn(
        &self,
        inner: &mut MvccInner,
        cur_rev: i64,
        comp_rev: i64,
        rev_slot: &mut Option<i64>,
        modified_keys: &mut FxHashSet<Bytes>,
        t: &TxnCmd,
        emit_events: bool,
        events: &mut SmallVec<[MvccEvent; 2]>,
        rev_refs: &mut SmallVec<[RevEventRef; 1]>,
    ) -> Result<TxnOutput> {
        let succeeded = t.compare.iter().all(|c| Self::eval_compare(inner, c));
        let ops = if succeeded { &t.success } else { &t.failure };

        // Validate branch before mutating (catch empty key, duplicate puts, missing leases).
        Self::validate_txn_branch(inner, modified_keys, ops)?;

        let mut responses = Vec::with_capacity(ops.len());
        for op in ops {
            match op {
                TxnOp::Range(r) => {
                    let eff_rev = rev_slot.unwrap_or(cur_rev);
                    let out = Self::range_with_inner(inner, eff_rev, comp_rev, r)?;
                    responses.push(TxnOpResult::Range(out));
                }
                TxnOp::Put(p) => {
                    modified_keys.insert(p.key.clone());
                    let out =
                        self.exec_put(inner, cur_rev, rev_slot, p, emit_events, events, rev_refs)?;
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
                    )?;
                    responses.push(TxnOpResult::DeleteRange(out));
                }
                TxnOp::Txn(nested) => {
                    let out = self.exec_txn(
                        inner,
                        cur_rev,
                        comp_rev,
                        rev_slot,
                        modified_keys,
                        nested,
                        emit_events,
                        events,
                        rev_refs,
                    )?;
                    responses.push(TxnOpResult::Txn(out));
                }
            }
        }

        let final_rev = rev_slot.unwrap_or(cur_rev);
        Ok(TxnOutput {
            revision: final_rev,
            succeeded,
            responses,
        })
    }

    fn validate_txn_branch(
        inner: &MvccInner,
        already_modified: &FxHashSet<Bytes>,
        ops: &[TxnOp],
    ) -> Result<()> {
        let mut local_puts = FxHashSet::default();
        for op in ops {
            match op {
                TxnOp::Put(p) => {
                    if p.key.is_empty() {
                        return Err(MvccError::EmptyKey);
                    }
                    if already_modified.contains(&p.key) || !local_puts.insert(p.key.clone()) {
                        return Err(MvccError::DuplicateKeyInTxn);
                    }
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
                TxnOp::DeleteRange(d) => {
                    if d.key.is_empty() {
                        return Err(MvccError::EmptyKey);
                    }
                }
                TxnOp::Range(r) => {
                    if r.key.is_empty() {
                        return Err(MvccError::EmptyKey);
                    }
                }
                TxnOp::Txn(_) => {}
            }
        }
        Ok(())
    }

    fn eval_compare(inner: &MvccInner, c: &CompareCmd) -> bool {
        let eval_single = |kv: Option<&HistValue>| -> bool {
            let ord = match &c.target {
                CompareTargetValue::Version(v) => kv.map_or(0, |k| k.version).cmp(v),
                CompareTargetValue::CreateRevision(v) => kv.map_or(0, |k| k.create_revision).cmp(v),
                CompareTargetValue::ModRevision(v) => kv.map_or(0, |k| k.mod_revision).cmp(v),
                CompareTargetValue::Lease(v) => kv.map_or(0, |k| k.lease).cmp(v),
                CompareTargetValue::Value(v) => {
                    let cur: &[u8] = kv.map_or(&[], |k| k.value.as_ref());
                    cur.cmp(v.as_ref())
                }
            };
            match c.op {
                CompareOp::Equal => ord == std::cmp::Ordering::Equal,
                CompareOp::Greater => ord == std::cmp::Ordering::Greater,
                CompareOp::Less => ord == std::cmp::Ordering::Less,
                CompareOp::NotEqual => ord != std::cmp::Ordering::Equal,
            }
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
                    if !eval_single(Some(kv)) {
                        return false;
                    }
                }
            }
            if !found_any {
                eval_single(None)
            } else {
                true
            }
        }
    }

    /// Retrieves historical Watch events for `range` with `revision >= start_rev`,
    /// reconstructing `kv` and `prev_kv` on demand from compact `KeyHistory`.
    pub fn events_since(&self, start_rev: i64, range: &KeyRange) -> Result<(i64, Vec<MvccEvent>)> {
        let inner = self.inner.read();
        let cur_rev = self.current_rev.load(Ordering::Acquire);
        let comp_rev = self.compacted_rev.load(Ordering::Acquire);
        if start_rev < comp_rev {
            return Err(MvccError::Compacted(comp_rev));
        }
        let mut out = Vec::new();
        let idx = inner.rev_events.partition_point(|(r, _)| *r < start_rev);
        for (rev, refs) in inner.rev_events.iter().skip(idx) {
            for r in refs {
                if !range.contains(&r.key) {
                    continue;
                }
                let prev_kv = inner
                    .keys
                    .get(&r.key)
                    .and_then(|h| h.at_revision(*rev - 1))
                    .map(|hv| hv.to_stored(&r.key));
                let kv = match r.kind {
                    EventKind::Put => inner
                        .keys
                        .get(&r.key)
                        .and_then(|h| h.at_revision(*rev))
                        .map(|hv| hv.to_stored(&r.key))
                        .unwrap_or_else(|| StoredKv {
                            key: r.key.clone(),
                            value: Bytes::new(),
                            create_revision: *rev,
                            mod_revision: *rev,
                            version: 1,
                            lease: 0,
                        }),
                    EventKind::Delete => StoredKv {
                        key: r.key.clone(),
                        value: Bytes::new(),
                        create_revision: 0,
                        mod_revision: *rev,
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
        }
        Ok((cur_rev, out))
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
            if let Some(kv) = hist.at_revision(target_rev) {
                hasher.update(&(k.len() as u32).to_le_bytes());
                hasher.update(k);
                hasher.update(&(kv.value.len() as u32).to_le_bytes());
                hasher.update(&kv.value);
                hasher.update(&kv.create_revision.to_le_bytes());
                hasher.update(&kv.mod_revision.to_le_bytes());
                hasher.update(&kv.version.to_le_bytes());
                hasher.update(&kv.lease.to_le_bytes());
            }
        }
        Ok((hasher.finalize(), cur_rev, comp_rev))
    }

    /// Produces a deterministic binary snapshot of the entire MVCC + Lease state.
    pub fn snapshot_bytes(&self) -> Bytes {
        let inner = self.inner.read();
        let cur_rev = self.current_rev.load(Ordering::Acquire);
        let comp_rev = self.compacted_rev.load(Ordering::Acquire);
        let mut buf = BytesMut::with_capacity(inner.approx_bytes.max(1024));
        buf.put_slice(&SNAP_MAGIC);
        buf.put_i64_le(cur_rev);
        buf.put_i64_le(comp_rev);

        buf.put_u32_le(inner.keys.len() as u32);
        for (k, hist) in &inner.keys {
            buf.put_u32_le(k.len() as u32);
            buf.put_slice(k);
            buf.put_u32_le(hist.entries.len() as u32);
            for e in &hist.entries {
                match e {
                    HistoryEntry::Put(kv) => {
                        buf.put_u8(1);
                        buf.put_u32_le(kv.value.len() as u32);
                        buf.put_slice(&kv.value);
                        buf.put_i64_le(kv.create_revision);
                        buf.put_i64_le(kv.mod_revision);
                        buf.put_i64_le(kv.version);
                        buf.put_i64_le(kv.lease);
                    }
                    HistoryEntry::Delete { mod_revision } => {
                        buf.put_u8(2);
                        buf.put_i64_le(*mod_revision);
                    }
                }
            }
        }

        buf.put_u32_le(inner.leases.len() as u32);
        let mut lease_ids: Vec<i64> = inner.leases.keys().copied().collect();
        lease_ids.sort_unstable();
        for id in lease_ids {
            if let Some(l) = inner.leases.get(&id) {
                buf.put_i64_le(l.id);
                buf.put_i64_le(l.granted_ttl);
                buf.put_u32_le(l.keys.len() as u32);
                let mut lkeys: Vec<&Bytes> = l.keys.iter().collect();
                lkeys.sort();
                for k in lkeys {
                    buf.put_u32_le(k.len() as u32);
                    buf.put_slice(k);
                }
            }
        }

        buf.freeze()
    }

    /// Replaces the entire MVCC + Lease state from a binary snapshot.
    pub fn restore_snapshot(&self, raw: &[u8]) -> Result<()> {
        if raw.len() < 24 || raw[0..4] != SNAP_MAGIC {
            return Err(MvccError::InvalidSnapshot("bad magic or truncated".into()));
        }
        let mut pos = 4usize;
        let cur_rev = snap_i64(raw, &mut pos)?;
        let comp_rev = snap_i64(raw, &mut pos)?;

        let key_count = snap_u32(raw, &mut pos)? as usize;
        let mut new_inner = MvccInner::default();
        let mut new_points: Vec<FxHashMap<Bytes, StoredKv>> =
            (0..NUM_SHARDS).map(|_| FxHashMap::default()).collect();

        for _ in 0..key_count {
            let key = snap_bytes(raw, &mut pos)?;
            let entry_count = snap_u32(raw, &mut pos)? as usize;
            let mut hist = KeyHistory::default();
            for _ in 0..entry_count {
                let kind = snap_u8(raw, &mut pos)?;
                match kind {
                    1 => {
                        let value = snap_bytes(raw, &mut pos)?;
                        let create_revision = snap_i64(raw, &mut pos)?;
                        let mod_revision = snap_i64(raw, &mut pos)?;
                        let version = snap_i64(raw, &mut pos)?;
                        let lease = snap_i64(raw, &mut pos)?;
                        let hv = HistValue {
                            value,
                            create_revision,
                            mod_revision,
                            version,
                            lease,
                        };
                        new_inner.approx_bytes += hv.approx_size();
                        hist.entries.push(HistoryEntry::Put(hv));
                    }
                    2 => {
                        let mod_revision = snap_i64(raw, &mut pos)?;
                        new_inner.approx_bytes += 16;
                        hist.entries.push(HistoryEntry::Delete { mod_revision });
                    }
                    other => {
                        return Err(MvccError::InvalidSnapshot(format!(
                            "unknown history entry tag {other}"
                        )));
                    }
                }
            }
            if let Some(latest) = hist.latest() {
                let idx = Self::shard_index(&key);
                new_points[idx].insert(key.clone(), latest.to_stored(&key));
            }
            new_inner.keys.insert(key, hist);
        }

        let lease_count = snap_u32(raw, &mut pos)? as usize;
        for _ in 0..lease_count {
            let id = snap_i64(raw, &mut pos)?;
            let granted_ttl = snap_i64(raw, &mut pos)?;
            let kcount = snap_u32(raw, &mut pos)? as usize;
            let mut keys = FxHashSet::default();
            for _ in 0..kcount {
                keys.insert(snap_bytes(raw, &mut pos)?);
            }
            new_inner.leases.insert(
                id,
                LeaseRecord {
                    id,
                    granted_ttl,
                    keys,
                },
            );
        }

        let mut inner = self.inner.write();
        self.apply_seq.fetch_add(1, Ordering::Release);
        *inner = new_inner;
        for (i, map) in new_points.into_iter().enumerate() {
            *self.point_shards[i].write() = map;
        }
        self.current_rev.store(cur_rev, Ordering::Release);
        self.compacted_rev.store(comp_rev, Ordering::Release);
        self.apply_seq.fetch_add(1, Ordering::Release);
        Ok(())
    }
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
    use proptest::prelude::*;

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

        // Historical read at rev 2 sees v1
        let hist = store.range(&range_single(b"a", 2)).expect("range rev 2");
        assert_eq!(hist.kvs.len(), 1);
        assert_eq!(hist.kvs[0].value, Bytes::from_static(b"v1"));
        assert_eq!(hist.kvs[0].version, 1);

        // Latest read hits fast path and sees v2
        let latest = store.range(&range_single(b"a", 0)).expect("range latest");
        assert_eq!(latest.kvs[0].value, Bytes::from_static(b"v2"));
        assert_eq!(latest.kvs[0].version, 2);
        assert_eq!(latest.kvs[0].create_revision, 2);
        assert_eq!(latest.kvs[0].mod_revision, 3);

        // Delete missing key does not bump revision
        let d0 = store
            .apply(&StateMachineCommand::DeleteRange(DeleteRangeCmd {
                key: Bytes::from_static(b"missing"),
                range_end: Bytes::new(),
                prev_kv: false,
            }))
            .expect("delete missing");
        assert_eq!(d0.revision, 4);

        // Compact at rev 3 removes v1 (rev 2), preserves v2 (rev 3)
        store
            .apply(&StateMachineCommand::Compact { revision: 3 })
            .expect("compact 3");
        assert_eq!(
            store.range(&range_single(b"a", 2)).unwrap_err(),
            MvccError::Compacted(3)
        );
        let at3 = store.range(&range_single(b"a", 3)).expect("range rev 3");
        assert_eq!(at3.kvs[0].value, Bytes::from_static(b"v2"));

        // Prefix scan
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
    fn test_txn_cas_and_single_revision_and_lease_revoke() {
        let store = MvccStore::new();
        store
            .apply(&StateMachineCommand::LeaseGrant { id: 42, ttl: 10 })
            .expect("grant");

        // Txn: if version(k1) == 0 => put k1=1 (lease 42) and put k2=2 (lease 42)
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
        // Both keys share the single Txn revision 2
        assert_eq!(
            store.range(&range_single(b"k1", 0)).expect("k1").kvs[0].mod_revision,
            2
        );
        assert_eq!(
            store.range(&range_single(b"k2", 0)).expect("k2").kvs[0].mod_revision,
            2
        );

        // Lease revoke deletes both keys atomically in revision 3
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
            ops in prop::collection::vec((0u8..4, 0u8..8, 0u8..100), 1..60)
        ) {
            let store = MvccStore::new();
            let mut last_rev = store.current_revision();
            for (kind, key_id, val_id) in ops {
                let key = Bytes::from(format!("k{key_id}"));
                let val = Bytes::from(format!("v{val_id}"));
                match kind {
                    0 | 1 => {
                        let cmd = StateMachineCommand::Put(PutCmd {
                            key,
                            value: val,
                            lease: 0,
                            prev_kv: false,
                            ignore_value: false,
                            ignore_lease: false,
                        });
                        // Roundtrip command binary codec too!
                        let enc = cmd.encode();
                        let dec = StateMachineCommand::decode(enc).expect("decode");
                        prop_assert_eq!(&cmd, &dec);
                        let out = store.apply(&dec).expect("put");
                        prop_assert!(out.revision > last_rev);
                        last_rev = out.revision;
                    }
                    2 => {
                        let cmd = StateMachineCommand::DeleteRange(DeleteRangeCmd {
                            key,
                            range_end: Bytes::new(),
                            prev_kv: false,
                        });
                        let out = store.apply(&cmd).expect("del");
                        prop_assert!(out.revision >= last_rev);
                        last_rev = out.revision;
                    }
                    _ => {
                        let rev = store.current_revision();
                        if rev > store.compacted_revision() {
                            let _ = store.apply(&StateMachineCommand::Compact { revision: rev });
                        }
                    }
                }
            }

            // Verify every key via fast point path matches full range scan + snapshot restore.
            let snap = store.snapshot_bytes();
            let restored = MvccStore::new();
            restored.restore_snapshot(&snap).expect("restore");
            prop_assert_eq!(store.hash_kv(0).expect("h1"), restored.hash_kv(0).expect("h2"));

            for key_id in 0u8..8 {
                let key = Bytes::from(format!("k{key_id}"));
                let r_fast = store.range(&RangeCmd {
                    key: key.clone(),
                    range_end: Bytes::new(),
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
                }).expect("fast");
                let r_btree = store.range(&RangeCmd {
                    key: key.clone(),
                    range_end: prefix_end(&key),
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
                }).expect("btree");
                prop_assert_eq!(r_fast.kvs, r_btree.kvs);
            }
        }
    }
}
