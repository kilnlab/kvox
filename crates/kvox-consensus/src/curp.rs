use std::collections::VecDeque;

use bytes::Bytes;
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::types::{KeySpan, ProposeId, SpecEntry};

const MAX_COMMITTED_DEDUP: usize = 65_536;

/// Minimum number of distinct voters in a Raft election quorum (`Q_R = floor(N/2) + 1`)
/// that must hold an uncommitted CURP `SpecEntry` to recover it safely without ever
/// recovering two conflicting commands (`T_rec = floor(Q_R / 2) + 1 > Q_R / 2`).
#[inline]
pub const fn curp_recovery_threshold(total_voters: usize) -> usize {
    if total_voters <= 1 {
        return 1;
    }
    let raft_quorum = total_voters / 2 + 1;
    raft_quorum / 2 + 1
}

/// CURP 1-RTT fast-path superquorum size (including the leader) computed strictly from
/// `total_voters` (total voting members in the cluster, NEVER the reachable subset).
///
/// Satisfies `fast_quorum + raft_quorum - total_voters == curp_recovery_threshold(total_voters)`
/// for all `total_voters >= 1`:
/// - N=1: fast_quorum = 1, recovery = 1
/// - N=2: fast_quorum = 2, recovery = 2
/// - N=3: fast_quorum = 3, recovery = 2 (Leader + 2 witnesses; zero single-witness recovery!)
/// - N=4: fast_quorum = 3, recovery = 2
/// - N=5: fast_quorum = 4, recovery = 2 (tolerates 1 down replica even on fast path!)
/// - N=7: fast_quorum = 6, recovery = 3
#[inline]
pub const fn curp_fast_quorum(total_voters: usize) -> usize {
    if total_voters <= 1 {
        return 1;
    }
    let raft_quorum = total_voters / 2 + 1;
    let rec = curp_recovery_threshold(total_voters);
    total_voters - raft_quorum + rec
}

/// CURP Speculative Pool with O(1) single-key conflict detection and bounded dedup cache.
#[derive(Debug, Default)]
pub struct SpecPool {
    entries: FxHashMap<ProposeId, SpecEntry>,
    /// Fast O(1) index for single-key commands (the 99% WAN Put/CAS fast path).
    single_keys: FxHashMap<Bytes, SmallVec<[ProposeId; 2]>>,
    /// Range / All spans (typically empty or very small).
    range_entries: Vec<(ProposeId, KeySpan)>,
    /// Bounded FIFO dedup set of recently committed `ProposeId`s to guarantee idempotency
    /// during CURP crash recovery and client retries.
    committed_set: FxHashSet<ProposeId>,
    committed_order: VecDeque<ProposeId>,
}

impl SpecPool {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn contains(&self, id: &ProposeId) -> bool {
        self.entries.contains_key(id)
    }

    #[inline]
    pub fn is_committed(&self, id: &ProposeId) -> bool {
        self.committed_set.contains(id)
    }

    pub fn mark_committed(&mut self, id: ProposeId) {
        self.remove(&id);
        if self.committed_set.insert(id) {
            self.committed_order.push_back(id);
            while self.committed_order.len() > MAX_COMMITTED_DEDUP {
                if let Some(old) = self.committed_order.pop_front() {
                    self.committed_set.remove(&old);
                }
            }
        }
    }

    /// Checks whether any entry currently in the speculative pool conflicts with `spans`
    /// (excluding `ignore_id` if present).
    pub fn conflicts_with(&self, spans: &[KeySpan], ignore_id: Option<ProposeId>) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        for sp in spans {
            match sp {
                KeySpan::Single(k) => {
                    if let Some(ids) = self.single_keys.get(k) {
                        if ids.iter().any(|id| Some(*id) != ignore_id) {
                            return true;
                        }
                    }
                    for (id, r) in &self.range_entries {
                        if Some(*id) != ignore_id && r.contains(k) {
                            return true;
                        }
                    }
                }
                KeySpan::Range { .. } | KeySpan::All => {
                    for (id, entry) in &self.entries {
                        if Some(*id) == ignore_id {
                            continue;
                        }
                        if entry.spans.iter().any(|existing| existing.overlaps(sp)) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    pub fn insert(&mut self, entry: SpecEntry) {
        if self.entries.contains_key(&entry.id) {
            return;
        }
        let id = entry.id;
        for sp in &entry.spans {
            match sp {
                KeySpan::Single(k) => {
                    self.single_keys.entry(k.clone()).or_default().push(id);
                }
                other => {
                    self.range_entries.push((id, other.clone()));
                }
            }
        }
        self.entries.insert(id, entry);
    }

    pub fn remove(&mut self, id: &ProposeId) -> Option<SpecEntry> {
        let entry = self.entries.remove(id)?;
        for sp in &entry.spans {
            if let KeySpan::Single(k) = sp {
                if let Some(vec) = self.single_keys.get_mut(k) {
                    vec.retain(|x| x != id);
                    if vec.is_empty() {
                        self.single_keys.remove(k);
                    }
                }
            }
        }
        self.range_entries.retain(|(eid, _)| eid != id);
        Some(entry)
    }

    pub fn snapshot(&self) -> Vec<SpecEntry> {
        self.entries.values().cloned().collect()
    }

    /// Evicts all speculative entries from terms strictly older than `min_term`.
    /// By the CURP Term-Barrier Theorem, once any entry in term `T` commits,
    /// all fast-committed commands from terms `< T` have already been recovered
    /// and committed, so older witness entries must never be re-proposed.
    pub fn evict_older_than_term(&mut self, min_term: u64) -> Vec<ProposeId> {
        let stale: Vec<ProposeId> = self
            .entries
            .values()
            .filter(|e| e.term < min_term)
            .map(|e| e.id)
            .collect();
        for id in &stale {
            self.remove(id);
        }
        stale
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_spec_pool_conflict_and_eviction() {
        let mut pool = SpecPool::new();
        let id1 = ProposeId {
            client_id: 1,
            seq_num: 1,
        };
        let id2 = ProposeId {
            client_id: 2,
            seq_num: 1,
        };
        let k1 = KeySpan::Single(Bytes::from_static(b"k1"));
        let k2 = KeySpan::Single(Bytes::from_static(b"k2"));

        pool.insert(SpecEntry {
            id: id1,
            term: 1,
            data: Bytes::new(),
            spans: smallvec::smallvec![k1.clone()],
        });

        assert!(pool.conflicts_with(std::slice::from_ref(&k1), None));
        assert!(!pool.conflicts_with(std::slice::from_ref(&k1), Some(id1)));
        assert!(!pool.conflicts_with(std::slice::from_ref(&k2), None));

        pool.insert(SpecEntry {
            id: id2,
            term: 1,
            data: Bytes::new(),
            spans: smallvec::smallvec![k2.clone()],
        });
        assert!(pool.conflicts_with(&[KeySpan::All], None));

        pool.mark_committed(id1);
        assert!(!pool.conflicts_with(&[k1], None));
        assert!(pool.is_committed(&id1));
    }
}
