use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use parking_lot::RwLock;
use retcd_mvcc::{EventKind, KeyRange, MvccEvent};
use retcd_proto::etcdserverpb::{ResponseHeader, WatchResponse};
use rustc_hash::{FxHashMap, FxHasher};
use tokio::sync::mpsc;

const NUM_SHARDS: usize = 64;

pub const FILTER_NO_PUT: u8 = 1;
pub const FILTER_NO_DELETE: u8 = 2;

#[derive(Debug)]
pub struct Watcher {
    pub watch_id: i64,
    pub range: KeyRange,
    pub filters: u8,
    pub prev_kv: bool,
    pub progress_notify: bool,
    tx: mpsc::Sender<WatchResponse>,
}

impl Watcher {
    #[inline]
    fn accepts(&self, ev: &MvccEvent) -> bool {
        match ev.kind {
            EventKind::Put if (self.filters & FILTER_NO_PUT) != 0 => false,
            EventKind::Delete if (self.filters & FILTER_NO_DELETE) != 0 => false,
            _ => true,
        }
    }
}

/// Sharded non-blocking Watch Hub.
///
/// Exact-key watchers live in 64 hash shards; range/prefix watchers live in a dedicated
/// list bypassed via a single `AtomicUsize` check when empty. Publishing uses non-blocking
/// `try_send` so high-fanout or slow watchers NEVER stall the MVCC apply loop.
type ExactShard = RwLock<FxHashMap<Bytes, Vec<Arc<Watcher>>>>;

pub struct WatchHub {
    next_watch_id: AtomicI64,
    exact_shards: Box<[ExactShard; NUM_SHARDS]>,
    range_watchers: RwLock<Vec<Arc<Watcher>>>,
    range_count: AtomicUsize,
    total_watchers: AtomicU64,
    events_sent: AtomicU64,
}

impl Default for WatchHub {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchHub {
    pub fn new() -> Self {
        let shards: Vec<ExactShard> = (0..NUM_SHARDS)
            .map(|_| RwLock::new(FxHashMap::default()))
            .collect();
        let exact_shards: Box<[ExactShard; NUM_SHARDS]> = match shards.into_boxed_slice().try_into()
        {
            Ok(b) => b,
            Err(_) => unreachable!("NUM_SHARDS is 64"),
        };
        Self {
            next_watch_id: AtomicI64::new(0),
            exact_shards,
            range_watchers: RwLock::new(Vec::new()),
            range_count: AtomicUsize::new(0),
            total_watchers: AtomicU64::new(0),
            events_sent: AtomicU64::new(0),
        }
    }

    #[inline]
    fn shard_index(key: &[u8]) -> usize {
        let mut h = FxHasher::default();
        key.hash(&mut h);
        (h.finish() as usize) & (NUM_SHARDS - 1)
    }

    pub fn active_count(&self) -> u64 {
        self.total_watchers.load(Ordering::Relaxed)
    }

    pub fn events_sent_total(&self) -> u64 {
        self.events_sent.load(Ordering::Relaxed)
    }

    pub fn alloc_watch_id(&self, requested_id: i64) -> i64 {
        if requested_id != 0 {
            requested_id
        } else {
            self.next_watch_id.fetch_add(1, Ordering::Relaxed)
        }
    }

    pub fn register(
        &self,
        requested_id: i64,
        range: KeyRange,
        filters: u8,
        prev_kv: bool,
        progress_notify: bool,
        tx: mpsc::Sender<WatchResponse>,
    ) -> Arc<Watcher> {
        let watch_id = self.alloc_watch_id(requested_id);
        let watcher = Arc::new(Watcher {
            watch_id,
            range: range.clone(),
            filters,
            prev_kv,
            progress_notify,
            tx,
        });
        match range {
            KeyRange::Single(k) => {
                let idx = Self::shard_index(&k);
                self.exact_shards[idx]
                    .write()
                    .entry(k)
                    .or_default()
                    .push(Arc::clone(&watcher));
            }
            _ => {
                self.range_watchers.write().push(Arc::clone(&watcher));
                self.range_count.fetch_add(1, Ordering::Release);
            }
        }
        self.total_watchers.fetch_add(1, Ordering::Relaxed);
        watcher
    }

    pub fn unregister(&self, watcher: &Watcher) {
        let mut removed = false;
        match &watcher.range {
            KeyRange::Single(k) => {
                let idx = Self::shard_index(k);
                let mut map = self.exact_shards[idx].write();
                if let Some(list) = map.get_mut(k) {
                    let before = list.len();
                    list.retain(|w| !std::ptr::eq(Arc::as_ptr(w), watcher));
                    if list.len() < before {
                        removed = true;
                    }
                    if list.is_empty() {
                        map.remove(k);
                    }
                }
            }
            _ => {
                let mut list = self.range_watchers.write();
                let before = list.len();
                list.retain(|w| !std::ptr::eq(Arc::as_ptr(w), watcher));
                if list.len() < before {
                    removed = true;
                    self.range_count.fetch_sub(1, Ordering::Release);
                }
            }
        }
        if removed {
            self.total_watchers.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Publishes committed MVCC events from one revision to all matching watchers.
    /// Completely non-blocking (`try_send`) — zero write-path stall under high fan-out.
    pub fn publish(
        &self,
        cluster_id: u64,
        member_id: u64,
        raft_term: u64,
        revision: i64,
        events: &[MvccEvent],
    ) {
        if events.is_empty() || self.total_watchers.load(Ordering::Relaxed) == 0 {
            return;
        }

        let header = ResponseHeader {
            cluster_id,
            member_id,
            revision,
            raft_term,
        };

        // Group matching events per watcher pointer (for Txn multi-key atomicity within one rev).
        let mut per_watcher: FxHashMap<usize, (Arc<Watcher>, Vec<retcd_proto::mvccpb::Event>)> =
            FxHashMap::default();
        let has_range = self.range_count.load(Ordering::Acquire) > 0;

        for ev in events {
            // Exact-key shard lookup (O(1))
            let shard_idx = Self::shard_index(&ev.kv.key);
            {
                let shard = self.exact_shards[shard_idx].read();
                if let Some(list) = shard.get(&ev.kv.key) {
                    for w in list {
                        if w.accepts(ev) {
                            let ptr = Arc::as_ptr(w) as usize;
                            per_watcher
                                .entry(ptr)
                                .or_insert_with(|| (Arc::clone(w), Vec::with_capacity(1)))
                                .1
                                .push(ev.to_proto(w.prev_kv));
                        }
                    }
                }
            }

            // Range/prefix watchers (skipped completely when range_count == 0)
            if has_range {
                let list = self.range_watchers.read();
                for w in list.iter() {
                    if w.range.contains(&ev.kv.key) && w.accepts(ev) {
                        let ptr = Arc::as_ptr(w) as usize;
                        per_watcher
                            .entry(ptr)
                            .or_insert_with(|| (Arc::clone(w), Vec::with_capacity(1)))
                            .1
                            .push(ev.to_proto(w.prev_kv));
                    }
                }
            }
        }

        let mut sent_count = 0u64;
        for (_, (w, evs)) in per_watcher {
            let n = evs.len() as u64;
            let resp = WatchResponse {
                header: Some(header),
                watch_id: w.watch_id,
                created: false,
                canceled: false,
                compact_revision: 0,
                cancel_reason: String::new(),
                fragment: false,
                events: evs,
            };
            if w.tx.try_send(resp).is_ok() {
                sent_count += n;
            }
        }
        if sent_count > 0 {
            self.events_sent.fetch_add(sent_count, Ordering::Relaxed);
        }
    }
}
