//! Production-grade, zero-drop Watch Hub with $O(|k| + \log W + M)$ indexing and
//! etcd-equivalent `synced` / `unsynced` backpressure state machine.
//!
//! Architecture:
//! - **Exact-key watchers** (`KeyRange::Single`): 64 hash shards ($O(1)$ lookup).
//! - **Prefix watchers** (`[prefix, prefix_end(prefix))`): compressed byte **Prefix Radix Trie**
//!   ($O(|k| + M)$ lookup, independent of total watcher count $W$).
//! - **General range watchers** (`[start, end)` / `[start, +inf)`): AVL-balanced augmented
//!   **Interval Tree** ($O(\log W + M)$ stabbing queries).
//! - **Global watchers** (`KeyRange::All`): dedicated list gated by `AtomicUsize`.
//!
//! Zero-drop backpressure (`synced` / `unsynced`):
//! - `publish()` NEVER silently drops events on `TrySendError::Full` and NEVER blocks the
//!   Raft/MVCC apply hot path.
//! - When a watcher's bounded channel fills, `publish()` atomically demotes it to `unsynced`
//!   at the exact missing revision `next_rev` and removes it from the `synced` index.
//! - A background async recovery task replays missed revisions in bounded batches from
//!   `MvccStore` (hot `rev_events` + cold `rev_blocks` on disk) strictly in ascending revision
//!   order once queue capacity opens up, promoting the watcher seamlessly back to `synced`
//!   once caught up.
//! - If `Compact` overtakes an `unsynced` watcher's `next_rev`, it receives an etcd v3
//!   cancellation response (`canceled = true`, `compact_revision = <rev>`) so Kubernetes
//!   Informers safely trigger Re-List without silent data loss.

use std::cmp::Ordering as CmpOrdering;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use kvox_mvcc::{EventKind, KeyRange, MvccError, MvccEvent, MvccStore};
use kvox_proto::etcdserverpb::{ResponseHeader, WatchResponse};
use parking_lot::Mutex;
use rustc_hash::{FxHashMap, FxHasher};
use smallvec::SmallVec;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch as tokio_watch, Notify};

use crate::metrics::ServerMetrics;

const NUM_SHARDS: usize = 64;

/// Default bounded per-watcher channel capacity. Large enough to absorb bursts without
/// unnecessary demotions, small enough to keep per-watcher memory tightly bounded.
pub const DEFAULT_WATCH_CHANNEL_CAPACITY: usize = 256;

/// Maximum matching revisions fetched per recovery pass per watcher.
const RECOVERY_MAX_MATCH_REVS: usize = 64;

/// Maximum total revisions scanned per recovery pass per watcher (keeps MVCC read lock short).
const RECOVERY_MAX_SCAN_REVS: usize = 4096;

pub const FILTER_NO_PUT: u8 = 1;
pub const FILTER_NO_DELETE: u8 = 2;

const STATE_SYNCED: u8 = 0;
const STATE_UNSYNCED: u8 = 1;
const STATE_CLOSED: u8 = 2;

#[derive(Debug)]
pub struct Watcher {
    pub uid: u64,
    pub watch_id: i64,
    pub range: KeyRange,
    pub filters: u8,
    pub prev_kv: bool,
    pub progress_notify: bool,
    tx: mpsc::Sender<WatchResponse>,
    state: AtomicU8,
    /// Exact next revision expected by this watcher (inclusive).
    /// Prevents both gaps and duplicates across `synced` <-> `unsynced` transitions.
    next_rev: AtomicI64,
    /// Set to `true` when demoted from `synced` due to slow-consumer backpressure
    /// (distinguishes genuine slow-consumer recoveries from initial `start_revision > 0` catchup).
    was_demoted: AtomicBool,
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

    #[inline]
    pub fn is_unsynced(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_UNSYNCED
    }

    #[inline]
    pub fn next_rev(&self) -> i64 {
        self.next_rev.load(Ordering::Acquire)
    }
}

/// Outcome of registering a new Watch stream with MVCC state awareness.
pub enum RegisterOutcome {
    Registered {
        watcher: Arc<Watcher>,
        created_rev: i64,
    },
    Compacted {
        watch_id: i64,
        current_rev: i64,
        compact_rev: i64,
    },
    QuotaExceeded,
}

// ============================================================================
// Compressed Prefix Radix Trie — O(|key| + M) lookup independent of W
// ============================================================================

#[derive(Default)]
struct RadixNode {
    edge: SmallVec<[u8; 16]>,
    watchers: Vec<Arc<Watcher>>,
    /// Children kept strictly sorted by `child.edge[0]`.
    children: Vec<RadixNode>,
}

#[inline]
fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

#[derive(Default)]
struct PrefixRadixTrie {
    root: RadixNode,
}

impl PrefixRadixTrie {
    fn insert(&mut self, prefix: &[u8], watcher: Arc<Watcher>) {
        Self::insert_rec(&mut self.root, prefix, watcher);
    }

    fn insert_rec(node: &mut RadixNode, rem: &[u8], watcher: Arc<Watcher>) {
        if rem.is_empty() {
            node.watchers.push(watcher);
            return;
        }
        let first = rem[0];
        match node.children.binary_search_by_key(&first, |c| c.edge[0]) {
            Err(pos) => {
                node.children.insert(
                    pos,
                    RadixNode {
                        edge: SmallVec::from_slice(rem),
                        watchers: vec![watcher],
                        children: Vec::new(),
                    },
                );
            }
            Ok(pos) => {
                let child = &mut node.children[pos];
                let lcp = common_prefix_len(&child.edge, rem);
                if lcp == child.edge.len() {
                    Self::insert_rec(child, &rem[lcp..], watcher);
                    return;
                }
                // Split existing edge at `lcp`.
                let mut old_child = node.children.remove(pos);
                let shared: SmallVec<[u8; 16]> = SmallVec::from_slice(&old_child.edge[..lcp]);
                let old_suffix: SmallVec<[u8; 16]> = SmallVec::from_slice(&old_child.edge[lcp..]);
                old_child.edge = old_suffix;

                let mut mid = RadixNode {
                    edge: shared,
                    watchers: Vec::new(),
                    children: Vec::with_capacity(2),
                };
                if lcp == rem.len() {
                    mid.watchers.push(watcher);
                    mid.children.push(old_child);
                } else {
                    let new_leaf = RadixNode {
                        edge: SmallVec::from_slice(&rem[lcp..]),
                        watchers: vec![watcher],
                        children: Vec::new(),
                    };
                    if old_child.edge[0] < new_leaf.edge[0] {
                        mid.children.push(old_child);
                        mid.children.push(new_leaf);
                    } else {
                        mid.children.push(new_leaf);
                        mid.children.push(old_child);
                    }
                }
                node.children.insert(pos, mid);
            }
        }
    }

    fn remove(&mut self, prefix: &[u8], uid: u64) -> bool {
        Self::remove_rec(&mut self.root, prefix, uid)
    }

    fn remove_rec(node: &mut RadixNode, rem: &[u8], uid: u64) -> bool {
        if rem.is_empty() {
            let before = node.watchers.len();
            node.watchers.retain(|w| w.uid != uid);
            return node.watchers.len() < before;
        }
        let first = rem[0];
        let Ok(pos) = node.children.binary_search_by_key(&first, |c| c.edge[0]) else {
            return false;
        };
        if !rem.starts_with(&node.children[pos].edge) {
            return false;
        }
        let edge_len = node.children[pos].edge.len();
        let removed = Self::remove_rec(&mut node.children[pos], &rem[edge_len..], uid);
        if removed {
            let child = &mut node.children[pos];
            if child.watchers.is_empty() {
                if child.children.is_empty() {
                    node.children.remove(pos);
                } else if child.children.len() == 1 {
                    // Path-compress dead internal node back into its sole child.
                    let only = child.children.remove(0);
                    child.edge.extend_from_slice(&only.edge);
                    child.watchers = only.watchers;
                    child.children = only.children;
                }
            }
        }
        removed
    }

    fn collect_all(&self, out: &mut Vec<Arc<Watcher>>) {
        Self::collect_all_rec(&self.root, out);
    }

    fn collect_all_rec(node: &RadixNode, out: &mut Vec<Arc<Watcher>>) {
        out.extend(node.watchers.iter().cloned());
        for c in &node.children {
            Self::collect_all_rec(c, out);
        }
    }

    /// Visits every watcher whose prefix matches `key` in $O(|key| + M)$ with zero allocations.
    #[inline]
    fn collect_matching(&self, key: &[u8], mut f: impl FnMut(&Arc<Watcher>)) {
        let mut node = &self.root;
        let mut rem = key;
        loop {
            for w in &node.watchers {
                f(w);
            }
            if rem.is_empty() || node.children.is_empty() {
                break;
            }
            let first = rem[0];
            let Ok(pos) = node.children.binary_search_by_key(&first, |c| c.edge[0]) else {
                break;
            };
            let child = &node.children[pos];
            if !rem.starts_with(&child.edge) {
                break;
            }
            rem = &rem[child.edge.len()..];
            node = child;
        }
    }
}

// ============================================================================
// AVL-Balanced Augmented Interval Tree — O(log W + M) general range queries
// ============================================================================

#[inline]
fn cmp_opt_end(a: Option<&[u8]>, b: Option<&[u8]>) -> CmpOrdering {
    match (a, b) {
        (None, None) => CmpOrdering::Equal,
        (None, Some(_)) => CmpOrdering::Greater, // +inf > finite
        (Some(_), None) => CmpOrdering::Less,
        (Some(x), Some(y)) => x.cmp(y),
    }
}

#[inline]
fn cmp_interval_key(s1: &[u8], e1: Option<&[u8]>, s2: &[u8], e2: Option<&[u8]>) -> CmpOrdering {
    match s1.cmp(s2) {
        CmpOrdering::Equal => cmp_opt_end(e1, e2),
        ord => ord,
    }
}

struct IntervalNode {
    start: Bytes,
    end: Option<Bytes>,
    max_end: Option<Bytes>,
    height: i32,
    watchers: Vec<Arc<Watcher>>,
    left: Option<Box<IntervalNode>>,
    right: Option<Box<IntervalNode>>,
}

impl IntervalNode {
    fn new(start: Bytes, end: Option<Bytes>, watcher: Arc<Watcher>) -> Box<Self> {
        let max_end = end.clone();
        Box::new(Self {
            start,
            end,
            max_end,
            height: 1,
            watchers: vec![watcher],
            left: None,
            right: None,
        })
    }

    #[inline]
    fn h(node: &Option<Box<Self>>) -> i32 {
        node.as_ref().map_or(0, |n| n.height)
    }

    #[inline]
    fn balance_factor(&self) -> i32 {
        Self::h(&self.left) - Self::h(&self.right)
    }

    fn update(&mut self) {
        self.height = 1 + Self::h(&self.left).max(Self::h(&self.right));
        let mut best = self.end.as_ref();
        if let Some(ref l) = self.left {
            if cmp_opt_end(l.max_end.as_deref(), best.map(|b| b.as_ref())) == CmpOrdering::Greater {
                best = l.max_end.as_ref();
            }
        }
        if let Some(ref r) = self.right {
            if cmp_opt_end(r.max_end.as_deref(), best.map(|b| b.as_ref())) == CmpOrdering::Greater {
                best = r.max_end.as_ref();
            }
        }
        self.max_end = best.cloned();
    }

    fn rotate_right(mut y: Box<Self>) -> Box<Self> {
        let Some(mut x) = y.left.take() else {
            return y;
        };
        y.left = x.right.take();
        y.update();
        x.right = Some(y);
        x.update();
        x
    }

    fn rotate_left(mut x: Box<Self>) -> Box<Self> {
        let Some(mut y) = x.right.take() else {
            return x;
        };
        x.right = y.left.take();
        x.update();
        y.left = Some(x);
        y.update();
        y
    }

    fn rebalance(mut node: Box<Self>) -> Box<Self> {
        node.update();
        let bf = node.balance_factor();
        if bf > 1 {
            if let Some(ref left) = node.left {
                if left.balance_factor() < 0 {
                    if let Some(l) = node.left.take() {
                        node.left = Some(Self::rotate_left(l));
                    }
                }
            }
            return Self::rotate_right(node);
        }
        if bf < -1 {
            if let Some(ref right) = node.right {
                if right.balance_factor() > 0 {
                    if let Some(r) = node.right.take() {
                        node.right = Some(Self::rotate_right(r));
                    }
                }
            }
            return Self::rotate_left(node);
        }
        node
    }

    fn insert(
        node: Option<Box<Self>>,
        start: Bytes,
        end: Option<Bytes>,
        watcher: Arc<Watcher>,
    ) -> Box<Self> {
        let Some(mut n) = node else {
            return Self::new(start, end, watcher);
        };
        match cmp_interval_key(
            start.as_ref(),
            end.as_deref(),
            n.start.as_ref(),
            n.end.as_deref(),
        ) {
            CmpOrdering::Equal => {
                n.watchers.push(watcher);
                n
            }
            CmpOrdering::Less => {
                n.left = Some(Self::insert(n.left.take(), start, end, watcher));
                Self::rebalance(n)
            }
            CmpOrdering::Greater => {
                n.right = Some(Self::insert(n.right.take(), start, end, watcher));
                Self::rebalance(n)
            }
        }
    }

    fn take_min(mut node: Box<Self>) -> (Box<Self>, Option<Box<Self>>) {
        if let Some(left) = node.left.take() {
            let (min_node, new_left) = Self::take_min(left);
            node.left = new_left;
            (min_node, Some(Self::rebalance(node)))
        } else {
            let right = node.right.take();
            (node, right)
        }
    }

    fn remove(
        node: Option<Box<Self>>,
        start: &[u8],
        end: Option<&[u8]>,
        uid: u64,
        removed: &mut bool,
    ) -> Option<Box<Self>> {
        let mut n = node?;
        match cmp_interval_key(start, end, n.start.as_ref(), n.end.as_deref()) {
            CmpOrdering::Less => {
                n.left = Self::remove(n.left.take(), start, end, uid, removed);
                Some(Self::rebalance(n))
            }
            CmpOrdering::Greater => {
                n.right = Self::remove(n.right.take(), start, end, uid, removed);
                Some(Self::rebalance(n))
            }
            CmpOrdering::Equal => {
                let before = n.watchers.len();
                n.watchers.retain(|w| w.uid != uid);
                if n.watchers.len() < before {
                    *removed = true;
                }
                if !n.watchers.is_empty() {
                    return Some(n);
                }
                match (n.left.take(), n.right.take()) {
                    (None, None) => None,
                    (Some(l), None) => Some(l),
                    (None, Some(r)) => Some(r),
                    (Some(l), Some(r)) => {
                        let (mut succ, new_right) = Self::take_min(r);
                        succ.left = Some(l);
                        succ.right = new_right;
                        Some(Self::rebalance(succ))
                    }
                }
            }
        }
    }

    fn collect_matching<F: FnMut(&Arc<Watcher>)>(&self, key: &[u8], f: &mut F) {
        if let Some(ref me) = self.max_end {
            if me.as_ref() <= key {
                return;
            }
        }
        if let Some(ref left) = self.left {
            left.collect_matching(key, f);
        }
        if self.start.as_ref() <= key {
            let end_ok = match &self.end {
                None => true,
                Some(e) => key < e.as_ref(),
            };
            if end_ok {
                for w in &self.watchers {
                    f(w);
                }
            }
            if let Some(ref right) = self.right {
                right.collect_matching(key, f);
            }
        }
    }
}

#[derive(Default)]
struct IntervalTree {
    root: Option<Box<IntervalNode>>,
}

impl IntervalTree {
    fn insert(&mut self, start: Bytes, end: Option<Bytes>, watcher: Arc<Watcher>) {
        let root = self.root.take();
        self.root = Some(IntervalNode::insert(root, start, end, watcher));
    }

    fn remove(&mut self, start: &[u8], end: Option<&[u8]>, uid: u64) -> bool {
        let mut removed = false;
        let root = self.root.take();
        self.root = IntervalNode::remove(root, start, end, uid, &mut removed);
        removed
    }

    #[inline]
    fn collect_all(&self, out: &mut Vec<Arc<Watcher>>) {
        Self::collect_all_rec(&self.root, out);
    }

    fn collect_all_rec(node: &Option<Box<IntervalNode>>, out: &mut Vec<Arc<Watcher>>) {
        let Some(n) = node else {
            return;
        };
        Self::collect_all_rec(&n.left, out);
        out.extend(n.watchers.iter().cloned());
        Self::collect_all_rec(&n.right, out);
    }

    fn collect_matching(&self, key: &[u8], mut f: impl FnMut(&Arc<Watcher>)) {
        if let Some(ref root) = self.root {
            root.collect_matching(key, &mut f);
        }
    }
}

// ============================================================================
// Synced / Unsynced WatchHub
// ============================================================================

type ExactShardMap = FxHashMap<Bytes, Vec<Arc<Watcher>>>;

struct SyncedState {
    /// Highest MVCC revision observed/published to synced watchers.
    published_rev: i64,
    exact_shards: Box<[ExactShardMap; NUM_SHARDS]>,
    prefix_trie: PrefixRadixTrie,
    interval_tree: IntervalTree,
    all_watchers: Vec<Arc<Watcher>>,
    exact_count: usize,
    prefix_count: usize,
    interval_count: usize,
    all_count: usize,
}

impl SyncedState {
    fn new() -> Self {
        let shards: Vec<ExactShardMap> = (0..NUM_SHARDS).map(|_| FxHashMap::default()).collect();
        let exact_shards: Box<[ExactShardMap; NUM_SHARDS]> =
            match shards.into_boxed_slice().try_into() {
                Ok(b) => b,
                Err(_) => unreachable!("NUM_SHARDS is 64"),
            };
        Self {
            published_rev: 0,
            exact_shards,
            prefix_trie: PrefixRadixTrie::default(),
            interval_tree: IntervalTree::default(),
            all_watchers: Vec::new(),
            exact_count: 0,
            prefix_count: 0,
            interval_count: 0,
            all_count: 0,
        }
    }

    #[inline]
    fn shard_index(key: &[u8]) -> usize {
        let mut h = FxHasher::default();
        key.hash(&mut h);
        (h.finish() as usize) & (NUM_SHARDS - 1)
    }

    fn insert_watcher(&mut self, w: Arc<Watcher>) {
        match &w.range {
            KeyRange::Single(k) => {
                let idx = Self::shard_index(k);
                self.exact_shards[idx].entry(k.clone()).or_default().push(w);
                self.exact_count += 1;
            }
            KeyRange::All => {
                self.all_watchers.push(w);
                self.all_count += 1;
            }
            range => {
                if let Some(prefix) = range.as_prefix() {
                    let p_copy: SmallVec<[u8; 64]> = SmallVec::from_slice(prefix);
                    self.prefix_trie.insert(&p_copy, w);
                    self.prefix_count += 1;
                } else if let KeyRange::Range { start, end } = range {
                    self.interval_tree.insert(start.clone(), end.clone(), w);
                    self.interval_count += 1;
                }
            }
        }
    }

    fn remove_watcher(&mut self, w: &Watcher) -> bool {
        match &w.range {
            KeyRange::Single(k) => {
                let idx = Self::shard_index(k);
                let map = &mut self.exact_shards[idx];
                if let Some(list) = map.get_mut(k) {
                    let before = list.len();
                    list.retain(|x| x.uid != w.uid);
                    if list.len() < before {
                        if list.is_empty() {
                            map.remove(k);
                        }
                        self.exact_count = self.exact_count.saturating_sub(1);
                        return true;
                    }
                }
                false
            }
            KeyRange::All => {
                let before = self.all_watchers.len();
                self.all_watchers.retain(|x| x.uid != w.uid);
                if self.all_watchers.len() < before {
                    self.all_count = self.all_count.saturating_sub(1);
                    true
                } else {
                    false
                }
            }
            range => {
                if let Some(prefix) = range.as_prefix() {
                    if self.prefix_trie.remove(prefix, w.uid) {
                        self.prefix_count = self.prefix_count.saturating_sub(1);
                        return true;
                    }
                    false
                } else if let KeyRange::Range { start, end } = range {
                    if self
                        .interval_tree
                        .remove(start.as_ref(), end.as_deref(), w.uid)
                    {
                        self.interval_count = self.interval_count.saturating_sub(1);
                        return true;
                    }
                    false
                } else {
                    false
                }
            }
        }
    }

    fn collect_lagged(&self, snap_rev: i64) -> Vec<Arc<Watcher>> {
        let mut all = Vec::new();
        if self.exact_count > 0 {
            for shard in self.exact_shards.iter() {
                for list in shard.values() {
                    all.extend(list.iter().cloned());
                }
            }
        }
        if self.prefix_count > 0 {
            self.prefix_trie.collect_all(&mut all);
        }
        if self.interval_count > 0 {
            self.interval_tree.collect_all(&mut all);
        }
        if self.all_count > 0 {
            all.extend(self.all_watchers.iter().cloned());
        }
        all.retain(|w| w.next_rev.load(Ordering::Acquire) <= snap_rev);
        all
    }
}

pub struct WatchHub {
    next_uid: AtomicU64,
    next_watch_id: AtomicI64,
    /// Lock ordering invariant: ALWAYS acquire `synced` BEFORE `unsynced`, and NEVER hold
    /// either lock while calling into `MvccStore::events_batch`.
    synced: Mutex<SyncedState>,
    unsynced: Mutex<FxHashMap<u64, Arc<Watcher>>>,
    synced_count: AtomicU64,
    unsynced_count: AtomicU64,
    total_watchers: AtomicU64,
    events_sent: AtomicU64,
    slow_recoveries: AtomicU64,
    unsynced_notify: Notify,
    channel_capacity: usize,
    max_watchers: usize,
    metrics: Option<Arc<ServerMetrics>>,
}

impl Default for WatchHub {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchHub {
    pub fn new() -> Self {
        Self::with_options(DEFAULT_WATCH_CHANNEL_CAPACITY, None)
    }

    pub fn with_metrics(metrics: Arc<ServerMetrics>) -> Self {
        Self::with_options(DEFAULT_WATCH_CHANNEL_CAPACITY, Some(metrics))
    }

    pub fn with_metrics_and_limit(metrics: Arc<ServerMetrics>, max_watchers: usize) -> Self {
        let mut hub = Self::with_options(DEFAULT_WATCH_CHANNEL_CAPACITY, Some(metrics));
        hub.max_watchers = max_watchers.max(1);
        hub
    }

    pub fn with_options(channel_capacity: usize, metrics: Option<Arc<ServerMetrics>>) -> Self {
        Self {
            next_uid: AtomicU64::new(1),
            next_watch_id: AtomicI64::new(0),
            synced: Mutex::new(SyncedState::new()),
            unsynced: Mutex::new(FxHashMap::default()),
            synced_count: AtomicU64::new(0),
            unsynced_count: AtomicU64::new(0),
            total_watchers: AtomicU64::new(0),
            events_sent: AtomicU64::new(0),
            slow_recoveries: AtomicU64::new(0),
            unsynced_notify: Notify::new(),
            channel_capacity: channel_capacity.max(1),
            max_watchers: crate::config::DEFAULT_MAX_WATCHERS_GLOBAL,
            metrics,
        }
    }

    #[inline]
    pub fn channel_capacity(&self) -> usize {
        self.channel_capacity
    }

    #[inline]
    pub fn active_count(&self) -> u64 {
        self.total_watchers.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn synced_count(&self) -> u64 {
        self.synced_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn unsynced_count(&self) -> u64 {
        self.unsynced_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn events_sent_total(&self) -> u64 {
        self.events_sent.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn slow_recoveries_total(&self) -> u64 {
        self.slow_recoveries.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn notify_unsynced(&self) {
        self.unsynced_notify.notify_one();
    }

    #[inline]
    fn mirror_metrics(&self) {
        if let Some(ref m) = self.metrics {
            m.watch_active_watchers.store(
                self.total_watchers.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            m.watch_unsynced_watchers.store(
                self.unsynced_count.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            m.watch_events_sent_total
                .store(self.events_sent.load(Ordering::Relaxed), Ordering::Relaxed);
            m.watch_slow_recoveries_total.store(
                self.slow_recoveries.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
        }
    }

    pub fn alloc_watch_id(&self, requested_id: i64) -> i64 {
        if requested_id != 0 {
            requested_id
        } else {
            self.next_watch_id.fetch_add(1, Ordering::Relaxed)
        }
    }

    /// Registers a watcher against `mvcc` using etcd's exact `synced`/`unsynced` semantics:
    /// - `start_revision == 0`: starts `synced` for all revisions `> cur_rev`.
    /// - `start_revision > 0 && start_revision < compacted_rev`: returns `RegisterOutcome::Compacted`.
    /// - `start_revision > cur_rev`: starts `synced` with `next_rev = start_revision`.
    /// - `0 < start_revision <= cur_rev`: starts `unsynced` at `next_rev = start_revision` and
    ///   wakes the background recovery loop to stream historical events in bounded batches
    ///   before seamlessly promoting to `synced`.
    #[allow(clippy::too_many_arguments)]
    pub fn register_with_mvcc(
        &self,
        mvcc: &MvccStore,
        requested_id: i64,
        range: KeyRange,
        start_revision: i64,
        filters: u8,
        prev_kv: bool,
        progress_notify: bool,
        tx: mpsc::Sender<WatchResponse>,
    ) -> RegisterOutcome {
        if self.total_watchers.load(Ordering::Acquire) as usize >= self.max_watchers {
            return RegisterOutcome::QuotaExceeded;
        }
        let watch_id = self.alloc_watch_id(requested_id);
        let uid = self.next_uid.fetch_add(1, Ordering::Relaxed);

        let mut synced = self.synced.lock();
        let cur_rev = mvcc.current_revision();
        let comp_rev = mvcc.compacted_revision();
        if cur_rev > synced.published_rev {
            synced.published_rev = cur_rev;
        }

        if start_revision > 0 && start_revision < comp_rev {
            return RegisterOutcome::Compacted {
                watch_id,
                current_rev: cur_rev,
                compact_rev: comp_rev,
            };
        }

        let needs_history = start_revision > 0 && start_revision <= cur_rev;
        let init_next_rev = if start_revision > 0 {
            start_revision
        } else {
            cur_rev + 1
        };

        let watcher = Arc::new(Watcher {
            uid,
            watch_id,
            range,
            filters,
            prev_kv,
            progress_notify,
            tx,
            state: AtomicU8::new(if needs_history {
                STATE_UNSYNCED
            } else {
                STATE_SYNCED
            }),
            next_rev: AtomicI64::new(init_next_rev),
            was_demoted: AtomicBool::new(false),
        });

        if needs_history {
            self.unsynced.lock().insert(uid, Arc::clone(&watcher));
            self.unsynced_count.fetch_add(1, Ordering::Release);
            self.total_watchers.fetch_add(1, Ordering::Relaxed);
            drop(synced);
            self.mirror_metrics();
            self.unsynced_notify.notify_one();
        } else {
            synced.insert_watcher(Arc::clone(&watcher));
            self.synced_count.fetch_add(1, Ordering::Release);
            self.total_watchers.fetch_add(1, Ordering::Relaxed);
            drop(synced);
            self.mirror_metrics();
        }

        RegisterOutcome::Registered {
            watcher,
            created_rev: cur_rev,
        }
    }

    /// Direct synced registration helper (primarily for tests & low-level callers).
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
        let uid = self.next_uid.fetch_add(1, Ordering::Relaxed);
        let mut synced = self.synced.lock();
        let next_rev = synced.published_rev + 1;
        let watcher = Arc::new(Watcher {
            uid,
            watch_id,
            range,
            filters,
            prev_kv,
            progress_notify,
            tx,
            state: AtomicU8::new(STATE_SYNCED),
            next_rev: AtomicI64::new(next_rev),
            was_demoted: AtomicBool::new(false),
        });
        synced.insert_watcher(Arc::clone(&watcher));
        self.synced_count.fetch_add(1, Ordering::Release);
        self.total_watchers.fetch_add(1, Ordering::Relaxed);
        drop(synced);
        self.mirror_metrics();
        watcher
    }

    pub fn unregister(&self, watcher: &Watcher) {
        let mut synced = self.synced.lock();
        let mut unsynced = self.unsynced.lock();
        let prev = watcher.state.swap(STATE_CLOSED, Ordering::AcqRel);
        match prev {
            STATE_SYNCED if synced.remove_watcher(watcher) => {
                self.synced_count.fetch_sub(1, Ordering::Release);
                self.total_watchers.fetch_sub(1, Ordering::Relaxed);
            }
            STATE_UNSYNCED if unsynced.remove(&watcher.uid).is_some() => {
                self.unsynced_count.fetch_sub(1, Ordering::Release);
                self.total_watchers.fetch_sub(1, Ordering::Relaxed);
            }
            _ => {}
        }
        drop(unsynced);
        drop(synced);
        self.mirror_metrics();
    }

    /// Called after a Raft snapshot (`InstallSnapshot` / streaming snapshot) replaces MVCC state
    /// at `snap_rev`. Demotes every `synced` watcher whose `next_rev <= snap_rev` to `unsynced`
    /// so the recovery loop immediately replays missing revisions `next_rev..=snap_rev` (or
    /// cancels with `compact_revision` if compacted), guaranteeing zero silent Watch gaps!
    pub fn on_snapshot_installed(&self, snap_rev: i64) {
        let mut demoted_any = false;
        {
            let mut synced = self.synced.lock();
            if snap_rev > synced.published_rev {
                synced.published_rev = snap_rev;
            }
            let lagged = synced.collect_lagged(snap_rev);
            if !lagged.is_empty() {
                let mut unsynced = self.unsynced.lock();
                for w in lagged {
                    if w.state
                        .compare_exchange(
                            STATE_SYNCED,
                            STATE_UNSYNCED,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        if synced.remove_watcher(&w) {
                            self.synced_count.fetch_sub(1, Ordering::Release);
                        }
                        unsynced.insert(w.uid, w);
                        self.unsynced_count.fetch_add(1, Ordering::Release);
                        demoted_any = true;
                    }
                }
            }
        }
        if demoted_any || self.unsynced_count.load(Ordering::Acquire) > 0 {
            self.mirror_metrics();
            self.unsynced_notify.notify_one();
        }
    }

    /// Enqueues a strictly monotonic progress notification onto `watcher`'s FIFO channel ONLY
    /// when `watcher` is `synced` (never jumps ahead of undelivered events or `unsynced` replay!).
    pub fn send_progress_notify(
        &self,
        watcher: &Watcher,
        cluster_id: u64,
        member_id: u64,
        raft_term: u64,
        cur_rev: i64,
    ) -> bool {
        let synced = self.synced.lock();
        if watcher.state.load(Ordering::Acquire) != STATE_SYNCED {
            return false;
        }
        let rev = synced.published_rev.max(cur_rev);
        let resp = WatchResponse {
            header: Some(ResponseHeader {
                cluster_id,
                member_id,
                revision: rev,
                raft_term,
            }),
            watch_id: watcher.watch_id,
            created: false,
            canceled: false,
            compact_revision: 0,
            cancel_reason: String::new(),
            fragment: false,
            events: Vec::new(),
        };
        watcher.tx.try_send(resp).is_ok()
    }

    /// Advances `published_rev` and wakes the unsynced recovery worker when new revisions
    /// or compactions commit while `unsynced` watchers exist.
    pub fn notify_revision_advanced(&self, revision: i64) {
        if self.unsynced_count.load(Ordering::Acquire) == 0 {
            return;
        }
        {
            let mut synced = self.synced.lock();
            if revision > synced.published_rev {
                synced.published_rev = revision;
            }
        }
        self.unsynced_notify.notify_one();
    }

    /// Publishes committed MVCC events from one revision to all matching `synced` watchers.
    ///
    /// - Strictly non-blocking (`try_send`): zero write-path stall under slow consumers.
    /// - Zero silent drops: on `TrySendError::Full`, atomically demotes the watcher to
    ///   `unsynced` at `next_rev = revision` for lossless background catch-up from MVCC/ColdLog.
    pub fn publish(
        &self,
        cluster_id: u64,
        member_id: u64,
        raft_term: u64,
        revision: i64,
        events: &[MvccEvent],
    ) {
        if events.is_empty() {
            return;
        }
        let has_synced = self.synced_count.load(Ordering::Acquire) > 0;
        let has_unsynced = self.unsynced_count.load(Ordering::Acquire) > 0;
        if !has_synced && !has_unsynced {
            return;
        }

        let header = ResponseHeader {
            cluster_id,
            member_id,
            revision,
            raft_term,
        };

        let mut demoted_any = false;
        let mut sent_count = 0u64;

        {
            let mut synced = self.synced.lock();
            if revision > synced.published_rev {
                synced.published_rev = revision;
            }
            if synced.exact_count + synced.prefix_count + synced.interval_count + synced.all_count
                == 0
            {
                drop(synced);
                if has_unsynced {
                    self.unsynced_notify.notify_one();
                }
                return;
            }

            let mut to_demote: Vec<Arc<Watcher>> = Vec::new();
            let mut to_close: Vec<Arc<Watcher>> = Vec::new();

            if events.len() == 1 {
                // Zero-allocation single-event fast path (covers all Put / single DeleteRange).
                // Build protobuf `Event` lazily AT MOST ONCE per `(prev_kv = false/true)` mode
                // across all matching watchers (`Bytes::clone` is an atomic refcount bump!).
                let ev = &events[0];
                let mut proto_no_prev: Option<kvox_proto::mvccpb::Event> = None;
                let mut proto_with_prev: Option<kvox_proto::mvccpb::Event> = None;
                let mut dispatch = |w: &Arc<Watcher>| {
                    if revision < w.next_rev.load(Ordering::Acquire) || !w.accepts(ev) {
                        return;
                    }
                    let proto_ev = if w.prev_kv {
                        proto_with_prev
                            .get_or_insert_with(|| ev.to_proto(true))
                            .clone()
                    } else {
                        proto_no_prev
                            .get_or_insert_with(|| ev.to_proto(false))
                            .clone()
                    };
                    let resp = WatchResponse {
                        header: Some(header),
                        watch_id: w.watch_id,
                        created: false,
                        canceled: false,
                        compact_revision: 0,
                        cancel_reason: String::new(),
                        fragment: false,
                        events: vec![proto_ev],
                    };
                    match w.tx.try_send(resp) {
                        Ok(()) => {
                            w.next_rev.store(revision + 1, Ordering::Release);
                            sent_count += 1;
                        }
                        Err(TrySendError::Full(_)) => {
                            // NEVER drop: atomically demote to `unsynced` at exact missing `revision`!
                            w.next_rev.store(revision, Ordering::Release);
                            w.was_demoted.store(true, Ordering::Release);
                            to_demote.push(Arc::clone(w));
                        }
                        Err(TrySendError::Closed(_)) => {
                            to_close.push(Arc::clone(w));
                        }
                    }
                };

                if synced.exact_count > 0 {
                    let shard_idx = SyncedState::shard_index(&ev.kv.key);
                    if let Some(list) = synced.exact_shards[shard_idx].get(&ev.kv.key) {
                        for w in list {
                            dispatch(w);
                        }
                    }
                }
                if synced.prefix_count > 0 {
                    synced
                        .prefix_trie
                        .collect_matching(&ev.kv.key, &mut dispatch);
                }
                if synced.interval_count > 0 {
                    synced
                        .interval_tree
                        .collect_matching(&ev.kv.key, &mut dispatch);
                }
                if synced.all_count > 0 {
                    for w in &synced.all_watchers {
                        dispatch(w);
                    }
                }
            } else {
                // Multi-event Txn / DeleteRange: group matching events per watcher uid to preserve
                // atomic single-revision delivery semantics.
                let mut per_watcher: FxHashMap<
                    u64,
                    (Arc<Watcher>, Vec<kvox_proto::mvccpb::Event>),
                > = FxHashMap::default();

                for ev in events {
                    // 1. Exact-key shard lookup: O(1)
                    if synced.exact_count > 0 {
                        let shard_idx = SyncedState::shard_index(&ev.kv.key);
                        if let Some(list) = synced.exact_shards[shard_idx].get(&ev.kv.key) {
                            for w in list {
                                if revision >= w.next_rev.load(Ordering::Acquire) && w.accepts(ev) {
                                    per_watcher
                                        .entry(w.uid)
                                        .or_insert_with(|| (Arc::clone(w), Vec::with_capacity(1)))
                                        .1
                                        .push(ev.to_proto(w.prev_kv));
                                }
                            }
                        }
                    }

                    // 2. Prefix Radix Trie lookup: O(|key| + M)
                    if synced.prefix_count > 0 {
                        synced.prefix_trie.collect_matching(&ev.kv.key, |w| {
                            if revision >= w.next_rev.load(Ordering::Acquire) && w.accepts(ev) {
                                per_watcher
                                    .entry(w.uid)
                                    .or_insert_with(|| (Arc::clone(w), Vec::with_capacity(1)))
                                    .1
                                    .push(ev.to_proto(w.prev_kv));
                            }
                        });
                    }

                    // 3. AVL Interval Tree lookup: O(log W + M)
                    if synced.interval_count > 0 {
                        synced.interval_tree.collect_matching(&ev.kv.key, |w| {
                            if revision >= w.next_rev.load(Ordering::Acquire) && w.accepts(ev) {
                                per_watcher
                                    .entry(w.uid)
                                    .or_insert_with(|| (Arc::clone(w), Vec::with_capacity(1)))
                                    .1
                                    .push(ev.to_proto(w.prev_kv));
                            }
                        });
                    }

                    // 4. Global All-keys watchers
                    if synced.all_count > 0 {
                        for w in &synced.all_watchers {
                            if revision >= w.next_rev.load(Ordering::Acquire) && w.accepts(ev) {
                                per_watcher
                                    .entry(w.uid)
                                    .or_insert_with(|| (Arc::clone(w), Vec::with_capacity(1)))
                                    .1
                                    .push(ev.to_proto(w.prev_kv));
                            }
                        }
                    }
                }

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
                    match w.tx.try_send(resp) {
                        Ok(()) => {
                            w.next_rev.store(revision + 1, Ordering::Release);
                            sent_count += n;
                        }
                        Err(TrySendError::Full(_)) => {
                            // NEVER drop: atomically demote to `unsynced` at exact missing `revision`!
                            w.next_rev.store(revision, Ordering::Release);
                            w.was_demoted.store(true, Ordering::Release);
                            to_demote.push(w);
                        }
                        Err(TrySendError::Closed(_)) => {
                            to_close.push(w);
                        }
                    }
                }
            }

            if !to_demote.is_empty() {
                let mut unsynced = self.unsynced.lock();
                for w in to_demote {
                    if w.state
                        .compare_exchange(
                            STATE_SYNCED,
                            STATE_UNSYNCED,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        if synced.remove_watcher(&w) {
                            self.synced_count.fetch_sub(1, Ordering::Release);
                        }
                        unsynced.insert(w.uid, w);
                        self.unsynced_count.fetch_add(1, Ordering::Release);
                        demoted_any = true;
                    }
                }
            }

            if !to_close.is_empty() {
                for w in to_close {
                    if w.state.swap(STATE_CLOSED, Ordering::AcqRel) == STATE_SYNCED
                        && synced.remove_watcher(&w)
                    {
                        self.synced_count.fetch_sub(1, Ordering::Release);
                        self.total_watchers.fetch_sub(1, Ordering::Relaxed);
                    }
                }
            }
        }

        if sent_count > 0 {
            self.events_sent.fetch_add(sent_count, Ordering::Relaxed);
        }
        if demoted_any {
            self.mirror_metrics();
            self.unsynced_notify.notify_one();
        } else if has_unsynced {
            self.unsynced_notify.notify_one();
        }
    }

    /// Performs one bounded catch-up pass across all currently `unsynced` watchers.
    ///
    /// Returns `true` if at least one unsynced watcher still has remaining backlog and
    /// immediately available channel capacity (meaning the caller should run another pass).
    pub fn recover_unsynced_once(
        &self,
        mvcc: &MvccStore,
        cluster_id: u64,
        member_id: u64,
        raft_term: u64,
    ) -> bool {
        if self.unsynced_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        let snapshot: Vec<Arc<Watcher>> = {
            let map = self.unsynced.lock();
            map.values().cloned().collect()
        };
        if snapshot.is_empty() {
            return false;
        }

        let mut more_work_ready = false;
        let mut metrics_dirty = false;

        for w in snapshot {
            if w.state.load(Ordering::Acquire) != STATE_UNSYNCED {
                continue;
            }
            if w.tx.is_closed() {
                self.close_unsynced_watcher(&w);
                metrics_dirty = true;
                continue;
            }

            let avail_cap = w.tx.capacity();
            if avail_cap == 0 {
                // Consumer is still blocked; wait without allocating or querying MVCC.
                continue;
            }

            let from_rev = w.next_rev.load(Ordering::Acquire).max(1);
            let max_match = avail_cap.min(RECOVERY_MAX_MATCH_REVS);

            match mvcc.events_batch(from_rev, &w.range, max_match, RECOVERY_MAX_SCAN_REVS) {
                Err(MvccError::Compacted(comp_rev)) => {
                    let cur_rev = mvcc.current_revision();
                    let cancel_resp = WatchResponse {
                        header: Some(ResponseHeader {
                            cluster_id,
                            member_id,
                            revision: cur_rev,
                            raft_term,
                        }),
                        watch_id: w.watch_id,
                        created: false,
                        canceled: true,
                        compact_revision: comp_rev,
                        cancel_reason: "mvcc: required revision has been compacted".into(),
                        fragment: false,
                        events: Vec::new(),
                    };
                    match w.tx.try_send(cancel_resp) {
                        Ok(()) | Err(TrySendError::Closed(_)) => {
                            self.close_unsynced_watcher(&w);
                            metrics_dirty = true;
                        }
                        Err(TrySendError::Full(_)) => {
                            // Wait for consumer to free 1 slot so cancel is NEVER dropped!
                        }
                    }
                }
                Err(_) => {
                    // Transient storage read error; retry on next tick.
                }
                Ok((scanned_rev, cur_rev, batches)) => {
                    let mut next_needed = from_rev;
                    let mut hit_full = false;
                    let mut closed = false;
                    let mut sent_evs = 0u64;

                    for (rev, evs) in batches {
                        let proto_evs: Vec<kvox_proto::mvccpb::Event> = evs
                            .iter()
                            .filter(|ev| w.accepts(ev))
                            .map(|ev| ev.to_proto(w.prev_kv))
                            .collect();
                        if proto_evs.is_empty() {
                            next_needed = rev + 1;
                            continue;
                        }
                        let ev_count = proto_evs.len() as u64;
                        let resp = WatchResponse {
                            header: Some(ResponseHeader {
                                cluster_id,
                                member_id,
                                revision: rev,
                                raft_term,
                            }),
                            watch_id: w.watch_id,
                            created: false,
                            canceled: false,
                            compact_revision: 0,
                            cancel_reason: String::new(),
                            fragment: false,
                            events: proto_evs,
                        };
                        match w.tx.try_send(resp) {
                            Ok(()) => {
                                next_needed = rev + 1;
                                sent_evs += ev_count;
                            }
                            Err(TrySendError::Full(_)) => {
                                next_needed = rev;
                                hit_full = true;
                                break;
                            }
                            Err(TrySendError::Closed(_)) => {
                                closed = true;
                                break;
                            }
                        }
                    }

                    if sent_evs > 0 {
                        self.events_sent.fetch_add(sent_evs, Ordering::Relaxed);
                        metrics_dirty = true;
                    }
                    if closed {
                        self.close_unsynced_watcher(&w);
                        metrics_dirty = true;
                        continue;
                    }

                    if !hit_full {
                        next_needed = next_needed.max(scanned_rev + 1);
                    }
                    w.next_rev.store(next_needed, Ordering::Release);

                    if !hit_full && scanned_rev >= cur_rev {
                        // Attempt atomic promotion back to `synced`!
                        let promoted = {
                            let mut synced = self.synced.lock();
                            let mut unsynced = self.unsynced.lock();
                            if w.state.load(Ordering::Acquire) == STATE_UNSYNCED
                                && next_needed > synced.published_rev
                            {
                                w.state.store(STATE_SYNCED, Ordering::Release);
                                unsynced.remove(&w.uid);
                                synced.insert_watcher(Arc::clone(&w));
                                self.unsynced_count.fetch_sub(1, Ordering::Release);
                                self.synced_count.fetch_add(1, Ordering::Release);
                                if w.was_demoted.swap(false, Ordering::AcqRel) {
                                    self.slow_recoveries.fetch_add(1, Ordering::Relaxed);
                                }
                                true
                            } else {
                                false
                            }
                        };
                        if promoted {
                            metrics_dirty = true;
                        } else if w.tx.capacity() > 0 {
                            // `published_rev` raced ahead while we scanned; loop again!
                            more_work_ready = true;
                        }
                    } else if !hit_full && w.tx.capacity() > 0 {
                        // Still more historical revisions to catch up and channel has room!
                        more_work_ready = true;
                    }
                }
            }
        }

        if metrics_dirty {
            self.mirror_metrics();
        }
        more_work_ready
    }

    fn close_unsynced_watcher(&self, w: &Watcher) {
        let _synced = self.synced.lock();
        let mut unsynced = self.unsynced.lock();
        if w.state.swap(STATE_CLOSED, Ordering::AcqRel) == STATE_UNSYNCED
            && unsynced.remove(&w.uid).is_some()
        {
            self.unsynced_count.fetch_sub(1, Ordering::Release);
            self.total_watchers.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Spawns the background asynchronous recovery loop that replays missed events for
    /// `unsynced` watchers from `MvccStore` / `ColdLog` without ever stalling writes.
    pub fn spawn_recovery_loop<F>(
        hub: Arc<Self>,
        mvcc: Arc<MvccStore>,
        cluster_id: u64,
        member_id: u64,
        term_fn: F,
        mut shutdown: tokio_watch::Receiver<bool>,
    ) where
        F: Fn() -> u64 + Send + 'static,
    {
        tokio::spawn(async move {
            let mut fallback_tick = tokio::time::interval(Duration::from_millis(25));
            fallback_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = hub.unsynced_notify.notified() => {}
                    _ = fallback_tick.tick() => {}
                }

                // Drain in bounded yields so large catch-ups stay cooperative with other tasks.
                let mut spins = 0usize;
                while hub.unsynced_count.load(Ordering::Acquire) > 0 {
                    if *shutdown.borrow() {
                        return;
                    }
                    let term = term_fn();
                    let more = hub.recover_unsynced_once(&mvcc, cluster_id, member_id, term);
                    if !more {
                        break;
                    }
                    spins += 1;
                    if spins % 4 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kvox_mvcc::{prefix_end, MvccConfig, PutCmd, StateMachineCommand};
    use kvox_storage::MemColdLog;

    fn make_dummy_watcher(uid: u64, range: KeyRange) -> Arc<Watcher> {
        let (tx, _rx) = mpsc::channel(4);
        Arc::new(Watcher {
            uid,
            watch_id: uid as i64,
            range,
            filters: 0,
            prev_kv: false,
            progress_notify: false,
            tx,
            state: AtomicU8::new(STATE_SYNCED),
            next_rev: AtomicI64::new(1),
            was_demoted: AtomicBool::new(false),
        })
    }

    #[test]
    fn test_prefix_radix_trie_5000_prefixes_matches_oracle() {
        let mut trie = PrefixRadixTrie::default();
        let mut oracle: Vec<(Vec<u8>, u64)> = Vec::new();

        // Register 5,000 namespaces + nested sub-prefixes mimicking a large K8s cluster.
        for i in 0..5_000u64 {
            let p = if i % 10 == 0 {
                format!("/registry/pods/ns-{:04}/", i / 10)
            } else {
                format!("/registry/pods/ns-{:04}/app-{:02}/", i % 500, i % 10)
            };
            let range = KeyRange::from_etcd(Bytes::from(p.clone()), prefix_end(p.as_bytes()));
            let w = make_dummy_watcher(i + 1, range);
            trie.insert(p.as_bytes(), w);
            oracle.push((p.into_bytes(), i + 1));
        }

        // Verify exact match on 200 diverse keys (deep matches, partial non-matches, misses).
        for k_i in 0..200u64 {
            let key = match k_i % 4 {
                0 => format!(
                    "/registry/pods/ns-{:04}/app-{:02}/pod-1",
                    k_i % 500,
                    k_i % 10
                ),
                1 => format!("/registry/pods/ns-{:04}/other-pod", k_i % 500),
                2 => format!("/registry/configmaps/ns-{:04}/cm-1", k_i % 500),
                _ => format!("/registry/pods/ns-{:04}", k_i % 500), // missing trailing slash
            };
            let mut got = Vec::new();
            trie.collect_matching(key.as_bytes(), |w| got.push(w.uid));
            got.sort_unstable();

            let mut expected: Vec<u64> = oracle
                .iter()
                .filter(|(p, _)| key.as_bytes().starts_with(p))
                .map(|(_, uid)| *uid)
                .collect();
            expected.sort_unstable();
            assert_eq!(got, expected, "mismatch for key {key}");
        }

        // Remove half the prefixes and verify path compression + exact matching still hold.
        for i in (0..5_000u64).step_by(2) {
            let (ref p, uid) = oracle[i as usize];
            assert!(trie.remove(p, uid));
        }
        let remaining: Vec<(Vec<u8>, u64)> = oracle
            .into_iter()
            .enumerate()
            .filter(|(idx, _)| idx % 2 == 1)
            .map(|(_, x)| x)
            .collect();

        for k_i in 0..100u64 {
            let key = format!(
                "/registry/pods/ns-{:04}/app-{:02}/pod-x",
                k_i % 500,
                k_i % 10
            );
            let mut got = Vec::new();
            trie.collect_matching(key.as_bytes(), |w| got.push(w.uid));
            got.sort_unstable();

            let mut expected: Vec<u64> = remaining
                .iter()
                .filter(|(p, _)| key.as_bytes().starts_with(p))
                .map(|(_, uid)| *uid)
                .collect();
            expected.sort_unstable();
            assert_eq!(got, expected, "post-remove mismatch for key {key}");
        }
    }

    #[test]
    fn test_interval_tree_overlapping_and_unbounded_matches_oracle() {
        let mut tree = IntervalTree::default();
        let mut oracle: Vec<(Bytes, Option<Bytes>, u64)> = Vec::new();

        for i in 0..600u64 {
            let lo = format!("k/{:04}", (i * 7) % 400);
            let hi = if i % 15 == 0 {
                None // unbounded [lo, +inf)
            } else {
                Some(Bytes::from(format!(
                    "k/{:04}",
                    ((i * 7) % 400) + 1 + (i % 60)
                )))
            };
            let lo_b = Bytes::from(lo);
            let range = KeyRange::Range {
                start: lo_b.clone(),
                end: hi.clone(),
            };
            let w = make_dummy_watcher(i + 1, range);
            tree.insert(lo_b.clone(), hi.clone(), w);
            oracle.push((lo_b, hi, i + 1));
        }

        let check_all = |t: &IntervalTree, refs: &[(Bytes, Option<Bytes>, u64)]| {
            for probe in 0..450u64 {
                let key = format!("k/{probe:04}");
                let mut got = Vec::new();
                t.collect_matching(key.as_bytes(), |w| got.push(w.uid));
                got.sort_unstable();

                let mut expected: Vec<u64> = refs
                    .iter()
                    .filter(|(s, e, _)| {
                        key.as_bytes() >= s.as_ref()
                            && match e {
                                None => true,
                                Some(end) => key.as_bytes() < end.as_ref(),
                            }
                    })
                    .map(|(_, _, uid)| *uid)
                    .collect();
                expected.sort_unstable();
                assert_eq!(got, expected, "interval mismatch for key {key}");
            }
        };

        check_all(&tree, &oracle);

        // Delete 300 intervals across varied positions to stress AVL delete rebalancing.
        let mut kept = Vec::new();
        for (idx, (s, e, uid)) in oracle.into_iter().enumerate() {
            if idx % 2 == 0 {
                assert!(tree.remove(s.as_ref(), e.as_deref(), uid));
            } else {
                kept.push((s, e, uid));
            }
        }
        check_all(&tree, &kept);
    }

    #[test]
    fn test_slow_watcher_backpressure_zero_drop_and_cold_replay_recovery() {
        let cold = Arc::new(MemColdLog::new(64 * 1024));
        let mvcc = Arc::new(MvccStore::with_cold_backend(cold, MvccConfig::default()));
        let metrics = Arc::new(ServerMetrics::default());
        // Tiny channel capacity = 16 to aggressively force `synced -> unsynced` demotion.
        let hub = Arc::new(WatchHub::with_options(16, Some(Arc::clone(&metrics))));

        let range = KeyRange::from_etcd(Bytes::from_static(b"slow/"), prefix_end(b"slow/"));
        let (tx, mut rx) = mpsc::channel(16);
        let RegisterOutcome::Registered { watcher, .. } =
            hub.register_with_mvcc(&mvcc, 0, range, 0, 0, true, false, tx)
        else {
            panic!("expected Registered");
        };

        // Write 2,500 Puts while client NEVER reads `rx`!
        // Exceeds BOTH channel capacity (16) AND MVCC hot rev_events limit (1,024),
        // exercising cold `rev_blocks` spilling + zero-drop demotion!
        let total_writes = 2_500i64;
        for i in 1..=total_writes {
            let cmd = StateMachineCommand::Put(PutCmd {
                key: Bytes::from(format!("slow/k-{:04}", i % 50)),
                value: Bytes::from(format!("val-{i}")),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            });
            let out = mvcc
                .apply_batch(&[cmd], hub.synced_count() > 0)
                .pop()
                .expect("apply")
                .expect("ok");
            if !out.events.is_empty() {
                hub.publish(1, 1, 1, out.revision, &out.events);
            } else {
                hub.notify_revision_advanced(out.revision);
            }
        }

        // Watcher MUST have been demoted to `unsynced` cleanly without dropping anything!
        assert!(watcher.is_unsynced());
        assert_eq!(hub.unsynced_count(), 1);
        assert_eq!(hub.synced_count(), 0);
        assert_eq!(metrics.watch_unsynced_watchers.load(Ordering::Relaxed), 1);

        // Now simulate consumer resuming and draining while background recovery runs!
        let mut received_revs = Vec::with_capacity(total_writes as usize);
        let mut received_vals = Vec::with_capacity(total_writes as usize);
        for _ in 0..1000 {
            while let Ok(resp) = rx.try_recv() {
                assert!(!resp.canceled);
                for ev in resp.events {
                    let kv = ev.kv.expect("kv");
                    received_revs.push(kv.mod_revision);
                    received_vals.push(String::from_utf8(kv.value.to_vec()).expect("utf8"));
                }
            }
            if !hub.recover_unsynced_once(&mvcc, 1, 1, 1) && hub.unsynced_count() == 0 {
                // Drain final responses after promotion
                while let Ok(resp) = rx.try_recv() {
                    for ev in resp.events {
                        let kv = ev.kv.expect("kv");
                        received_revs.push(kv.mod_revision);
                        received_vals.push(String::from_utf8(kv.value.to_vec()).expect("utf8"));
                    }
                }
                break;
            }
        }

        assert_eq!(
            received_revs.len(),
            total_writes as usize,
            "ZERO events may be lost across backpressure + cold replay"
        );
        // Verify strict 100% continuity and monotonic revision order!
        for (idx, rev) in received_revs.iter().enumerate() {
            let expected_seq = (idx + 1) as i64;
            assert_eq!(*rev, expected_seq + 1, "gap or reorder at index {idx}");
            assert_eq!(received_vals[idx], format!("val-{expected_seq}"));
        }
        // Watcher MUST have seamlessly promoted back to `synced` and recorded recovery!
        assert!(!watcher.is_unsynced());
        assert_eq!(hub.synced_count(), 1);
        assert_eq!(hub.unsynced_count(), 0);
        assert_eq!(hub.slow_recoveries_total(), 1);
        assert_eq!(
            metrics.watch_slow_recoveries_total.load(Ordering::Relaxed),
            1
        );

        // Verify subsequent live writes arrive immediately on the `synced` fast path!
        let live_cmd = StateMachineCommand::Put(PutCmd {
            key: Bytes::from_static(b"slow/live"),
            value: Bytes::from_static(b"after-recovery"),
            lease: 0,
            prev_kv: false,
            ignore_value: false,
            ignore_lease: false,
        });
        let out = mvcc
            .apply_batch(&[live_cmd], hub.synced_count() > 0)
            .pop()
            .expect("apply")
            .expect("ok");
        hub.publish(1, 1, 1, out.revision, &out.events);
        let live_resp = rx.try_recv().expect("live event after promotion");
        assert_eq!(live_resp.events.len(), 1);
        assert_eq!(
            live_resp.events[0].kv.as_ref().expect("kv").value.as_ref(),
            b"after-recovery"
        );
    }

    #[test]
    fn test_slow_watcher_overtaken_by_compact_receives_compact_revision_cancel() {
        let cold = Arc::new(MemColdLog::new(64 * 1024));
        let mvcc = Arc::new(MvccStore::with_cold_backend(cold, MvccConfig::default()));
        let hub = Arc::new(WatchHub::with_options(8, None));

        let range = KeyRange::from_etcd(Bytes::from_static(b"comp/"), prefix_end(b"comp/"));
        let (tx, mut rx) = mpsc::channel(8);
        let RegisterOutcome::Registered { watcher, .. } =
            hub.register_with_mvcc(&mvcc, 0, range, 0, 0, false, false, tx)
        else {
            panic!("expected Registered");
        };

        // Write 200 updates without consuming -> fills 8 slots and demotes at rev ~10.
        let mut last_rev = 0;
        for i in 1..=200i64 {
            let cmd = StateMachineCommand::Put(PutCmd {
                key: Bytes::from(format!("comp/k-{i}")),
                value: Bytes::from_static(b"v"),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            });
            let out = mvcc
                .apply_batch(&[cmd], hub.synced_count() > 0)
                .pop()
                .expect("apply")
                .expect("ok");
            last_rev = out.revision;
            if !out.events.is_empty() {
                hub.publish(1, 1, 1, out.revision, &out.events);
            } else {
                hub.notify_revision_advanced(out.revision);
            }
        }
        assert!(watcher.is_unsynced());
        let stuck_rev = watcher.next_rev();
        assert!(stuck_rev < last_rev - 50);

        // Compact past `stuck_rev`!
        let compact_target = last_rev - 10;
        mvcc.apply_batch(
            &[StateMachineCommand::Compact {
                revision: compact_target,
            }],
            false,
        )
        .pop()
        .expect("compact")
        .expect("ok");

        // Consumer wakes up and drains the 8 buffered events, then recovery runs!
        let mut pre_cancel_events = 0usize;
        while let Ok(resp) = rx.try_recv() {
            assert!(!resp.canceled);
            pre_cancel_events += resp.events.len();
        }
        assert_eq!(pre_cancel_events, 8);

        hub.recover_unsynced_once(&mvcc, 1, 1, 1);

        let cancel_resp = rx.try_recv().expect("must receive compact cancel response");
        assert!(cancel_resp.canceled);
        assert_eq!(cancel_resp.compact_revision, compact_target);
        assert!(cancel_resp.cancel_reason.contains("compacted"));
        assert_eq!(hub.active_count(), 0);
        assert_eq!(hub.unsynced_count(), 0);
    }
}
