use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::RwLock;
use retcd_consensus::{
    decode_snapshot_envelope, Clock, ConsensusError, CurpFastAck, CurpProposeOutcome, HardState,
    KeySpan, LinearizableReadDecision, LogEntry, LogIndex, NodeId, PersistBatch, ProposeId,
    RaftConfig, RaftCore, RaftMessage, Role, SpecEntry, SystemClock,
};
use retcd_mvcc::{
    CommandResult, KeyRange, MvccError, MvccStore, RangeCmd, RangeOutput, StateMachineCommand,
    StoredKv,
};
use retcd_storage::{
    GroupCommitWal, Snapshot, SnapshotStore, WalConfig, WalCurpSpec, WalEntry, WalHardState,
    WalMetrics, WalRecord,
};
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};
use tonic::transport::{Channel, Endpoint};

use crate::config::{PeerSpec, ServerConfig};
use crate::lease::LeaseTracker;
use crate::metrics::ServerMetrics;
use crate::peer::PeerTransport;
use crate::watch::WatchHub;

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("{0}")]
    Mvcc(#[from] MvccError),

    #[error("{0}")]
    Consensus(#[from] ConsensusError),

    #[error("storage error: {0}")]
    Storage(#[from] retcd_storage::StorageError),

    #[error("leader unavailable")]
    NoLeader,

    #[error("request canceled or leader stepped down")]
    Canceled,

    #[error("forwarding error: {0}")]
    Forward(String),
}

pub type NodeResult<T> = std::result::Result<T, NodeError>;

pub enum DirectProposalReply {
    Oneshot(oneshot::Sender<NodeResult<CommandResult>>),
    Callback {
        stream_id: u32,
        tx: mpsc::UnboundedSender<(u32, u64, NodeResult<CommandResult>)>,
    },
}

impl DirectProposalReply {
    fn send(self, term: u64, res: NodeResult<CommandResult>) {
        match self {
            Self::Oneshot(tx) => {
                let _ = tx.send(res);
            }
            Self::Callback { stream_id, tx } => {
                let _ = tx.send((stream_id, term, res));
            }
        }
    }
}

struct ProposalReq {
    cmd: StateMachineCommand,
    propose_id: Option<ProposeId>,
    reply: DirectProposalReply,
}

struct ReadIndexReq {
    reply: oneshot::Sender<NodeResult<LogIndex>>,
}

pub struct CurpProposeReply {
    pub term: u64,
    pub node_id: u64,
    pub is_leader: bool,
    pub leader_id: u64,
    pub conflict: bool,
    pub fast_ok: bool,
    pub revision: i64,
}

enum CurpReq {
    Propose {
        id: ProposeId,
        cmd: StateMachineCommand,
        spans: SmallVec<[KeySpan; 2]>,
        reply: oneshot::Sender<NodeResult<CurpProposeReply>>,
    },
    WaitSynced {
        id: ProposeId,
        reply: oneshot::Sender<NodeResult<(u64, CommandResult)>>,
    },
}

/// Shared lock-free state updated by the Raft driver and read on hot gRPC worker threads.
pub struct SharedRaftState {
    pub is_leader: AtomicBool,
    pub leader_id: AtomicU64,
    pub term: AtomicU64,
    pub commit_index: AtomicU64,
    pub applied_index: AtomicU64,
    pub lease_valid_until_ms: AtomicU64,
    pub spec_pool_active: AtomicUsize,
    /// Highest Raft log index containing an un-synced CURP entry (for read-your-writes guard).
    pub max_curp_log_index: AtomicU64,
    pub lease_read_enabled: bool,
}

/// Core node handle shared by all gRPC service handlers.
pub struct RetcdNode {
    pub cfg: ServerConfig,
    pub clock: Arc<SystemClock>,
    pub mvcc: Arc<MvccStore>,
    pub watch_hub: Arc<WatchHub>,
    pub lease_tracker: Arc<LeaseTracker>,
    pub metrics: Arc<ServerMetrics>,
    pub wal_metrics: Arc<WalMetrics>,
    pub shared: Arc<SharedRaftState>,

    proposal_tx: mpsc::UnboundedSender<ProposalReq>,
    read_tx: mpsc::UnboundedSender<ReadIndexReq>,
    curp_tx: mpsc::UnboundedSender<CurpReq>,
    applied_rx: watch::Receiver<LogIndex>,
    next_lease_id: AtomicI64,
    peer_channels: RwLock<FxHashMap<NodeId, Channel>>,
    /// Dedicated isolated Tokio runtime for Raft consensus & peer TCP transport so
    /// 100% client gRPC CPU load can never starve heartbeats or LeaseRead renewals.
    raft_rt: parking_lot::Mutex<Option<tokio::runtime::Runtime>>,
}

impl Drop for RetcdNode {
    fn drop(&mut self) {
        if let Some(rt) = self.raft_rt.lock().take() {
            rt.shutdown_background();
        }
    }
}

impl RetcdNode {
    pub fn start(cfg: ServerConfig, shutdown: watch::Receiver<bool>) -> NodeResult<Arc<Self>> {
        let clock = Arc::new(SystemClock::new());
        let mvcc = Arc::new(MvccStore::new());
        let watch_hub = Arc::new(WatchHub::new());
        let lease_tracker = Arc::new(LeaseTracker::new());
        let metrics = Arc::new(ServerMetrics::default());

        let wal_dir = cfg.data_dir.join("wal");
        let snap_dir = cfg.data_dir.join("snap");
        let snap_store = SnapshotStore::open(snap_dir, cfg.wal_sync_mode)?;
        let latest_snap = snap_store.load_latest()?;

        let mut wal_cfg = WalConfig::new(wal_dir, cfg.wal_sync_mode);
        wal_cfg.segment_size = cfg.wal_segment_size;
        let (wal, recovery) = GroupCommitWal::open(wal_cfg)?;
        let wal_metrics = wal.metrics();

        let mut initial_snapshot: Option<(LogIndex, u64, Bytes)> = None;
        if let Some(snap) = latest_snap {
            let (_pids, app_data) = decode_snapshot_envelope(&snap.data);
            mvcc.restore_snapshot(&app_data)?;
            lease_tracker.reset_all_from_store(&mvcc.list_leases());
            initial_snapshot = Some((snap.last_index, snap.last_term, snap.data));
        }

        let snap_idx = initial_snapshot.as_ref().map_or(0, |(i, _, _)| *i);

        let hard_state = recovery.hard_state.map(|hs| HardState {
            term: hs.term,
            voted_for: hs.voted_for,
        });

        let entries: Vec<LogEntry> = recovery
            .entries
            .into_iter()
            .filter(|e| e.index > snap_idx)
            .map(decode_wal_entry)
            .collect();

        let recovered_curp: Vec<SpecEntry> = recovery
            .curp_specs
            .into_iter()
            .filter_map(|s| {
                let cmd = StateMachineCommand::decode(s.data.clone()).ok()?;
                let spans = ranges_to_spans(&cmd.key_ranges());
                Some(SpecEntry {
                    id: ProposeId {
                        client_id: s.client_id,
                        seq_num: s.seq_num,
                    },
                    term: s.term,
                    data: s.data,
                    spans,
                })
            })
            .collect();

        let peer_ids: Vec<NodeId> = cfg.peers.iter().map(|p| p.id).collect();
        let mut rcfg = RaftConfig::new(cfg.node_id, peer_ids);
        rcfg.election_timeout_min_ms = cfg.election_timeout_min_ms;
        rcfg.election_timeout_max_ms = cfg.election_timeout_max_ms;
        rcfg.heartbeat_interval_ms = cfg.heartbeat_interval_ms;
        rcfg.lease_read_enabled = cfg.lease_read_enabled;

        let now_ms = clock.now_ms();
        let core = RaftCore::new(
            rcfg,
            now_ms,
            hard_state,
            initial_snapshot,
            entries,
            recovered_curp,
        );

        // Dedicated 2-thread Tokio runtime isolating Raft consensus & peer TCP I/O
        // from client gRPC worker threads.
        let raft_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("retcd-raft")
            .enable_all()
            .build()
            .map_err(|e| NodeError::Storage(retcd_storage::StorageError::Io(e)))?;

        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let transport = {
            let _guard = raft_rt.enter();
            PeerTransport::start(
                cfg.node_id,
                cfg.listen_peer_addr,
                &cfg.peers,
                inbound_tx,
                cfg.peer_latency_ms,
                shutdown.clone(),
            )
        };

        let (proposal_tx, proposal_rx) = mpsc::unbounded_channel();
        let (read_tx, read_rx) = mpsc::unbounded_channel();
        let (curp_tx, curp_rx) = mpsc::unbounded_channel();
        let (applied_tx, applied_rx) = watch::channel(snap_idx);

        let shared = Arc::new(SharedRaftState {
            is_leader: AtomicBool::new(false),
            leader_id: AtomicU64::new(0),
            term: AtomicU64::new(core.term()),
            commit_index: AtomicU64::new(snap_idx),
            applied_index: AtomicU64::new(snap_idx),
            lease_valid_until_ms: AtomicU64::new(0),
            spec_pool_active: AtomicUsize::new(core.spec_pool_len()),
            max_curp_log_index: AtomicU64::new(0),
            lease_read_enabled: cfg.lease_read_enabled,
        });

        let init_lease_base = ((cfg.node_id as i64) << 40) | 1;

        let raft_handle = raft_rt.handle().clone();
        let node = Arc::new(Self {
            cfg: cfg.clone(),
            clock: Arc::clone(&clock),
            mvcc: Arc::clone(&mvcc),
            watch_hub: Arc::clone(&watch_hub),
            lease_tracker: Arc::clone(&lease_tracker),
            metrics: Arc::clone(&metrics),
            wal_metrics,
            shared: Arc::clone(&shared),
            proposal_tx,
            read_tx,
            curp_tx,
            applied_rx,
            next_lease_id: AtomicI64::new(init_lease_base),
            peer_channels: RwLock::new(FxHashMap::default()),
            raft_rt: parking_lot::Mutex::new(Some(raft_rt)),
        });

        // Dedicated FIFO persistence-ack bridge thread (zero per-batch task spawns!).
        let (persist_wait_tx, persist_wait_rx) = crossbeam_channel::unbounded::<(
            u64,
            crossbeam_channel::Receiver<retcd_storage::Result<()>>,
        )>();
        let (persist_done_tx, persist_done_rx) = mpsc::unbounded_channel::<u64>();
        let _ = thread::Builder::new()
            .name("retcd-wal-ack".into())
            .spawn(move || {
                while let Ok((batch_id, ack_rx)) = persist_wait_rx.recv() {
                    match ack_rx.recv() {
                        Ok(Ok(())) => {
                            if persist_done_tx.send(batch_id).is_err() {
                                break;
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::error!(batch_id, error = %e, "WAL persist failed");
                        }
                        Err(_) => break,
                    }
                }
            });

        let (snap_done_tx, snap_done_rx) = mpsc::unbounded_channel::<LogIndex>();

        // Spawn Raft consensus driver on the dedicated isolated Raft runtime.
        let driver_node = Arc::clone(&node);
        raft_handle.spawn(async move {
            let mut driver = RaftDriver {
                node: driver_node,
                core,
                transport,
                wal,
                snap_store,
                persist_wait_tx,
                applied_tx,
                applied_index: snap_idx,
                last_snapshot_index: snap_idx,
                snapshot_in_progress: false,
                snap_done_tx,
                last_submitted_batch_id: 0,
                last_persisted_batch_id: 0,
                staged_proposals: Vec::with_capacity(512),
                recent_batch_size: 1,
                coalesce_deadline: None,
                pending_proposals: FxHashMap::default(),
                pending_reads: FxHashMap::default(),
                pending_curp_fast: FxHashMap::default(),
                pending_curp_sync: FxHashMap::default(),
                curp_committed_results: FxHashMap::default(),
                curp_committed_order: std::collections::VecDeque::new(),
                was_leader: false,
            };
            driver
                .run(
                    proposal_rx,
                    read_rx,
                    curp_rx,
                    inbound_rx,
                    persist_done_rx,
                    snap_done_rx,
                    shutdown,
                )
                .await;
        });

        Ok(node)
    }

    #[inline]
    pub fn is_leader(&self) -> bool {
        self.shared.is_leader.load(Ordering::Acquire)
    }

    #[inline]
    pub fn leader_id(&self) -> Option<NodeId> {
        let id = self.shared.leader_id.load(Ordering::Acquire);
        if id == 0 {
            None
        } else {
            Some(id)
        }
    }

    #[inline]
    pub fn current_term(&self) -> u64 {
        self.shared.term.load(Ordering::Acquire)
    }

    #[inline]
    pub fn commit_index(&self) -> u64 {
        self.shared.commit_index.load(Ordering::Acquire)
    }

    #[inline]
    pub fn applied_index(&self) -> u64 {
        self.shared.applied_index.load(Ordering::Acquire)
    }

    pub fn alloc_lease_id(&self) -> i64 {
        self.next_lease_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn peer_spec(&self, id: NodeId) -> Option<&PeerSpec> {
        self.cfg.peers.iter().find(|p| p.id == id)
    }

    /// Invalidates cached client channel to `peer_id` (e.g. after leader crash/failover).
    pub fn evict_peer_channel(&self, peer_id: NodeId) {
        self.peer_channels.write().remove(&peer_id);
    }

    /// Returns a cached persistent `tonic::Channel` to `leader_id` for transparent forwarding.
    pub async fn leader_channel(&self) -> NodeResult<Channel> {
        let leader_id = self.leader_id().ok_or(NodeError::NoLeader)?;
        if let Some(ch) = self.peer_channels.read().get(&leader_id) {
            return Ok(ch.clone());
        }
        let spec = self.peer_spec(leader_id).ok_or(NodeError::NoLeader)?;
        let uri = format!("http://{}", spec.client_addr);
        let ep = Endpoint::from_shared(uri)
            .map_err(|e| NodeError::Forward(e.to_string()))?
            .tcp_nodelay(true)
            .connect_timeout(Duration::from_millis(500))
            .initial_connection_window_size(16 * 1024 * 1024)
            .initial_stream_window_size(4 * 1024 * 1024);
        let ch = ep
            .connect()
            .await
            .map_err(|e| NodeError::Forward(e.to_string()))?;
        self.peer_channels.write().insert(leader_id, ch.clone());
        Ok(ch)
    }

    /// Synchronous zero-allocation 0-RTT LeaseRead fast path for single-key latest `Range`.
    /// Returns `Some(Ok((rev, kv)))` when served completely inline without awaiting!
    #[inline]
    pub fn try_inline_fast_get(
        &self,
        key: &[u8],
        serializable: bool,
    ) -> Option<NodeResult<(i64, Option<StoredKv>)>> {
        if serializable {
            self.metrics.kv_range_total.fetch_add(1, Ordering::Relaxed);
            return Some(
                self.mvcc
                    .fast_point_read_slice(key)
                    .map_err(NodeError::Mvcc),
            );
        }

        if !self.shared.lease_read_enabled || !self.shared.is_leader.load(Ordering::Acquire) {
            return None;
        }
        let single_node = self.cfg.peers.len() == 1;
        if !single_node {
            let now_ms = self.clock.now_ms();
            let valid_until = self.shared.lease_valid_until_ms.load(Ordering::Acquire);
            if now_ms >= valid_until {
                return None;
            }
        }
        let mut req_idx = self.shared.commit_index.load(Ordering::Acquire);
        if self.shared.spec_pool_active.load(Ordering::Acquire) > 0 {
            req_idx = req_idx.max(self.shared.max_curp_log_index.load(Ordering::Acquire));
        }
        if self.shared.applied_index.load(Ordering::Acquire) < req_idx {
            return None;
        }
        self.metrics.kv_range_total.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .lease_read_hits_total
            .fetch_add(1, Ordering::Relaxed);
        Some(
            self.mvcc
                .fast_point_read_slice(key)
                .map_err(NodeError::Mvcc),
        )
    }

    /// Executes a `Range` query:
    /// - `serializable`: reads local `MvccStore` directly (zero RTT, zero Raft overhead).
    /// - `linearizable`: lock-free 0-RTT LeaseRead fast path directly on this Tokio worker
    ///   thread across all CPU cores (with Batched ReadIndex fallback when lease is expired).
    pub async fn range(&self, req: &RangeCmd, serializable: bool) -> NodeResult<RangeOutput> {
        self.metrics.kv_range_total.fetch_add(1, Ordering::Relaxed);

        if serializable {
            return Ok(self.mvcc.range(req)?);
        }

        if !self.is_leader() {
            return Err(NodeError::Consensus(ConsensusError::NotLeader {
                leader_id: self.leader_id(),
            }));
        }

        // Ultra-fast 0-RTT lock-free LeaseRead check directly on the gRPC worker thread!
        let now_ms = self.clock.now_ms();
        let valid_until = self.shared.lease_valid_until_ms.load(Ordering::Acquire);
        let single_node = self.cfg.peers.len() == 1;
        let lease_ok = self.shared.lease_read_enabled
            && self.shared.is_leader.load(Ordering::Acquire)
            && (single_node || now_ms < valid_until);

        let required_index = if lease_ok {
            self.metrics
                .lease_read_hits_total
                .fetch_add(1, Ordering::Relaxed);
            let mut idx = self.shared.commit_index.load(Ordering::Acquire);
            // CURP Read-Your-Writes linearizability guard: if any CURP fast-path entry is
            // still syncing to Raft, ensure our read waits for `max_curp_log_index`!
            if self.shared.spec_pool_active.load(Ordering::Acquire) > 0 {
                idx = idx.max(self.shared.max_curp_log_index.load(Ordering::Acquire));
            }
            idx
        } else {
            self.metrics
                .read_index_fallbacks_total
                .fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = oneshot::channel();
            self.read_tx
                .send(ReadIndexReq { reply: tx })
                .map_err(|_| NodeError::Canceled)?;
            rx.await.map_err(|_| NodeError::Canceled)??
        };

        // Wait for MVCC state machine apply if lagging by microseconds.
        if self.shared.applied_index.load(Ordering::Acquire) < required_index {
            let mut watch_rx = self.applied_rx.clone();
            let _ = watch_rx.wait_for(|&idx| idx >= required_index).await;
        }

        Ok(self.mvcc.range(req)?)
    }

    /// Non-blocking zero-spawn submission directly from the HTTP/2 connection loop.
    /// Returns `Err` if this node is not leader (caller falls back to forwarding).
    #[inline]
    pub fn try_propose_direct(
        &self,
        cmd: StateMachineCommand,
        stream_id: u32,
        tx: mpsc::UnboundedSender<(u32, u64, NodeResult<CommandResult>)>,
    ) -> Result<(), StateMachineCommand> {
        if !self.is_leader() {
            return Err(cmd);
        }
        let req = ProposalReq {
            cmd,
            propose_id: None,
            reply: DirectProposalReply::Callback { stream_id, tx },
        };
        if let Err(mpsc::error::SendError(r)) = self.proposal_tx.send(req) {
            return Err(r.cmd);
        }
        Ok(())
    }

    /// Proposes a deterministic write command through pipelined Raft.
    pub async fn propose(&self, cmd: StateMachineCommand) -> NodeResult<CommandResult> {
        if !self.is_leader() {
            return Err(NodeError::Consensus(ConsensusError::NotLeader {
                leader_id: self.leader_id(),
            }));
        }
        let (tx, rx) = oneshot::channel();
        self.proposal_tx
            .send(ProposalReq {
                cmd,
                propose_id: None,
                reply: DirectProposalReply::Oneshot(tx),
            })
            .map_err(|_| NodeError::Canceled)?;
        rx.await.map_err(|_| NodeError::Canceled)?
    }

    /// Submits a CURP 1-RTT Fast Path proposal to this node (Leader OR Witness!).
    pub async fn curp_propose(
        &self,
        id: ProposeId,
        cmd: StateMachineCommand,
    ) -> NodeResult<CurpProposeReply> {
        let spans = ranges_to_spans(&cmd.key_ranges());
        let (tx, rx) = oneshot::channel();
        self.curp_tx
            .send(CurpReq::Propose {
                id,
                cmd,
                spans,
                reply: tx,
            })
            .map_err(|_| NodeError::Canceled)?;
        rx.await.map_err(|_| NodeError::Canceled)?
    }

    /// Waits for a CURP proposal to commit & apply via Raft slow path (`after_sync`).
    pub async fn curp_wait_synced(&self, id: ProposeId) -> NodeResult<(u64, CommandResult)> {
        let (tx, rx) = oneshot::channel();
        self.curp_tx
            .send(CurpReq::WaitSynced { id, reply: tx })
            .map_err(|_| NodeError::Canceled)?;
        rx.await.map_err(|_| NodeError::Canceled)?
    }
}

type CurpSyncWaiter = oneshot::Sender<NodeResult<(u64, CommandResult)>>;

struct RaftDriver {
    node: Arc<RetcdNode>,
    core: RaftCore,
    transport: PeerTransport,
    wal: GroupCommitWal,
    snap_store: SnapshotStore,
    persist_wait_tx:
        crossbeam_channel::Sender<(u64, crossbeam_channel::Receiver<retcd_storage::Result<()>>)>,
    applied_tx: watch::Sender<LogIndex>,
    applied_index: LogIndex,
    last_snapshot_index: LogIndex,
    snapshot_in_progress: bool,
    snap_done_tx: mpsc::UnboundedSender<LogIndex>,
    last_submitted_batch_id: u64,
    last_persisted_batch_id: u64,
    staged_proposals: Vec<ProposalReq>,
    /// Exponentially smoothed recent batch size used to enable adaptive sub-millisecond
    /// wave coalescing ONLY under concurrency (`>= 8`), keeping concurrency=1 delay at 0µs.
    recent_batch_size: usize,
    coalesce_deadline: Option<tokio::time::Instant>,

    pending_proposals: FxHashMap<LogIndex, DirectProposalReply>,
    pending_reads: FxHashMap<u64, oneshot::Sender<NodeResult<LogIndex>>>,
    pending_curp_fast: FxHashMap<ProposeId, oneshot::Sender<NodeResult<CurpProposeReply>>>,
    pending_curp_sync: FxHashMap<ProposeId, Vec<CurpSyncWaiter>>,
    curp_committed_results: FxHashMap<ProposeId, (u64, CommandResult)>,
    curp_committed_order: std::collections::VecDeque<ProposeId>,
    was_leader: bool,
}

impl RaftDriver {
    #[allow(clippy::too_many_arguments)]
    async fn run(
        &mut self,
        mut proposal_rx: mpsc::UnboundedReceiver<ProposalReq>,
        mut read_rx: mpsc::UnboundedReceiver<ReadIndexReq>,
        mut curp_rx: mpsc::UnboundedReceiver<CurpReq>,
        mut inbound_rx: mpsc::UnboundedReceiver<RaftMessage>,
        mut persist_done_rx: mpsc::UnboundedReceiver<u64>,
        mut snap_done_rx: mpsc::UnboundedReceiver<LogIndex>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut tick_int = tokio::time::interval(Duration::from_millis(10));
        tick_int.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut lease_tick_counter = 0u64;

        // Initial tick for single-node quick bootstrap.
        let now = self.node.clock.now_ms();
        self.core.tick(now);
        self.process_ready(now);

        loop {
            let coalesce_sleep = async {
                match self.coalesce_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                biased;

                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        tracing::info!(node_id = self.node.cfg.node_id, "raft driver shutting down");
                        break;
                    }
                }

                Some(batch_id) = persist_done_rx.recv() => {
                    let mut max_id = batch_id;
                    while let Ok(next_id) = persist_done_rx.try_recv() {
                        if next_id > max_id {
                            max_id = next_id;
                        }
                    }
                    if max_id > self.last_persisted_batch_id {
                        self.last_persisted_batch_id = max_id;
                    }
                    let now = self.node.clock.now_ms();
                    self.core.on_persisted(max_id, now);
                    while self.staged_proposals.len() < 4096 {
                        match proposal_rx.try_recv() {
                            Ok(r) => self.staged_proposals.push(r),
                            Err(_) => break,
                        }
                    }
                    if self.last_persisted_batch_id >= self.last_submitted_batch_id
                        && !self.staged_proposals.is_empty()
                    {
                        self.maybe_flush_or_arm_coalesce(now);
                    }
                    self.process_ready(now);
                }

                Some(msg) = inbound_rx.recv() => {
                    let now = self.node.clock.now_ms();
                    self.core.step(msg, now);
                    for _ in 0..256 {
                        match inbound_rx.try_recv() {
                            Ok(m) => self.core.step(m, now),
                            Err(_) => break,
                        }
                    }
                    self.process_ready(now);
                }

                _ = coalesce_sleep => {
                    self.coalesce_deadline = None;
                    let now = self.node.clock.now_ms();
                    while self.staged_proposals.len() < 4096 {
                        match proposal_rx.try_recv() {
                            Ok(r) => self.staged_proposals.push(r),
                            Err(_) => break,
                        }
                    }
                    self.flush_staged_proposals(now);
                    self.process_ready(now);
                }

                Some(first) = proposal_rx.recv() => {
                    let now = self.node.clock.now_ms();
                    self.stage_and_maybe_flush(first, &mut proposal_rx, now);
                    self.process_ready(now);
                }

                Some(req) = curp_rx.recv() => {
                    let now = self.node.clock.now_ms();
                    self.handle_curp_req(req, now);
                    for _ in 0..128 {
                        match curp_rx.try_recv() {
                            Ok(r) => self.handle_curp_req(r, now),
                            Err(_) => break,
                        }
                    }
                    self.process_ready(now);
                }

                Some(req) = read_rx.recv() => {
                    let now = self.node.clock.now_ms();
                    self.handle_read_req(req, now);
                    for _ in 0..256 {
                        match read_rx.try_recv() {
                            Ok(r) => self.handle_read_req(r, now),
                            Err(_) => break,
                        }
                    }
                    self.process_ready(now);
                }

                Some(snap_idx) = snap_done_rx.recv() => {
                    self.snapshot_in_progress = false;
                    self.core.compact_log_only(snap_idx);
                    self.last_snapshot_index = snap_idx;
                }

                _ = tick_int.tick() => {
                    let now = self.node.clock.now_ms();
                    self.core.tick(now);
                    self.process_ready(now);

                    lease_tick_counter += 1;
                    if lease_tick_counter % 20 == 0 && self.core.is_leader() {
                        self.check_expired_leases(now);
                    }
                }
            }
        }
    }

    fn stage_and_maybe_flush(
        &mut self,
        first: ProposalReq,
        rx: &mut mpsc::UnboundedReceiver<ProposalReq>,
        now_ms: u64,
    ) {
        self.staged_proposals.push(first);
        while self.staged_proposals.len() < 4096 {
            match rx.try_recv() {
                Ok(r) => self.staged_proposals.push(r),
                Err(_) => break,
            }
        }
        if !self.core.is_leader() || self.staged_proposals.len() >= 2048 {
            self.coalesce_deadline = None;
            self.flush_staged_proposals(now_ms);
            return;
        }
        let wal_idle = self.last_persisted_batch_id >= self.last_submitted_batch_id;
        if wal_idle {
            self.maybe_flush_or_arm_coalesce(now_ms);
        }
    }

    /// Prevents split-wave head/tail fragmentation:
    /// - Under low concurrency (`recent_batch_size < 8`): flushes IMMEDIATELY (0µs added delay).
    /// - Under high concurrency: waits up to 600µs (or immediately upon reaching `target`
    ///   proposals) so all concurrently awakened clients coalesce into ONE single `F_FULLFSYNC` wave!
    fn maybe_flush_or_arm_coalesce(&mut self, now_ms: u64) {
        let len = self.staged_proposals.len();
        if len == 0 {
            return;
        }
        let target = (self.recent_batch_size * 15 / 16).max(8);
        if self.recent_batch_size < 8 || len >= target {
            self.coalesce_deadline = None;
            self.flush_staged_proposals(now_ms);
        } else if self.coalesce_deadline.is_none() {
            self.coalesce_deadline =
                Some(tokio::time::Instant::now() + Duration::from_micros(1200));
        }
    }

    fn flush_staged_proposals(&mut self, now_ms: u64) {
        self.coalesce_deadline = None;
        if self.staged_proposals.is_empty() {
            return;
        }
        let reqs = std::mem::take(&mut self.staged_proposals);
        let sz = reqs.len();
        self.recent_batch_size = if sz >= self.recent_batch_size {
            sz
        } else {
            (self.recent_batch_size * 3 + sz) / 4
        };

        if !self.core.is_leader() {
            let leader_id = self.core.leader_id();
            let term = self.core.term();
            for r in reqs {
                r.reply.send(
                    term,
                    Err(NodeError::Consensus(ConsensusError::NotLeader {
                        leader_id,
                    })),
                );
            }
            return;
        }

        let mut payloads = Vec::with_capacity(reqs.len());
        for r in &reqs {
            payloads.push((r.propose_id, r.cmd.encode()));
        }

        match self.core.propose_batch(payloads, now_ms) {
            Ok(indices) => {
                self.node
                    .metrics
                    .raft_proposals_total
                    .fetch_add(indices.len() as u64, Ordering::Relaxed);
                self.node
                    .metrics
                    .raft_batches_total
                    .fetch_add(1, Ordering::Relaxed);
                for (idx, req) in indices.into_iter().zip(reqs.into_iter()) {
                    self.pending_proposals.insert(idx, req.reply);
                }
            }
            Err(e) => {
                let term = self.core.term();
                for r in reqs {
                    r.reply.send(term, Err(NodeError::Consensus(e.clone())));
                }
            }
        }
    }

    fn handle_read_req(&mut self, req: ReadIndexReq, now_ms: u64) {
        match self.core.request_linearizable_read(now_ms) {
            Ok(LinearizableReadDecision::LeaseImmediate { read_index }) => {
                let _ = req.reply.send(Ok(read_index));
            }
            Ok(LinearizableReadDecision::ReadIndexPending { read_id }) => {
                self.pending_reads.insert(read_id, req.reply);
            }
            Err(e) => {
                let _ = req.reply.send(Err(NodeError::Consensus(e)));
            }
        }
    }

    fn handle_curp_req(&mut self, req: CurpReq, now_ms: u64) {
        match req {
            CurpReq::Propose {
                id,
                cmd,
                spans,
                reply,
            } => {
                let data = cmd.encode();
                let outcome = self.core.propose_curp(id, data, spans, now_ms);
                let leader_id = self.core.leader_id().unwrap_or(0);
                let node_id = self.node.cfg.node_id;
                let rev = self.node.mvcc.current_revision();

                match outcome {
                    CurpProposeOutcome::FastPending {
                        is_leader,
                        log_index,
                        ..
                    } => {
                        if let Some(idx) = log_index {
                            self.node
                                .shared
                                .max_curp_log_index
                                .fetch_max(idx, Ordering::Release);
                        }
                        if is_leader {
                            self.node
                                .metrics
                                .curp_fast_path_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        self.pending_curp_fast.insert(id, reply);
                    }
                    CurpProposeOutcome::Conflict {
                        term,
                        is_leader,
                        log_index,
                    } => {
                        if let Some(idx) = log_index {
                            self.node
                                .shared
                                .max_curp_log_index
                                .fetch_max(idx, Ordering::Release);
                        }
                        if is_leader {
                            self.node
                                .metrics
                                .curp_slow_path_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        let _ = reply.send(Ok(CurpProposeReply {
                            term,
                            node_id,
                            is_leader,
                            leader_id,
                            conflict: true,
                            fast_ok: false,
                            revision: rev,
                        }));
                    }
                    CurpProposeOutcome::AlreadyCommitted { term } => {
                        let _ = reply.send(Ok(CurpProposeReply {
                            term,
                            node_id,
                            is_leader: self.core.is_leader(),
                            leader_id,
                            conflict: false,
                            fast_ok: true,
                            revision: rev,
                        }));
                    }
                }
            }
            CurpReq::WaitSynced { id, reply } => {
                if let Some((term, res)) = self.curp_committed_results.get(&id) {
                    let _ = reply.send(Ok((*term, res.clone())));
                    return;
                }
                self.pending_curp_sync.entry(id).or_default().push(reply);
            }
        }
    }

    fn check_expired_leases(&mut self, now_ms: u64) {
        let expired = self.node.lease_tracker.expired_leases();
        if expired.is_empty() {
            return;
        }
        let payloads: Vec<(Option<ProposeId>, Bytes)> = expired
            .into_iter()
            .map(|id| (None, StateMachineCommand::LeaseRevoke { id }.encode()))
            .collect();
        let _ = self.core.propose_batch(payloads, now_ms);
        self.process_ready(now_ms);
    }

    fn process_ready(&mut self, now_ms: u64) {
        // Lazily load snapshot blob from disk ONLY if a lagging follower needs InstallSnapshot.
        if !self.core.peers_needing_snapshot().is_empty() {
            if let Ok(Some(snap)) = self.snap_store.load_latest() {
                self.core
                    .set_snapshot_blob(snap.last_index, snap.last_term, snap.data);
                self.core.tick(now_ms);
            }
        }
        let ready = self.core.take_ready();

        // 1. Send outbound peer messages IMMEDIATELY (parallel with local WAL fsync!).
        for msg in ready.messages {
            self.transport.send(msg);
        }

        // 2. Submit WAL/Snapshot persistence batch to dedicated Group-Commit I/O thread.
        if let Some(batch) = ready.persist {
            self.last_submitted_batch_id = batch.batch_id;
            self.submit_persist_batch(batch);
        }

        // 3. Install snapshot from leader if received.
        if let Some((snap_idx, _snap_term, snap_data)) = ready.installed_snapshot {
            if let Err(e) = self.node.mvcc.restore_snapshot(&snap_data) {
                tracing::error!(snap_idx, error = %e, "failed to restore received snapshot");
            } else {
                self.node
                    .lease_tracker
                    .reset_all_from_store(&self.node.mvcc.list_leases());
                self.applied_index = snap_idx;
                self.last_snapshot_index = snap_idx;
                let _ = self.applied_tx.send(snap_idx);
            }
        }

        // 4. Apply committed entries in strict log index order using batched MVCC apply!
        let term = self.core.term();
        let cluster_id = self.node.cfg.cluster_id;
        let member_id = self.node.cfg.node_id;

        let to_apply: Vec<LogEntry> = ready
            .committed_entries
            .into_iter()
            .filter(|e| e.index > self.applied_index)
            .collect();

        if !to_apply.is_empty() {
            let mut decoded_cmds: Vec<Option<StateMachineCommand>> =
                Vec::with_capacity(to_apply.len());
            let mut valid_cmds: Vec<StateMachineCommand> = Vec::with_capacity(to_apply.len());
            for entry in &to_apply {
                if entry.data.is_empty() {
                    decoded_cmds.push(Some(StateMachineCommand::Noop));
                    valid_cmds.push(StateMachineCommand::Noop);
                } else {
                    match StateMachineCommand::decode(entry.data.clone()) {
                        Ok(cmd) => {
                            valid_cmds.push(cmd.clone());
                            decoded_cmds.push(Some(cmd));
                        }
                        Err(_) => {
                            decoded_cmds.push(None);
                        }
                    }
                }
            }

            let emit_events = self.node.watch_hub.active_count() > 0;
            let batch_outputs = self.node.mvcc.apply_batch(&valid_cmds, emit_events);
            let mut out_iter = batch_outputs.into_iter();

            for (entry, maybe_cmd) in to_apply.into_iter().zip(decoded_cmds.into_iter()) {
                let result = match maybe_cmd {
                    Some(cmd) => match out_iter.next() {
                        Some(Ok(out)) => {
                            match &out.result {
                                CommandResult::LeaseGrant { id, ttl, .. } => {
                                    self.node.lease_tracker.on_grant(*id, *ttl);
                                }
                                CommandResult::LeaseRevoke { .. } => {
                                    if let StateMachineCommand::LeaseRevoke { id } = cmd {
                                        self.node.lease_tracker.on_revoke(id);
                                    }
                                }
                                _ => {}
                            }
                            if !out.events.is_empty() {
                                self.node.watch_hub.publish(
                                    cluster_id,
                                    member_id,
                                    term,
                                    out.revision,
                                    &out.events,
                                );
                            }
                            Ok(out.result)
                        }
                        Some(Err(e)) => Err(NodeError::Mvcc(e)),
                        None => Err(NodeError::Canceled),
                    },
                    None => Err(NodeError::Mvcc(MvccError::Codec(
                        "failed to decode raft entry".into(),
                    ))),
                };

                self.applied_index = entry.index;

                if let Some(reply) = self.pending_proposals.remove(&entry.index) {
                    let res_for_prop = match &result {
                        Ok(r) => Ok(r.clone()),
                        Err(NodeError::Mvcc(e)) => Err(NodeError::Mvcc(e.clone())),
                        Err(_) => Err(NodeError::Canceled),
                    };
                    reply.send(term, res_for_prop);
                }

                if let Some(pid) = entry.propose_id {
                    if let Ok(ref ok_res) = result {
                        self.record_curp_committed(pid, term, ok_res.clone());
                    }
                    if let Some(waiters) = self.pending_curp_sync.remove(&pid) {
                        for w in waiters {
                            let r = match &result {
                                Ok(ok) => Ok((term, ok.clone())),
                                Err(NodeError::Mvcc(e)) => Err(NodeError::Mvcc(e.clone())),
                                Err(_) => Err(NodeError::Canceled),
                            };
                            let _ = w.send(r);
                        }
                    }
                }
            }
        }

        // Notify read waiters of updated `applied_index`.
        if *self.applied_tx.borrow() < self.applied_index {
            let _ = self.applied_tx.send(self.applied_index);
        }

        // 5. Resolve Batched ReadIndex waiters.
        for (read_id, read_idx) in ready.ready_reads {
            if let Some(tx) = self.pending_reads.remove(&read_id) {
                let _ = tx.send(Ok(read_idx));
            }
        }

        // 6. Release CURP 1-RTT FastAcks (local WAL fsync completed!).
        for ack in ready.curp_fast_acks {
            self.emit_curp_fast_ack(ack);
        }

        // 7. Handle leadership transitions & refresh shared lock-free hot-path atomics.
        let is_leader = self.core.is_leader();
        if is_leader && !self.was_leader {
            self.node
                .lease_tracker
                .reset_all_from_store(&self.node.mvcc.list_leases());
        } else if !is_leader && self.was_leader {
            // Stepped down: fail in-flight leader proposals/reads cleanly so clients retry.
            let lid = self.core.leader_id();
            let term = self.core.term();
            for r in self.staged_proposals.drain(..) {
                r.reply.send(
                    term,
                    Err(NodeError::Consensus(ConsensusError::NotLeader {
                        leader_id: lid,
                    })),
                );
            }
            for (_, reply) in self.pending_proposals.drain() {
                reply.send(
                    term,
                    Err(NodeError::Consensus(ConsensusError::NotLeader {
                        leader_id: lid,
                    })),
                );
            }
            for (_, tx) in self.pending_reads.drain() {
                let _ = tx.send(Err(NodeError::Consensus(ConsensusError::NotLeader {
                    leader_id: lid,
                })));
            }
        }
        self.was_leader = is_leader;

        self.sync_shared_state();

        // 8. Periodic background snapshot & WAL segment reclamation (100% off-thread so
        //    the Raft driver never pauses during snapshot serialization!).
        if !self.snapshot_in_progress
            && self.node.cfg.snapshot_entries > 0
            && self.applied_index.saturating_sub(self.last_snapshot_index)
                >= self.node.cfg.snapshot_entries
        {
            self.take_periodic_snapshot();
        }
    }

    fn emit_curp_fast_ack(&mut self, ack: CurpFastAck) {
        if let Some(tx) = self.pending_curp_fast.remove(&ack.id) {
            let rev = self.node.mvcc.current_revision();
            let _ = tx.send(Ok(CurpProposeReply {
                term: ack.term,
                node_id: self.node.cfg.node_id,
                is_leader: ack.is_leader,
                leader_id: self.core.leader_id().unwrap_or(0),
                conflict: false,
                fast_ok: true,
                revision: rev,
            }));
        }
    }

    fn record_curp_committed(&mut self, pid: ProposeId, term: u64, res: CommandResult) {
        if self
            .curp_committed_results
            .insert(pid, (term, res))
            .is_none()
        {
            self.curp_committed_order.push_back(pid);
            while self.curp_committed_order.len() > 16_384 {
                if let Some(old) = self.curp_committed_order.pop_front() {
                    self.curp_committed_results.remove(&old);
                }
            }
        }
    }

    fn submit_persist_batch(&self, batch: PersistBatch) {
        if let Some((snap_idx, snap_term, snap_data)) = batch.snapshot {
            if let Err(e) = self.snap_store.save(&Snapshot {
                last_index: snap_idx,
                last_term: snap_term,
                data: snap_data,
            }) {
                tracing::error!(snap_idx, error = %e, "failed to persist received snapshot");
            }
        }

        let mut records = Vec::new();
        if let Some(hs) = batch.hard_state {
            records.push(WalRecord::HardState(WalHardState {
                term: hs.term,
                voted_for: hs.voted_for,
            }));
        }
        if let Some(keep) = batch.truncate_to {
            records.push(WalRecord::Truncate { keep_through: keep });
        }
        if !batch.entries.is_empty() {
            let wal_entries = batch.entries.into_iter().map(encode_wal_entry).collect();
            records.push(WalRecord::EntryBatch(wal_entries));
        }
        for spec in batch.curp_inserts {
            records.push(WalRecord::CurpSpecInsert(WalCurpSpec {
                client_id: spec.id.client_id,
                seq_num: spec.id.seq_num,
                term: spec.term,
                data: spec.data,
            }));
        }
        for pid in batch.curp_removes {
            records.push(WalRecord::CurpSpecRemove {
                client_id: pid.client_id,
                seq_num: pid.seq_num,
            });
        }

        if records.is_empty() {
            // Snapshot-only persist already synced above.
            let (tx, rx) = crossbeam_channel::bounded(1);
            let _ = tx.send(Ok(()));
            let _ = self.persist_wait_tx.send((batch.batch_id, rx));
            return;
        }

        match self.wal.submit(records) {
            Ok(ack_rx) => {
                let _ = self.persist_wait_tx.send((batch.batch_id, ack_rx));
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to submit WAL batch");
            }
        }
    }

    fn sync_shared_state(&self) {
        let is_leader = self.core.role() == Role::Leader;
        let term = self.core.term();
        let commit = self.core.commit_index();
        let lease_until = if self.core.has_valid_lease(self.node.clock.now_ms()) {
            self.core.lease_valid_until_ms()
        } else {
            0
        };

        self.node
            .shared
            .is_leader
            .store(is_leader, Ordering::Release);
        self.node
            .shared
            .leader_id
            .store(self.core.leader_id().unwrap_or(0), Ordering::Release);
        self.node.shared.term.store(term, Ordering::Release);
        self.node
            .shared
            .commit_index
            .store(commit, Ordering::Release);
        self.node
            .shared
            .applied_index
            .store(self.applied_index, Ordering::Release);
        self.node
            .shared
            .lease_valid_until_ms
            .store(lease_until, Ordering::Release);
        self.node
            .shared
            .spec_pool_active
            .store(self.core.spec_pool_len(), Ordering::Release);

        // Mirror gauges into Prometheus metrics.
        self.node.metrics.raft_term.store(term, Ordering::Relaxed);
        self.node
            .metrics
            .raft_commit_index
            .store(commit, Ordering::Relaxed);
        self.node
            .metrics
            .raft_applied_index
            .store(self.applied_index, Ordering::Relaxed);
        self.node
            .metrics
            .raft_is_leader
            .store(is_leader as u64, Ordering::Relaxed);
        self.node
            .metrics
            .mvcc_revision
            .store(self.node.mvcc.current_revision(), Ordering::Relaxed);
        self.node
            .metrics
            .mvcc_db_size_bytes
            .store(self.node.mvcc.approx_db_size(), Ordering::Relaxed);
        self.node
            .metrics
            .watch_active_watchers
            .store(self.node.watch_hub.active_count(), Ordering::Relaxed);
        self.node
            .metrics
            .watch_events_sent_total
            .store(self.node.watch_hub.events_sent_total(), Ordering::Relaxed);
    }

    fn take_periodic_snapshot(&mut self) {
        self.snapshot_in_progress = true;
        let snap_idx = self.applied_index;
        let snap_term = self
            .core
            .log_entry_at(snap_idx)
            .map_or(self.core.term(), |e| e.term);
        let curp_ids = self.core.committed_curp_snapshot_ids();
        let mvcc = Arc::clone(&self.node.mvcc);
        let store = self.snap_store.clone();
        let wal = self.wal.clone();
        let done_tx = self.snap_done_tx.clone();
        tokio::task::spawn_blocking(move || {
            let app_data = mvcc.snapshot_bytes();
            let enveloped = retcd_consensus::encode_snapshot_envelope(&curp_ids, &app_data);
            if let Err(e) = store.save(&Snapshot {
                last_index: snap_idx,
                last_term: snap_term,
                data: enveloped,
            }) {
                tracing::warn!(snap_idx, error = %e, "background snapshot save failed");
                return;
            }
            let _ = wal.purge_before(snap_idx);
            let _ = done_tx.send(snap_idx);
        });
    }
}

/// Encodes optional `ProposeId` prefix into `WalEntry.data`:
/// `[has_pid: u8][optional client_id: 8B, seq_num: 8B][cmd_data...]`
fn encode_wal_entry(e: LogEntry) -> WalEntry {
    let mut buf = bytes::BytesMut::with_capacity(e.data.len() + 17);
    match e.propose_id {
        Some(pid) => {
            buf.extend_from_slice(&[1]);
            buf.extend_from_slice(&pid.client_id.to_le_bytes());
            buf.extend_from_slice(&pid.seq_num.to_le_bytes());
        }
        None => {
            buf.extend_from_slice(&[0]);
        }
    }
    buf.extend_from_slice(&e.data);
    WalEntry {
        index: e.index,
        term: e.term,
        data: buf.freeze(),
    }
}

fn decode_wal_entry(e: WalEntry) -> LogEntry {
    if e.data.is_empty() {
        return LogEntry {
            index: e.index,
            term: e.term,
            propose_id: None,
            data: Bytes::new(),
        };
    }
    if e.data[0] == 1 && e.data.len() >= 17 {
        let client_id = u64::from_le_bytes(e.data[1..9].try_into().unwrap_or([0; 8]));
        let seq_num = u64::from_le_bytes(e.data[9..17].try_into().unwrap_or([0; 8]));
        let payload = e.data.slice(17..);
        LogEntry {
            index: e.index,
            term: e.term,
            propose_id: Some(ProposeId { client_id, seq_num }),
            data: payload,
        }
    } else {
        let payload = e.data.slice(1..);
        LogEntry {
            index: e.index,
            term: e.term,
            propose_id: None,
            data: payload,
        }
    }
}

pub fn ranges_to_spans(ranges: &[KeyRange]) -> SmallVec<[KeySpan; 2]> {
    ranges
        .iter()
        .map(|r| match r {
            KeyRange::Single(k) => KeySpan::Single(k.clone()),
            KeyRange::Range { start, end } => KeySpan::Range {
                start: start.clone(),
                end: end.clone(),
            },
            KeyRange::All => KeySpan::All,
        })
        .collect()
}
