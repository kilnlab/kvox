use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use bytes::Bytes;
use kvox_consensus::{
    decode_snapshot_envelope_v2, encode_snapshot_envelope_v2, Clock, ClusterConfig, ConfChange,
    ConsensusError, CurpFastAck, CurpProposeOutcome, EntryType, HardState, KeySpan,
    LinearizableReadDecision, LogEntry, LogIndex, MemberInfo, NodeId, PersistBatch, ProposeId,
    RaftConfig, RaftCore, RaftMessage, Role, SpecEntry, SystemClock,
};
use kvox_mvcc::{
    AlarmAction, AlarmType, CommandResult, KeyRange, MvccConfig, MvccError, MvccStore, RangeCmd,
    RangeOutput, StateMachineCommand, StoredKv, TxnCmd, TxnOutput,
};
use kvox_storage::{
    ColdLogConfig, DiskColdLog, GroupCommitWal, IoPacer, Snapshot, SnapshotStore, WalConfig,
    WalCurpSpec, WalEntry, WalHardState, WalMetrics, WalRecord,
};
use parking_lot::RwLock;
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};
use tonic::transport::{Channel, Endpoint};

use crate::config::{PeerSpec, ServerConfig};
use crate::lease::LeaseTracker;
use crate::metrics::ServerMetrics;
use crate::peer::PeerTransport;
use crate::tls::{ReloadableTlsAcceptor, ReloadableTlsConnector};
use crate::watch::WatchHub;

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("{0}")]
    Mvcc(#[from] MvccError),

    #[error("{0}")]
    Consensus(#[from] ConsensusError),

    #[error("storage error: {0}")]
    Storage(#[from] kvox_storage::StorageError),

    #[error("leader unavailable")]
    NoLeader,

    #[error("request canceled or leader stepped down")]
    Canceled,

    #[error("forwarding error: {0}")]
    Forward(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

pub type NodeResult<T> = std::result::Result<T, NodeError>;

/// Verified caller credentials for Auth/RBAC enforcement (zero-cost when Auth is disabled).
#[derive(Debug, Clone, Default)]
pub enum AuthCreds {
    #[default]
    None,
    /// Explicit Bearer / etcd gRPC `token` metadata header.
    Token(String),
    /// X.509 `CommonName (CN)` extracted from a verified mTLS client certificate (`--client-cert-auth`).
    CertCn(String),
}

impl AuthCreds {
    pub fn from_optional(token: Option<&str>, cert_cn: Option<&str>) -> Self {
        if let Some(t) = token {
            Self::Token(t.to_string())
        } else if let Some(cn) = cert_cn {
            Self::CertCn(cn.to_string())
        } else {
            Self::None
        }
    }
}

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
    pub spec_result: Option<CommandResult>,
}

#[allow(clippy::large_enum_variant)] // Hot write path: avoid extra heap allocation per Propose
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

enum ClusterOpReq {
    MemberAdd {
        peer_urls: Vec<String>,
        is_learner: bool,
        reply: oneshot::Sender<NodeResult<(MemberInfo, Vec<MemberInfo>)>>,
    },
    MemberRemove {
        id: NodeId,
        reply: oneshot::Sender<NodeResult<Vec<MemberInfo>>>,
    },
    MemberPromote {
        id: NodeId,
        reply: oneshot::Sender<NodeResult<Vec<MemberInfo>>>,
    },
    MemberUpdate {
        id: NodeId,
        peer_urls: Vec<String>,
        reply: oneshot::Sender<NodeResult<Vec<MemberInfo>>>,
    },
    MoveLeader {
        target_id: NodeId,
        reply: oneshot::Sender<NodeResult<()>>,
    },
}

enum PendingConfReply {
    Add {
        added_id: NodeId,
        reply: oneshot::Sender<NodeResult<(MemberInfo, Vec<MemberInfo>)>>,
    },
    List {
        reply: oneshot::Sender<NodeResult<Vec<MemberInfo>>>,
    },
    Internal,
}

/// Shared lock-free state updated by the Raft driver and read on hot gRPC worker threads.
pub struct SharedRaftState {
    pub is_leader: AtomicBool,
    pub is_learner: AtomicBool,
    pub voter_count: AtomicUsize,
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
pub struct KvoxNode {
    pub cfg: ServerConfig,
    pub clock: Arc<SystemClock>,
    pub mvcc: Arc<MvccStore>,
    pub watch_hub: Arc<WatchHub>,
    pub lease_tracker: Arc<LeaseTracker>,
    pub metrics: Arc<ServerMetrics>,
    pub wal_metrics: Arc<WalMetrics>,
    pub shared: Arc<SharedRaftState>,
    pub cluster_config: RwLock<ClusterConfig>,
    pub peer_tls_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    pub peer_tls_connector: Option<Arc<ReloadableTlsConnector>>,

    proposal_tx: mpsc::UnboundedSender<ProposalReq>,
    read_tx: mpsc::UnboundedSender<ReadIndexReq>,
    curp_tx: mpsc::UnboundedSender<CurpReq>,
    cluster_op_tx: mpsc::UnboundedSender<ClusterOpReq>,
    defrag_snap_tx: mpsc::UnboundedSender<oneshot::Sender<NodeResult<()>>>,
    applied_rx: watch::Receiver<LogIndex>,
    next_lease_id: AtomicI64,
    peer_channels: RwLock<FxHashMap<NodeId, Channel>>,
    /// Dedicated isolated Tokio runtime for Raft consensus & peer TCP transport so
    /// 100% client gRPC CPU load can never starve heartbeats or LeaseRead renewals.
    raft_rt: parking_lot::Mutex<Option<tokio::runtime::Runtime>>,
}

impl Drop for KvoxNode {
    fn drop(&mut self) {
        if let Some(rt) = self.raft_rt.lock().take() {
            rt.shutdown_background();
        }
    }
}

impl KvoxNode {
    pub fn start(cfg: ServerConfig, shutdown: watch::Receiver<bool>) -> NodeResult<Arc<Self>> {
        let clock = Arc::new(SystemClock::new());
        let lease_tracker = Arc::new(LeaseTracker::new());
        let metrics = Arc::new(ServerMetrics::default());
        let watch_hub = Arc::new(WatchHub::with_metrics(Arc::clone(&metrics)));

        let wal_dir = cfg.data_dir.join("wal");
        let snap_dir = cfg.data_dir.join("snap");
        let cold_dir = cfg.data_dir.join("cold");

        let mut wal_cfg = WalConfig::new(wal_dir, cfg.wal_sync_mode);
        wal_cfg.segment_size = cfg.wal_segment_size;
        let pacer = Arc::clone(&wal_cfg.pacer);

        let mut cold_cfg = ColdLogConfig::new(cold_dir, cfg.wal_sync_mode);
        cold_cfg.segment_bytes = cfg.cold_segment_bytes;
        cold_cfg.cache_bytes = cfg.cold_cache_bytes;
        cold_cfg.pacer = Some(Arc::clone(&pacer));
        let cold_log = Arc::new(DiskColdLog::open(cold_cfg)?);
        let mvcc = Arc::new(MvccStore::with_cold_backend(
            cold_log,
            MvccConfig::default(),
        ));

        let snap_store = SnapshotStore::open(snap_dir, cfg.wal_sync_mode)?;
        let snap_chain = snap_store.load_latest_chain()?;

        let (wal, recovery) = GroupCommitWal::open(wal_cfg)?;
        let wal_metrics = wal.metrics();

        let mut initial_snapshot: Option<(LogIndex, u64, Bytes)> = None;
        let mut last_full_snap_index: LogIndex = 0;
        let mut deltas_since_full: usize = 0;
        if let Some((base, deltas)) = snap_chain {
            let (_pids, _cc, base_app) = decode_snapshot_envelope_v2(&base.data);
            mvcc.restore_snapshot(&base_app)?;
            last_full_snap_index = base.last_index;
            deltas_since_full = deltas.len();
            let mut latest_meta = (base.last_index, base.last_term, base.data);
            for d in deltas {
                let (_dpids, _dcc, d_app) = decode_snapshot_envelope_v2(&d.data);
                mvcc.apply_local_delta(&d_app)?;
                latest_meta = (d.last_index, d.last_term, d.data);
            }
            lease_tracker.reset_all_from_store(&mvcc.list_leases());
            initial_snapshot = Some(latest_meta);
        }

        let snap_idx = initial_snapshot.as_ref().map_or(0, |(i, _, _)| *i);

        let hard_state = recovery.hard_state.map(|hs| HardState {
            term: hs.term,
            voted_for: hs.voted_for,
        });

        let recovered_cluster = match recovery.cluster_config {
            Some((ci, raw)) => Some((ci, ClusterConfig::decode(&raw)?)),
            None => None,
        };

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

        let client_tls_enabled = cfg.client_tls.is_configured();
        let peer_tls_enabled = cfg.peer_tls.is_configured();
        let peer_tls_acceptor =
            ReloadableTlsAcceptor::new("peer-inbound", cfg.peer_tls.clone(), &[b"kvox-peer/1"])
                .map_err(NodeError::InvalidArgument)?;
        let peer_tls_connector = ReloadableTlsConnector::new("peer-outbound", cfg.peer_tls.clone())
            .map_err(NodeError::InvalidArgument)?;

        let initial_cluster = cfg.initial_cluster_config(client_tls_enabled, peer_tls_enabled);
        let peer_ids: Vec<NodeId> = cfg.peers.iter().map(|p| p.id).collect();
        let mut rcfg = RaftConfig::new(cfg.node_id, peer_ids);
        rcfg.initial_cluster = Some(initial_cluster);
        rcfg.start_as_learner = cfg.initial_cluster_state_existing;
        rcfg.election_timeout_min_ms = cfg.election_timeout_min_ms;
        rcfg.election_timeout_max_ms = cfg.election_timeout_max_ms;
        rcfg.heartbeat_interval_ms = cfg.heartbeat_interval_ms;
        rcfg.lease_read_enabled = cfg.lease_read_enabled;

        let now_ms = clock.now_ms();
        let mut core = RaftCore::new_with_cluster(
            rcfg,
            now_ms,
            hard_state,
            initial_snapshot,
            entries,
            recovered_curp,
            recovered_cluster,
        );
        // Never retain raw snapshot blob in RAM; portable snapshots are generated on demand
        // only when a lagging follower/learner requires InstallSnapshotReq.
        core.clear_cached_snapshot();

        let active_cluster_cfg = core.cluster_config().clone();
        let init_is_learner = core.is_learner();
        let init_voter_count = active_cluster_cfg.voter_count();

        // Dedicated 2-thread Tokio runtime isolating Raft consensus & peer TCP I/O
        // from client gRPC worker threads.
        let raft_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("kvox-raft")
            .enable_all()
            .build()
            .map_err(|e| NodeError::Storage(kvox_storage::StorageError::Io(e)))?;

        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let transport = {
            let _guard = raft_rt.enter();
            let mut t = PeerTransport::start(
                cfg.node_id,
                cfg.listen_peer_addr,
                &cfg.peers,
                inbound_tx,
                cfg.peer_latency_ms,
                peer_tls_acceptor.clone(),
                peer_tls_connector.clone(),
                shutdown.clone(),
            );
            t.sync_cluster_config(&active_cluster_cfg);
            t
        };

        let (proposal_tx, proposal_rx) = mpsc::unbounded_channel();
        let (read_tx, read_rx) = mpsc::unbounded_channel();
        let (curp_tx, curp_rx) = mpsc::unbounded_channel();
        let (cluster_op_tx, cluster_op_rx) = mpsc::unbounded_channel();
        let (defrag_snap_tx, defrag_snap_rx) = mpsc::unbounded_channel();
        let (applied_tx, applied_rx) = watch::channel(snap_idx);

        let shared = Arc::new(SharedRaftState {
            is_leader: AtomicBool::new(false),
            is_learner: AtomicBool::new(init_is_learner),
            voter_count: AtomicUsize::new(init_voter_count),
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
            cluster_config: RwLock::new(active_cluster_cfg),
            peer_tls_acceptor,
            peer_tls_connector,
            proposal_tx,
            read_tx,
            curp_tx,
            cluster_op_tx,
            defrag_snap_tx,
            applied_rx,
            next_lease_id: AtomicI64::new(init_lease_base),
            peer_channels: RwLock::new(FxHashMap::default()),
            raft_rt: parking_lot::Mutex::new(Some(raft_rt)),
        });

        // Dedicated FIFO persistence-ack bridge thread (zero per-batch task spawns!).
        let (persist_wait_tx, persist_wait_rx) = crossbeam_channel::unbounded::<(
            u64,
            crossbeam_channel::Receiver<kvox_storage::Result<()>>,
        )>();
        let (persist_done_tx, persist_done_rx) = mpsc::unbounded_channel::<u64>();
        let _ = thread::Builder::new()
            .name("kvox-wal-ack".into())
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

        let (snap_done_tx, snap_done_rx) = mpsc::unbounded_channel::<SnapDoneMsg>();

        // Deterministic per-node snapshot stagger so 3 nodes NEVER flush snapshots simultaneously,
        // starting within the first window `(slot + 1) / N` so no node ever exceeds `snapshot_entries`
        // (keeping `RaftLog`'s `VecDeque` strictly below the next power-of-two allocation cliff!).
        let num_peers = cfg.peers.len().max(1) as u64;
        let stagger_slot = cfg.node_id.saturating_sub(1) % num_peers;
        let next_snapshot_at = if cfg.snapshot_entries > 0 {
            let first = (cfg.snapshot_entries * (stagger_slot + 1)) / num_peers;
            snap_idx + first.max(1)
        } else {
            u64::MAX
        };

        // Spawn background asynchronous WatchHub unsynced catch-up loop on the client runtime
        // (isolated from Raft consensus ticks) so slow watchers replay from MVCC/ColdLog
        // without ever stalling the write hot path.
        {
            let hub = Arc::clone(&watch_hub);
            let mvcc_w = Arc::clone(&mvcc);
            let shared_w = Arc::clone(&shared);
            let cid = cfg.cluster_id;
            let nid = cfg.node_id;
            let sd_w = shutdown.clone();
            if tokio::runtime::Handle::try_current().is_ok() {
                WatchHub::spawn_recovery_loop(
                    hub,
                    mvcc_w,
                    cid,
                    nid,
                    move || shared_w.term.load(Ordering::Acquire),
                    sd_w,
                );
            } else {
                let _g = raft_handle.enter();
                WatchHub::spawn_recovery_loop(
                    hub,
                    mvcc_w,
                    cid,
                    nid,
                    move || shared_w.term.load(Ordering::Acquire),
                    sd_w,
                );
            }
        }

        // Spawn Raft consensus driver on the dedicated isolated Raft runtime.
        let driver_node = Arc::clone(&node);
        raft_handle.spawn(async move {
            let mut driver = RaftDriver {
                node: driver_node,
                core,
                transport,
                wal,
                pacer,
                snap_store,
                persist_wait_tx,
                applied_tx,
                applied_index: snap_idx,
                last_snapshot_index: snap_idx,
                last_full_snap_index,
                deltas_since_full,
                next_snapshot_at,
                snapshot_in_progress: false,
                snap_done_tx,
                last_submitted_batch_id: 0,
                last_persisted_batch_id: 0,
                staged_proposals: Vec::with_capacity(512),
                recent_batch_size: 1,
                coalesce_deadline: None,
                pending_proposals: FxHashMap::default(),
                pending_conf_changes: FxHashMap::default(),
                pending_move_leader: None,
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
                    cluster_op_rx,
                    inbound_rx,
                    persist_done_rx,
                    snap_done_rx,
                    defrag_snap_rx,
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
    pub fn is_learner(&self) -> bool {
        self.shared.is_learner.load(Ordering::Acquire)
    }

    /// Lock-free hot-path gate: returns `false` when Auth is disabled (default, zero overhead).
    #[inline]
    pub fn is_auth_enabled(&self) -> bool {
        self.mvcc.is_auth_enabled()
    }

    #[inline]
    pub fn unix_now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    pub fn verify_auth_token(&self, token: Option<&str>) -> NodeResult<kvox_mvcc::AuthIdentity> {
        let tok = token.ok_or(NodeError::Mvcc(MvccError::InvalidAuthToken))?;
        Ok(self.mvcc.auth_verify_token(tok, Self::unix_now_secs())?)
    }

    /// Resolves caller identity from explicit Bearer token OR verified mTLS client cert `CN`
    /// (native etcd priority: explicit token always takes precedence over mTLS cert `CN`).
    pub fn verify_auth(&self, creds: &AuthCreds) -> NodeResult<kvox_mvcc::AuthIdentity> {
        match creds {
            AuthCreds::Token(tok) => Ok(self.mvcc.auth_verify_token(tok, Self::unix_now_secs())?),
            AuthCreds::CertCn(cn) if self.cfg.client_tls.client_cert_auth => {
                Ok(self.mvcc.auth_verify_cert_cn(cn)?)
            }
            _ => Err(NodeError::Mvcc(MvccError::InvalidAuthToken)),
        }
    }

    /// Produces a gRPC `token` string for follower-to-leader forwarding: passes through an
    /// explicit Bearer token, or mints a short-lived cluster-HMAC token for a verified mTLS `CN`.
    pub fn forward_token(&self, creds: &AuthCreds) -> Option<String> {
        if !self.is_auth_enabled() {
            return None;
        }
        match creds {
            AuthCreds::Token(t) => Some(t.clone()),
            AuthCreds::CertCn(cn) if self.cfg.client_tls.client_cert_auth => self
                .mvcc
                .auth_mint_cert_token(cn, Self::unix_now_secs())
                .ok(),
            _ => None,
        }
    }

    pub fn check_authenticated(&self, creds: &AuthCreds) -> NodeResult<()> {
        if !self.is_auth_enabled() {
            return Ok(());
        }
        let _ = self.verify_auth(creds)?;
        Ok(())
    }

    pub fn check_root_permission(&self, creds: &AuthCreds) -> NodeResult<()> {
        if !self.is_auth_enabled() {
            return Ok(());
        }
        let id = self.verify_auth(creds)?;
        if !id.is_root {
            return Err(NodeError::Mvcc(MvccError::PermissionDenied));
        }
        Ok(())
    }

    pub fn check_kv_permission(
        &self,
        creds: &AuthCreds,
        key: &[u8],
        range_end: &[u8],
        need_write: bool,
    ) -> NodeResult<()> {
        if !self.is_auth_enabled() {
            return Ok(());
        }
        let id = self.verify_auth(creds)?;
        if id.is_root
            || self
                .mvcc
                .auth_is_range_permitted(&id.username, key, range_end, need_write)
        {
            Ok(())
        } else {
            Err(NodeError::Mvcc(MvccError::PermissionDenied))
        }
    }

    pub fn check_txn_permission(&self, creds: &AuthCreds, txn: &TxnCmd) -> NodeResult<()> {
        if !self.is_auth_enabled() {
            return Ok(());
        }
        let id = self.verify_auth(creds)?;
        if id.is_root {
            return Ok(());
        }
        fn check_txn_rec(
            mvcc: &MvccStore,
            user: &str,
            t: &TxnCmd,
        ) -> std::result::Result<(), MvccError> {
            for c in &t.compare {
                if !mvcc.auth_is_range_permitted(user, &c.key, &c.range_end, false) {
                    return Err(MvccError::PermissionDenied);
                }
            }
            for op in t.success.iter().chain(t.failure.iter()) {
                match op {
                    kvox_mvcc::TxnOp::Range(r) => {
                        if !mvcc.auth_is_range_permitted(user, &r.key, &r.range_end, false) {
                            return Err(MvccError::PermissionDenied);
                        }
                    }
                    kvox_mvcc::TxnOp::Put(p) => {
                        if !mvcc.auth_is_range_permitted(user, &p.key, &[], true) {
                            return Err(MvccError::PermissionDenied);
                        }
                    }
                    kvox_mvcc::TxnOp::DeleteRange(d) => {
                        if !mvcc.auth_is_range_permitted(user, &d.key, &d.range_end, true) {
                            return Err(MvccError::PermissionDenied);
                        }
                    }
                    kvox_mvcc::TxnOp::Txn(nested) => check_txn_rec(mvcc, user, nested)?,
                }
            }
            Ok(())
        }
        check_txn_rec(&self.mvcc, &id.username, txn)?;
        Ok(())
    }

    pub fn cluster_members(&self) -> Vec<MemberInfo> {
        self.cluster_config
            .read()
            .members
            .values()
            .cloned()
            .collect()
    }

    pub fn update_cluster_config(&self, cc: ClusterConfig) {
        let voter_count = cc.voter_count();
        let is_learner = cc.is_learner(self.cfg.node_id);
        let removed_or_changed: Vec<NodeId> = {
            let cur = self.cluster_config.read();
            cur.members
                .keys()
                .copied()
                .filter(|id| match (cur.members.get(id), cc.members.get(id)) {
                    (Some(old), Some(new)) => old.client_urls != new.client_urls,
                    _ => true,
                })
                .collect()
        };
        *self.cluster_config.write() = cc;
        self.shared
            .voter_count
            .store(voter_count, Ordering::Release);
        self.shared.is_learner.store(is_learner, Ordering::Release);
        if !removed_or_changed.is_empty() {
            let mut chs = self.peer_channels.write();
            for id in removed_or_changed {
                chs.remove(&id);
            }
        }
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

    /// Invalidates all cached follower-to-leader forwarding channels (called after client TLS
    /// hot-reload so new forwarded RPCs pick up rotated client certificates & CA bundles while
    /// in-flight RPCs complete cleanly on their existing handles).
    pub fn evict_all_peer_channels(&self) {
        self.peer_channels.write().clear();
    }

    /// Returns a cached persistent `tonic::Channel` to `leader_id` for transparent forwarding
    /// (automatically using `https://` + rustls TLS/mTLS when client TLS is configured).
    pub async fn leader_channel(&self) -> NodeResult<Channel> {
        let leader_id = self.leader_id().ok_or(NodeError::NoLeader)?;
        if let Some(ch) = self.peer_channels.read().get(&leader_id) {
            return Ok(ch.clone());
        }
        let use_tls = self.cfg.client_tls.is_configured();
        let scheme = if use_tls { "https" } else { "http" };
        let uri = {
            let cc = self.cluster_config.read();
            if let Some(m) = cc.members.get(&leader_id) {
                m.client_urls.first().map(|u| {
                    let hp = u
                        .strip_prefix("http://")
                        .or_else(|| u.strip_prefix("https://"))
                        .unwrap_or(u);
                    format!("{scheme}://{hp}")
                })
            } else {
                None
            }
        }
        .or_else(|| {
            self.peer_spec(leader_id)
                .map(|s| format!("{scheme}://{}", s.client_addr))
        })
        .ok_or(NodeError::NoLeader)?;
        let domain = uri
            .strip_prefix("https://")
            .or_else(|| uri.strip_prefix("http://"))
            .unwrap_or(&uri)
            .split(':')
            .next()
            .unwrap_or("localhost")
            .to_string();
        let mut ep = Endpoint::from_shared(uri)
            .map_err(|e| NodeError::Forward(e.to_string()))?
            .tcp_nodelay(true)
            .connect_timeout(Duration::from_millis(500))
            .initial_connection_window_size(16 * 1024 * 1024)
            .initial_stream_window_size(4 * 1024 * 1024);
        if use_tls {
            if let Some(tls_cfg) = crate::tls::build_tonic_client_tls(&self.cfg.client_tls, &domain)
                .map_err(NodeError::Forward)?
            {
                ep = ep
                    .tls_config(tls_cfg)
                    .map_err(|e| NodeError::Forward(e.to_string()))?;
            }
        }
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
        let term_before = self.shared.term.load(Ordering::Acquire);
        let single_node = self.shared.voter_count.load(Ordering::Acquire) == 1;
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
        let res = self
            .mvcc
            .fast_point_read_slice(key)
            .map_err(NodeError::Mvcc);
        // Post-read LeaseRead barrier: if a leadership transfer (`MoveLeader`) or term change
        // revoked our lease while this worker thread was preempted between the pre-check and
        // the MVCC read, reject the inline result and fall back to quorum ReadIndex.
        if !single_node {
            std::sync::atomic::fence(Ordering::Acquire);
            let still_valid = self.shared.is_leader.load(Ordering::Acquire)
                && self.shared.term.load(Ordering::Acquire) == term_before
                && self.clock.now_ms() < self.shared.lease_valid_until_ms.load(Ordering::Acquire);
            if !still_valid {
                return None;
            }
        }
        self.metrics.kv_range_total.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .lease_read_hits_total
            .fetch_add(1, Ordering::Relaxed);
        Some(res)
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
        let term_before = self.shared.term.load(Ordering::Acquire);
        let now_ms = self.clock.now_ms();
        let valid_until = self.shared.lease_valid_until_ms.load(Ordering::Acquire);
        let single_node = self.shared.voter_count.load(Ordering::Acquire) == 1;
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

        let out = self.mvcc.range(req)?;
        if lease_ok && !single_node {
            std::sync::atomic::fence(Ordering::Acquire);
            let still_valid = self.shared.is_leader.load(Ordering::Acquire)
                && self.shared.term.load(Ordering::Acquire) == term_before
                && self.clock.now_ms() < self.shared.lease_valid_until_ms.load(Ordering::Acquire);
            if !still_valid {
                let (tx, rx) = oneshot::channel();
                self.read_tx
                    .send(ReadIndexReq { reply: tx })
                    .map_err(|_| NodeError::Canceled)?;
                let ri = rx.await.map_err(|_| NodeError::Canceled)??;
                if self.shared.applied_index.load(Ordering::Acquire) < ri {
                    let mut watch_rx = self.applied_rx.clone();
                    let _ = watch_rx.wait_for(|&idx| idx >= ri).await;
                }
                return Ok(self.mvcc.range(req)?);
            }
        }
        Ok(out)
    }

    /// Executes a read-only `Txn` via the 0-RTT LeaseRead / Batched ReadIndex linearizable
    /// path without proposing to Raft or incurring a WAL `F_FULLFSYNC`.
    pub async fn eval_readonly_txn(&self, txn: &TxnCmd) -> NodeResult<TxnOutput> {
        if !self.is_leader() {
            return Err(NodeError::Consensus(ConsensusError::NotLeader {
                leader_id: self.leader_id(),
            }));
        }
        let now_ms = self.clock.now_ms();
        let valid_until = self.shared.lease_valid_until_ms.load(Ordering::Acquire);
        let single_node = self.shared.voter_count.load(Ordering::Acquire) == 1;
        let lease_ok = self.shared.lease_read_enabled
            && self.shared.is_leader.load(Ordering::Acquire)
            && (single_node || now_ms < valid_until);

        let required_index = if lease_ok {
            self.metrics
                .lease_read_hits_total
                .fetch_add(1, Ordering::Relaxed);
            let mut idx = self.shared.commit_index.load(Ordering::Acquire);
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

        if self.shared.applied_index.load(Ordering::Acquire) < required_index {
            let mut watch_rx = self.applied_rx.clone();
            let _ = watch_rx.wait_for(|&idx| idx >= required_index).await;
        }

        Ok(self.mvcc.eval_readonly_txn(txn)?)
    }

    /// Lock-free fast check used on the direct HTTP/2 write path: returns `false` if NOSPACE
    /// alarm is active or backend usage would exceed `--quota-backend-bytes`.
    #[inline]
    pub fn write_quota_fast_ok(&self, estimated_cost: usize) -> bool {
        if self.mvcc.has_nospace_alarm() {
            return false;
        }
        if let Some(quota) = self.cfg.effective_quota_bytes() {
            if self.mvcc.approx_db_size() + estimated_cost as i64 >= quota {
                return false;
            }
        }
        true
    }

    /// Enforces `--quota-backend-bytes` and `NOSPACE` alarm semantics (matching etcd v3).
    /// When the quota is exceeded, activates the replicated `NOSPACE` alarm and returns `NoSpace`.
    pub async fn enforce_write_quota(&self, estimated_cost: usize) -> NodeResult<()> {
        if self.mvcc.has_nospace_alarm() {
            return Err(NodeError::Mvcc(MvccError::NoSpace));
        }
        if let Some(quota) = self.cfg.effective_quota_bytes() {
            if self.mvcc.approx_db_size() + estimated_cost as i64 >= quota {
                let alarm_cmd = StateMachineCommand::Alarm {
                    action: AlarmAction::Activate,
                    member_id: self.cfg.node_id,
                    alarm: AlarmType::NoSpace,
                };
                if self.is_leader() {
                    let _ = self.propose(alarm_cmd).await;
                }
                return Err(NodeError::Mvcc(MvccError::NoSpace));
            }
        }
        Ok(())
    }

    /// Runs crash-atomic online backend defragmentation:
    /// 1. Rewrites live cold records into fresh synced segments (old segments kept intact).
    /// 2. Atomically commits a fresh post-defrag local full snapshot pointing ONLY to new segments.
    /// 3. Immediately reclaims all obsolete pre-defrag cold segments via `set_pinned_snapshot_segs`.
    /// 4. Auto-disarms `NOSPACE` if backend size drops below `--quota-backend-bytes`.
    pub async fn defragment(&self) -> NodeResult<i64> {
        let mvcc = Arc::clone(&self.mvcc);
        tokio::task::spawn_blocking(move || mvcc.defragment_rewrite())
            .await
            .map_err(|_| NodeError::Canceled)??;

        // Commit a fresh full local snapshot atomically BEFORE old segments are deleted!
        let (tx, rx) = oneshot::channel();
        if self.defrag_snap_tx.send(tx).is_ok() {
            let _ = rx.await;
        }
        // Ensure GC ran even if applied_index == 0.
        let _ = self.mvcc.gc_cold_segments();
        let new_size = self.mvcc.approx_db_size();

        // Auto-disarm NOSPACE alarm if defragmentation freed enough space below quota.
        if self.mvcc.has_nospace_alarm() {
            let below_quota = self
                .cfg
                .effective_quota_bytes()
                .is_none_or(|q| new_size < q);
            if below_quota {
                let disarm_cmd = StateMachineCommand::Alarm {
                    action: AlarmAction::Deactivate,
                    member_id: 0,
                    alarm: AlarmType::NoSpace,
                };
                if self.is_leader() {
                    let _ = self.propose(disarm_cmd).await;
                } else if let Ok(ch) = self.leader_channel().await {
                    let mut client =
                        kvox_proto::etcdserverpb::maintenance_client::MaintenanceClient::new(ch);
                    let _ = client
                        .alarm(kvox_proto::etcdserverpb::AlarmRequest {
                            action: kvox_proto::etcdserverpb::alarm_request::AlarmAction::Deactivate
                                as i32,
                            member_id: 0,
                            alarm: kvox_proto::etcdserverpb::AlarmType::Nospace as i32,
                        })
                        .await;
                }
            }
        }
        Ok(new_size)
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

    /// Ensures a linearizable read barrier on the leader (used by `Cluster.MemberList`).
    pub async fn linearizable_barrier(&self) -> NodeResult<()> {
        if !self.is_leader() {
            return Err(NodeError::Consensus(ConsensusError::NotLeader {
                leader_id: self.leader_id(),
            }));
        }
        let now_ms = self.clock.now_ms();
        let valid_until = self.shared.lease_valid_until_ms.load(Ordering::Acquire);
        let single_node = self.shared.voter_count.load(Ordering::Acquire) == 1;
        let lease_ok = self.shared.lease_read_enabled
            && self.shared.is_leader.load(Ordering::Acquire)
            && (single_node || now_ms < valid_until);
        let required_index = if lease_ok {
            self.shared.commit_index.load(Ordering::Acquire)
        } else {
            let (tx, rx) = oneshot::channel();
            self.read_tx
                .send(ReadIndexReq { reply: tx })
                .map_err(|_| NodeError::Canceled)?;
            rx.await.map_err(|_| NodeError::Canceled)??
        };
        if self.shared.applied_index.load(Ordering::Acquire) < required_index {
            let mut watch_rx = self.applied_rx.clone();
            let _ = watch_rx.wait_for(|&idx| idx >= required_index).await;
        }
        Ok(())
    }

    pub async fn member_add(
        &self,
        peer_urls: Vec<String>,
        is_learner: bool,
    ) -> NodeResult<(MemberInfo, Vec<MemberInfo>)> {
        let (tx, rx) = oneshot::channel();
        self.cluster_op_tx
            .send(ClusterOpReq::MemberAdd {
                peer_urls,
                is_learner,
                reply: tx,
            })
            .map_err(|_| NodeError::Canceled)?;
        rx.await.map_err(|_| NodeError::Canceled)?
    }

    pub async fn member_remove(&self, id: NodeId) -> NodeResult<Vec<MemberInfo>> {
        let (tx, rx) = oneshot::channel();
        self.cluster_op_tx
            .send(ClusterOpReq::MemberRemove { id, reply: tx })
            .map_err(|_| NodeError::Canceled)?;
        rx.await.map_err(|_| NodeError::Canceled)?
    }

    pub async fn member_promote(&self, id: NodeId) -> NodeResult<Vec<MemberInfo>> {
        let (tx, rx) = oneshot::channel();
        self.cluster_op_tx
            .send(ClusterOpReq::MemberPromote { id, reply: tx })
            .map_err(|_| NodeError::Canceled)?;
        rx.await.map_err(|_| NodeError::Canceled)?
    }

    pub async fn member_update(
        &self,
        id: NodeId,
        peer_urls: Vec<String>,
    ) -> NodeResult<Vec<MemberInfo>> {
        let (tx, rx) = oneshot::channel();
        self.cluster_op_tx
            .send(ClusterOpReq::MemberUpdate {
                id,
                peer_urls,
                reply: tx,
            })
            .map_err(|_| NodeError::Canceled)?;
        rx.await.map_err(|_| NodeError::Canceled)?
    }

    pub async fn move_leader(&self, target_id: NodeId) -> NodeResult<()> {
        let (tx, rx) = oneshot::channel();
        self.cluster_op_tx
            .send(ClusterOpReq::MoveLeader {
                target_id,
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

struct SnapDoneMsg {
    snap_idx: LogIndex,
    is_full: bool,
    succeeded: bool,
    referenced_segs: rustc_hash::FxHashSet<u32>,
    notify: Option<oneshot::Sender<NodeResult<()>>>,
}

struct RaftDriver {
    node: Arc<KvoxNode>,
    core: RaftCore,
    transport: PeerTransport,
    wal: GroupCommitWal,
    pacer: Arc<IoPacer>,
    snap_store: SnapshotStore,
    persist_wait_tx:
        crossbeam_channel::Sender<(u64, crossbeam_channel::Receiver<kvox_storage::Result<()>>)>,
    applied_tx: watch::Sender<LogIndex>,
    applied_index: LogIndex,
    last_snapshot_index: LogIndex,
    last_full_snap_index: LogIndex,
    deltas_since_full: usize,
    next_snapshot_at: LogIndex,
    snapshot_in_progress: bool,
    snap_done_tx: mpsc::UnboundedSender<SnapDoneMsg>,
    last_submitted_batch_id: u64,
    last_persisted_batch_id: u64,
    staged_proposals: Vec<ProposalReq>,
    /// Exponentially smoothed recent batch size used to enable adaptive sub-millisecond
    /// wave coalescing ONLY under concurrency (`>= 8`), keeping concurrency=1 delay at 0µs.
    recent_batch_size: usize,
    coalesce_deadline: Option<tokio::time::Instant>,

    pending_proposals: FxHashMap<LogIndex, DirectProposalReply>,
    pending_conf_changes: FxHashMap<LogIndex, PendingConfReply>,
    pending_move_leader: Option<(
        NodeId,
        tokio::time::Instant,
        oneshot::Sender<NodeResult<()>>,
    )>,
    pending_reads: FxHashMap<u64, oneshot::Sender<NodeResult<LogIndex>>>,
    pending_curp_fast: FxHashMap<
        ProposeId,
        (
            oneshot::Sender<NodeResult<CurpProposeReply>>,
            Option<CommandResult>,
        ),
    >,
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
        mut cluster_op_rx: mpsc::UnboundedReceiver<ClusterOpReq>,
        mut inbound_rx: mpsc::UnboundedReceiver<RaftMessage>,
        mut persist_done_rx: mpsc::UnboundedReceiver<u64>,
        mut snap_done_rx: mpsc::UnboundedReceiver<SnapDoneMsg>,
        mut defrag_snap_rx: mpsc::UnboundedReceiver<oneshot::Sender<NodeResult<()>>>,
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

                Some(req) = cluster_op_rx.recv() => {
                    let now = self.node.clock.now_ms();
                    self.handle_cluster_op(req, now);
                    self.process_ready(now);
                }

                Some(done) = snap_done_rx.recv() => {
                    self.snapshot_in_progress = false;
                    if done.succeeded {
                        self.node.mvcc.set_pinned_snapshot_segs(done.referenced_segs);
                        self.core.compact_log_only(done.snap_idx);
                        self.last_snapshot_index = done.snap_idx;
                        if done.is_full {
                            self.last_full_snap_index = done.snap_idx;
                            self.deltas_since_full = 0;
                            self.node
                                .metrics
                                .snapshots_full_total
                                .fetch_add(1, Ordering::Relaxed);
                        } else {
                            self.deltas_since_full += 1;
                            self.node
                                .metrics
                                .snapshots_delta_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        if self.node.cfg.snapshot_entries > 0 {
                            while self.next_snapshot_at <= self.applied_index {
                                self.next_snapshot_at =
                                    self.next_snapshot_at.saturating_add(self.node.cfg.snapshot_entries);
                            }
                        }
                    }
                    if let Some(tx) = done.notify {
                        let _ = tx.send(Ok(()));
                    }
                }

                Some(notify_tx) = defrag_snap_rx.recv() => {
                    self.take_local_snapshot(true, Some(notify_tx));
                }

                _ = tick_int.tick() => {
                    let now = self.node.clock.now_ms();
                    self.core.tick(now);

                    lease_tick_counter += 1;
                    if lease_tick_counter % 20 == 0 && self.core.is_leader() {
                        self.check_expired_leases(now);
                    }
                    // Periodically announce our human-readable name & client URL to the leader
                    // when joining as a new learner/member until reflected in ClusterConfig.
                    if lease_tick_counter % 10 == 0
                        && !self.core.is_leader()
                        && self.core.leader_id().is_some()
                    {
                        self.maybe_announce_self_attrs();
                    }
                    self.process_ready(now);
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
                for (idx, req) in indices.into_iter().zip(reqs) {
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
                let all_unapplied_in_spec = self.applied_index >= self.core.last_non_curp_index();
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
                        let spec_result = if is_leader {
                            self.node
                                .metrics
                                .curp_fast_path_total
                                .fetch_add(1, Ordering::Relaxed);
                            self.compute_curp_spec_result(&cmd, rev, all_unapplied_in_spec)
                        } else {
                            None
                        };
                        self.pending_curp_fast.insert(id, (reply, spec_result));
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
                            spec_result: None,
                        }));
                    }
                    CurpProposeOutcome::AlreadyCommitted { term } => {
                        let cached = self
                            .curp_committed_results
                            .get(&id)
                            .map(|(_, res)| res.clone());
                        let _ = reply.send(Ok(CurpProposeReply {
                            term,
                            node_id,
                            is_leader: self.core.is_leader(),
                            leader_id,
                            conflict: false,
                            fast_ok: true,
                            revision: rev,
                            spec_result: cached,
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

    fn handle_cluster_op(&mut self, req: ClusterOpReq, now_ms: u64) {
        match req {
            ClusterOpReq::MemberAdd {
                peer_urls,
                is_learner,
                reply,
            } => {
                if peer_urls.is_empty() {
                    let _ = reply.send(Err(NodeError::InvalidArgument(
                        "etcdserver: given member URLs are invalid".into(),
                    )));
                    return;
                }
                let peer_tls = self.node.cfg.peer_tls.is_configured();
                let mut norm_urls = Vec::with_capacity(peer_urls.len());
                for u in &peer_urls {
                    match crate::config::normalize_url_with_scheme(u, peer_tls) {
                        Ok(n) => norm_urls.push(n),
                        Err(_) => {
                            let _ = reply.send(Err(NodeError::InvalidArgument(
                                "etcdserver: given member URLs are invalid".into(),
                            )));
                            return;
                        }
                    }
                }
                let new_id = self.core.cluster_config().alloc_next_member_id();
                let cc = ConfChange::AddNode {
                    id: new_id,
                    name: String::new(),
                    peer_urls: norm_urls,
                    client_urls: Vec::new(),
                    is_learner,
                };
                match self.core.propose_conf_change(cc, now_ms) {
                    Ok(idx) => {
                        self.pending_conf_changes.insert(
                            idx,
                            PendingConfReply::Add {
                                added_id: new_id,
                                reply,
                            },
                        );
                    }
                    Err(e) => {
                        let _ = reply.send(Err(NodeError::Consensus(e)));
                    }
                }
            }
            ClusterOpReq::MemberRemove { id, reply } => {
                match self
                    .core
                    .propose_conf_change(ConfChange::RemoveNode { id }, now_ms)
                {
                    Ok(idx) => {
                        self.pending_conf_changes
                            .insert(idx, PendingConfReply::List { reply });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(NodeError::Consensus(e)));
                    }
                }
            }
            ClusterOpReq::MemberPromote { id, reply } => {
                match self
                    .core
                    .propose_conf_change(ConfChange::PromoteLearner { id }, now_ms)
                {
                    Ok(idx) => {
                        self.pending_conf_changes
                            .insert(idx, PendingConfReply::List { reply });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(NodeError::Consensus(e)));
                    }
                }
            }
            ClusterOpReq::MemberUpdate {
                id,
                peer_urls,
                reply,
            } => {
                if peer_urls.is_empty() {
                    let _ = reply.send(Err(NodeError::InvalidArgument(
                        "etcdserver: given member URLs are invalid".into(),
                    )));
                    return;
                }
                let peer_tls = self.node.cfg.peer_tls.is_configured();
                let mut norm_urls = Vec::with_capacity(peer_urls.len());
                for u in &peer_urls {
                    match crate::config::normalize_url_with_scheme(u, peer_tls) {
                        Ok(n) => norm_urls.push(n),
                        Err(_) => {
                            let _ = reply.send(Err(NodeError::InvalidArgument(
                                "etcdserver: given member URLs are invalid".into(),
                            )));
                            return;
                        }
                    }
                }
                match self.core.propose_conf_change(
                    ConfChange::UpdatePeer {
                        id,
                        peer_urls: norm_urls,
                    },
                    now_ms,
                ) {
                    Ok(idx) => {
                        self.pending_conf_changes
                            .insert(idx, PendingConfReply::List { reply });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(NodeError::Consensus(e)));
                    }
                }
            }
            ClusterOpReq::MoveLeader { target_id, reply } => {
                if !self.core.is_leader() {
                    let _ = reply.send(Err(NodeError::Consensus(ConsensusError::NotLeader {
                        leader_id: self.core.leader_id(),
                    })));
                    return;
                }
                if target_id == self.node.cfg.node_id {
                    let _ = reply.send(Ok(()));
                    return;
                }
                match self.core.transfer_leadership(target_id, now_ms) {
                    Ok(()) => {
                        // Immediately revoke LeaseRead on shared atomics BEFORE TimeoutNow hits the wire!
                        self.node
                            .shared
                            .lease_valid_until_ms
                            .store(0, Ordering::Release);
                        if let Some((_, _, prev)) = self.pending_move_leader.take() {
                            let _ = prev.send(Err(NodeError::Canceled));
                        }
                        self.pending_move_leader =
                            Some((target_id, tokio::time::Instant::now(), reply));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(NodeError::Consensus(e)));
                    }
                }
            }
        }
    }

    fn maybe_announce_self_attrs(&mut self) {
        let my_id = self.node.cfg.node_id;
        let my_name = &self.node.cfg.name;
        let tls = self.node.cfg.client_tls.is_configured();
        let my_client_url = if self.node.cfg.listen_client_addr.ip().is_unspecified() {
            self.node
                .peer_spec(my_id)
                .map(|p| {
                    if tls {
                        format!("https://{}", p.client_addr)
                    } else {
                        format!("http://{}", p.client_addr)
                    }
                })
                .unwrap_or_else(|| self.node.cfg.client_url_string(tls))
        } else {
            self.node.cfg.client_url_string(tls)
        };
        let needs_announce = self
            .core
            .cluster_config()
            .members
            .get(&my_id)
            .is_some_and(|m| m.name != *my_name || m.client_urls.first() != Some(&my_client_url));
        if needs_announce {
            self.core
                .announce_attrs_to_leader(my_name.clone(), vec![my_client_url]);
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
    }

    fn process_ready(&mut self, now_ms: u64) {
        // Lazily synthesize a self-contained portable snapshot ONLY if a lagging follower/learner
        // falls behind our compacted Raft log and needs InstallSnapshotReq.
        if !self.core.peers_needing_snapshot().is_empty() {
            let snap_idx = self.applied_index;
            let snap_term = self.core.term_at(snap_idx).unwrap_or(self.core.term());
            let curp_ids = self.core.committed_curp_snapshot_ids();
            let portable_app = self.node.mvcc.snapshot_bytes();
            let enveloped = encode_snapshot_envelope_v2(
                &curp_ids,
                Some(self.core.cluster_config()),
                &portable_app,
            );
            self.core.set_snapshot_blob(snap_idx, snap_term, enveloped);
            self.core.send_pending_snapshots(now_ms);
        } else if !self.core.has_inflight_snapshots() {
            self.core.clear_cached_snapshot();
        }
        let ready = self.core.take_ready();

        // 0. Reconcile dynamic PeerTransport & shared ClusterConfig BEFORE sending outbound msgs!
        if let Some(cc) = ready.conf_changed {
            self.transport.sync_cluster_config(&cc);
            self.node.update_cluster_config(cc);
        }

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
                self.last_full_snap_index = snap_idx;
                self.deltas_since_full = 0;
                self.core.clear_cached_snapshot();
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
            enum DecodedSlot {
                Cmd(StateMachineCommand),
                ConfChange,
                BadCodec,
            }
            let mut decoded_slots: Vec<DecodedSlot> = Vec::with_capacity(to_apply.len());
            let mut valid_cmds: Vec<StateMachineCommand> = Vec::with_capacity(to_apply.len());
            for entry in &to_apply {
                if entry.entry_type == EntryType::ConfChange {
                    decoded_slots.push(DecodedSlot::ConfChange);
                } else if entry.data.is_empty() {
                    decoded_slots.push(DecodedSlot::Cmd(StateMachineCommand::Noop));
                    valid_cmds.push(StateMachineCommand::Noop);
                } else {
                    match StateMachineCommand::decode(entry.data.clone()) {
                        Ok(cmd) => {
                            valid_cmds.push(cmd.clone());
                            decoded_slots.push(DecodedSlot::Cmd(cmd));
                        }
                        Err(_) => {
                            decoded_slots.push(DecodedSlot::BadCodec);
                        }
                    }
                }
            }

            let emit_events = self.node.watch_hub.synced_count() > 0;
            let apply_t0 = std::time::Instant::now();
            let batch_outputs = if valid_cmds.is_empty() {
                Vec::new()
            } else {
                self.node.mvcc.apply_batch(&valid_cmds, emit_events)
            };
            let apply_ms = apply_t0.elapsed().as_millis();
            if apply_ms >= 20 {
                tracing::debug!(
                    apply_ms,
                    entries = valid_cmds.len(),
                    node_id = member_id,
                    "slow MVCC apply_batch"
                );
            }
            let mut out_iter = batch_outputs.into_iter();
            let mut max_applied_rev = 0i64;
            let mut saw_compact = false;

            for (entry, slot) in to_apply.into_iter().zip(decoded_slots) {
                if matches!(slot, DecodedSlot::ConfChange) {
                    self.applied_index = entry.index;
                    if let Some(waiter) = self.pending_conf_changes.remove(&entry.index) {
                        let members: Vec<MemberInfo> = self
                            .core
                            .cluster_config()
                            .members
                            .values()
                            .cloned()
                            .collect();
                        match waiter {
                            PendingConfReply::Add { added_id, reply } => {
                                if let Some(added) =
                                    self.core.cluster_config().members.get(&added_id).cloned()
                                {
                                    let _ = reply.send(Ok((added, members)));
                                } else {
                                    let _ = reply.send(Err(NodeError::Canceled));
                                }
                            }
                            PendingConfReply::List { reply } => {
                                let _ = reply.send(Ok(members));
                            }
                            PendingConfReply::Internal => {}
                        }
                    }
                    continue;
                }

                let result = match slot {
                    DecodedSlot::Cmd(cmd) => match out_iter.next() {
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
                                CommandResult::Compact { .. } => {
                                    saw_compact = true;
                                }
                                _ => {}
                            }
                            if out.revision > max_applied_rev {
                                max_applied_rev = out.revision;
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
                    DecodedSlot::BadCodec => Err(NodeError::Mvcc(MvccError::Codec(
                        "failed to decode raft entry".into(),
                    ))),
                    DecodedSlot::ConfChange => unreachable!(),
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

            if self.node.watch_hub.unsynced_count() > 0 && (max_applied_rev > 0 || saw_compact) {
                self.node.watch_hub.notify_revision_advanced(
                    max_applied_rev.max(self.node.mvcc.current_revision()),
                );
            }
        }

        // Notify read waiters of updated `applied_index`.
        if *self.applied_tx.borrow() < self.applied_index {
            let _ = self.applied_tx.send(self.applied_index);
        }

        // 4b. Process member attribute announcements from newly joined peers (leader only).
        for (from_id, name, client_urls) in ready.attr_announces {
            if !self.core.is_leader() {
                continue;
            }
            let needs_update = self
                .core
                .cluster_config()
                .members
                .get(&from_id)
                .is_some_and(|m| m.name != name || m.client_urls != client_urls);
            if needs_update {
                if let Ok(idx) = self.core.propose_conf_change(
                    ConfChange::UpdateMemberAttrs {
                        id: from_id,
                        name,
                        client_urls,
                    },
                    now_ms,
                ) {
                    self.pending_conf_changes
                        .insert(idx, PendingConfReply::Internal);
                }
            }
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

        // 6b. Resolve pending MoveLeader RPC once transferee assumes leadership (or timeout).
        if let Some((target_id, started, _)) = &self.pending_move_leader {
            let cur_leader = self.core.leader_id();
            if cur_leader == Some(*target_id) {
                if let Some((_, _, tx)) = self.pending_move_leader.take() {
                    let _ = tx.send(Ok(()));
                }
            } else if started.elapsed() > Duration::from_millis(3_000) {
                if let Some((_, _, tx)) = self.pending_move_leader.take() {
                    let _ = tx.send(Err(NodeError::Canceled));
                }
            }
        }

        // 7. Handle leadership transitions & refresh shared lock-free hot-path atomics.
        let is_leader = self.core.is_leader();
        if is_leader && !self.was_leader {
            self.node
                .lease_tracker
                .reset_all_from_store(&self.node.mvcc.list_leases());
        } else if !is_leader && self.was_leader {
            // Stepped down: fail in-flight leader proposals/reads/conf-changes cleanly so clients retry.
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
            for (_, waiter) in self.pending_conf_changes.drain() {
                let err = NodeError::Consensus(ConsensusError::NotLeader { leader_id: lid });
                match waiter {
                    PendingConfReply::Add { reply, .. } => {
                        let _ = reply.send(Err(err));
                    }
                    PendingConfReply::List { reply } => {
                        let _ = reply.send(Err(err));
                    }
                    PendingConfReply::Internal => {}
                }
            }
            for (_, tx) in self.pending_reads.drain() {
                let _ = tx.send(Err(NodeError::Consensus(ConsensusError::NotLeader {
                    leader_id: lid,
                })));
            }
        }
        self.was_leader = is_leader;

        self.sync_shared_state();

        // 8. Staggered non-blocking incremental background snapshot & WAL segment reclamation!
        if !self.snapshot_in_progress
            && self.node.cfg.snapshot_entries > 0
            && self.applied_index >= self.next_snapshot_at
            && self.applied_index > self.last_snapshot_index
        {
            self.take_local_snapshot(false, None);
        }
    }

    /// Computes the exact speculative 1-RTT result on the single-threaded RaftDriver
    /// BEFORE `cmd` can be applied to `MvccStore` (eliminating any post-apply read race).
    fn compute_curp_spec_result(
        &self,
        cmd: &StateMachineCommand,
        rev: i64,
        all_unapplied_in_spec: bool,
    ) -> Option<CommandResult> {
        match cmd {
            StateMachineCommand::Put(p) => {
                if !p.key.is_empty()
                    && !p.prev_kv
                    && !p.ignore_value
                    && !p.ignore_lease
                    && p.lease == 0
                {
                    Some(CommandResult::Put(kvox_mvcc::PutOutput {
                        revision: rev + 1,
                        prev_kv: None,
                    }))
                } else {
                    None
                }
            }
            StateMachineCommand::DeleteRange(d) if all_unapplied_in_spec && !d.prev_kv => {
                if d.key.is_empty() {
                    return None;
                }
                let range_cmd = RangeCmd {
                    key: d.key.clone(),
                    range_end: d.range_end.clone(),
                    limit: 0,
                    revision: 0,
                    sort_order: 0,
                    sort_target: 0,
                    keys_only: false,
                    count_only: true,
                    min_mod_revision: 0,
                    max_mod_revision: 0,
                    min_create_revision: 0,
                    max_create_revision: 0,
                };
                self.node.mvcc.range(&range_cmd).ok().map(|ro| {
                    let resp_rev = if ro.count > 0 { rev + 1 } else { rev };
                    CommandResult::DeleteRange(kvox_mvcc::DeleteRangeOutput {
                        revision: resp_rev,
                        deleted: ro.count,
                        prev_kvs: Vec::new(),
                    })
                })
            }
            StateMachineCommand::Txn(t) if all_unapplied_in_spec => {
                let succeeded = self.node.mvcc.eval_txn_compares(&t.compare).ok()?;
                let ops = if succeeded { &t.success } else { &t.failure };
                let all_simple_puts = ops.iter().all(|op| match op {
                    kvox_mvcc::TxnOp::Put(p) => {
                        !p.key.is_empty()
                            && !p.prev_kv
                            && !p.ignore_value
                            && !p.ignore_lease
                            && p.lease == 0
                    }
                    _ => false,
                });
                if !all_simple_puts {
                    return None;
                }
                let resp_rev = if ops.is_empty() { rev } else { rev + 1 };
                let responses = ops
                    .iter()
                    .map(|_| {
                        kvox_mvcc::TxnOpResult::Put(kvox_mvcc::PutOutput {
                            revision: resp_rev,
                            prev_kv: None,
                        })
                    })
                    .collect();
                Some(CommandResult::Txn(TxnOutput {
                    revision: resp_rev,
                    succeeded,
                    responses,
                }))
            }
            _ => None,
        }
    }

    fn emit_curp_fast_ack(&mut self, ack: CurpFastAck) {
        if let Some((tx, spec_result)) = self.pending_curp_fast.remove(&ack.id) {
            let rev = self.node.mvcc.current_revision();
            let _ = tx.send(Ok(CurpProposeReply {
                term: ack.term,
                node_id: self.node.cfg.node_id,
                is_leader: ack.is_leader,
                leader_id: self.core.leader_id().unwrap_or(0),
                conflict: false,
                fast_ok: true,
                revision: rev,
                spec_result,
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
            if let Err(e) = self
                .snap_store
                .save(&Snapshot::full(snap_idx, snap_term, snap_data))
            {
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
        if let Some((commit_index, data)) = batch.cluster_config {
            records.push(WalRecord::ClusterConfig { commit_index, data });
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
            .mvcc_hot_ram_bytes
            .store(self.node.mvcc.hot_ram_bytes() as i64, Ordering::Relaxed);
        self.node
            .metrics
            .mvcc_cold_disk_bytes
            .store(self.node.mvcc.cold_disk_bytes() as i64, Ordering::Relaxed);
        self.node
            .metrics
            .mvcc_nospace_alarm
            .store(self.node.mvcc.has_nospace_alarm() as u64, Ordering::Relaxed);
        self.node
            .metrics
            .watch_active_watchers
            .store(self.node.watch_hub.active_count(), Ordering::Relaxed);
        self.node
            .metrics
            .watch_unsynced_watchers
            .store(self.node.watch_hub.unsynced_count(), Ordering::Relaxed);
        self.node
            .metrics
            .watch_events_sent_total
            .store(self.node.watch_hub.events_sent_total(), Ordering::Relaxed);
        self.node.metrics.watch_slow_recoveries_total.store(
            self.node.watch_hub.slow_recoveries_total(),
            Ordering::Relaxed,
        );
    }

    fn take_local_snapshot(
        &mut self,
        force_full: bool,
        notify: Option<oneshot::Sender<NodeResult<()>>>,
    ) {
        self.snapshot_in_progress = true;
        let snap_idx = self.applied_index;
        let snap_term = self.core.term_at(snap_idx).unwrap_or(self.core.term());
        let curp_ids = self.core.committed_curp_snapshot_ids();
        let snap_cluster_cfg = self.core.cluster_config().clone();
        let is_full = force_full
            || self.last_full_snap_index == 0
            || self.deltas_since_full >= 16
            || self.node.mvcc.should_take_full_snapshot();
        let base_idx = self.last_full_snap_index;
        let rate = self.node.cfg.snapshot_rate_bytes_per_sec;
        let mvcc = Arc::clone(&self.node.mvcc);
        let store = self.snap_store.clone();
        let wal = self.wal.clone();
        let pacer = Arc::clone(&self.pacer);
        let done_tx = self.snap_done_tx.clone();

        tokio::task::spawn_blocking(move || {
            let captured = if is_full {
                mvcc.snapshot_local_full()
            } else {
                mvcc.snapshot_local_delta()
            };
            let captured = match captured {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(snap_idx, error = %e, "background local snapshot capture failed");
                    if let Some(tx) = notify {
                        let _ = tx.send(Err(NodeError::Mvcc(e)));
                    }
                    let _ = done_tx.send(SnapDoneMsg {
                        snap_idx,
                        is_full,
                        succeeded: false,
                        referenced_segs: rustc_hash::FxHashSet::default(),
                        notify: None,
                    });
                    return;
                }
            };
            let enveloped =
                encode_snapshot_envelope_v2(&curp_ids, Some(&snap_cluster_cfg), &captured.data);
            let snap = if is_full {
                Snapshot::full(snap_idx, snap_term, enveloped)
            } else {
                Snapshot::delta(snap_idx, snap_term, base_idx, enveloped)
            };
            if let Err(e) = store.save_paced(&snap, rate, Some(&pacer)) {
                tracing::warn!(snap_idx, error = %e, "background paced snapshot save failed");
                if let Some(tx) = notify {
                    let _ = tx.send(Err(NodeError::Storage(e)));
                }
                let _ = done_tx.send(SnapDoneMsg {
                    snap_idx,
                    is_full,
                    succeeded: false,
                    referenced_segs: rustc_hash::FxHashSet::default(),
                    notify: None,
                });
                return;
            }
            let _ = wal.purge_before(snap_idx);
            let _ = done_tx.send(SnapDoneMsg {
                snap_idx,
                is_full,
                succeeded: true,
                referenced_segs: captured.referenced_cold_segs,
                notify,
            });
        });
    }
}

/// Encodes optional `ProposeId` and `EntryType` flags into `WalEntry.data`:
/// `[flags: u8 (bit0=has_pid, bit1=conf_change)][optional client_id: 8B, seq_num: 8B][cmd_data...]`
fn encode_wal_entry(e: LogEntry) -> WalEntry {
    let mut buf = bytes::BytesMut::with_capacity(e.data.len() + 17);
    let mut flags = 0u8;
    if e.propose_id.is_some() {
        flags |= 1;
    }
    if e.entry_type == EntryType::ConfChange {
        flags |= 2;
    }
    buf.extend_from_slice(&[flags]);
    if let Some(pid) = e.propose_id {
        buf.extend_from_slice(&pid.client_id.to_le_bytes());
        buf.extend_from_slice(&pid.seq_num.to_le_bytes());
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
            entry_type: EntryType::Normal,
            propose_id: None,
            data: Bytes::new(),
        };
    }
    let flags = e.data[0];
    let has_pid = (flags & 1) != 0;
    let entry_type = if (flags & 2) != 0 {
        EntryType::ConfChange
    } else {
        EntryType::Normal
    };
    if has_pid && e.data.len() >= 17 {
        let client_id = u64::from_le_bytes(e.data[1..9].try_into().unwrap_or([0; 8]));
        let seq_num = u64::from_le_bytes(e.data[9..17].try_into().unwrap_or([0; 8]));
        let payload = e.data.slice(17..);
        LogEntry {
            index: e.index,
            term: e.term,
            entry_type,
            propose_id: Some(ProposeId { client_id, seq_num }),
            data: payload,
        }
    } else {
        let payload = e.data.slice(1..);
        LogEntry {
            index: e.index,
            term: e.term,
            entry_type,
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
