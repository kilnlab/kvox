use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use kvox_consensus::{
    decode_snapshot_envelope_v2, encode_snapshot_envelope_v2, read_snapshot_envelope_v2_header,
    write_snapshot_envelope_v2_header, ChunkInstallAction, Clock, ClusterConfig, ConfChange,
    ConsensusError, CurpFastAck, CurpProposeOutcome, EntryType, HardState, KeySpan,
    LinearizableReadDecision, LogEntry, LogIndex, LogPayloadReader, MemberInfo, NodeId,
    OutboundMessage, PersistBatch, ProposeId, RaftConfig, RaftCore, RaftMessage, Role, SpecEntry,
    SystemClock,
};
use kvox_mvcc::{
    AlarmAction, AlarmType, CommandResult, KeyRange, MvccConfig, MvccError, MvccStore, RangeCmd,
    RangeOutput, StateMachineCommand, StoredKv, TxnCmd, TxnOutput,
};
use kvox_storage::{
    current_rss_bytes, ColdLogConfig, DiskColdLog, GroupCommitWal, IoPacer, Snapshot, SnapshotKind,
    SnapshotStore, WalConfig, WalCurpSpec, WalEntry, WalEntryReader, WalHardState, WalMetrics,
    WalRecord,
};
use parking_lot::RwLock;
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};
use tonic::transport::{Channel, Endpoint};

use crate::config::{AutoCompactionRetention, PeerSpec, ServerConfig};
use crate::lease::LeaseTracker;
use crate::metrics::ServerMetrics;
use crate::peer::PeerTransport;
use crate::resource::{DiskSpaceGuard, InFlightByteLimiter};
use crate::tls::{ReloadableTlsAcceptor, ReloadableTlsConnector};
use crate::watch::WatchHub;

const STREAM_SNAP_CHUNK_BYTES: usize = 128 * 1024;
const INBOUND_CHAN_CAP: usize = 2048;
const PROPOSAL_CHAN_CAP: usize = 4096;
const READ_CHAN_CAP: usize = 4096;
const CURP_CHAN_CAP: usize = 2048;
const CLUSTER_OP_CHAN_CAP: usize = 256;
const DEFRAG_CHAN_CAP: usize = 16;
const PERSIST_CHAN_CAP: usize = 512;

/// Bridges `kvox_storage::WalEntryReader` (positional `pread`) to `kvox_consensus::LogPayloadReader`,
/// stripping the 1B/17B `encode_wal_entry` prefix so `RaftLog` can evict cold persisted payloads.
struct WalLogPayloadReader {
    inner: WalEntryReader,
}

impl LogPayloadReader for WalLogPayloadReader {
    fn read_entry_data(&self, index: LogIndex) -> Option<Bytes> {
        let raw = self.inner.read_entry_data(index)?;
        Some(
            decode_wal_entry(WalEntry {
                index,
                term: 0,
                data: raw,
            })
            .data,
        )
    }
}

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

    #[error("resource exhausted: {0}")]
    ResourceExhausted(String),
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
        tx: mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
    },
}

impl DirectProposalReply {
    fn send(self, term: u64, res: NodeResult<CommandResult>) {
        match self {
            Self::Oneshot(tx) => {
                let _ = tx.send(res);
            }
            Self::Callback { stream_id, tx } => {
                let _ = tx.try_send((stream_id, term, res));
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
    /// Automatic graceful leadership handoff on `SIGTERM`/`SIGINT` before node exit.
    GracefulTransfer {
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
    pub disk_guard: Arc<DiskSpaceGuard>,
    pub inflight_limiter: Arc<InFlightByteLimiter>,
    pub draining: AtomicBool,
    pub cluster_config: RwLock<ClusterConfig>,
    pub peer_tls_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    pub peer_tls_connector: Option<Arc<ReloadableTlsConnector>>,

    proposal_tx: mpsc::Sender<ProposalReq>,
    read_tx: mpsc::Sender<ReadIndexReq>,
    curp_tx: mpsc::Sender<CurpReq>,
    cluster_op_tx: mpsc::Sender<ClusterOpReq>,
    defrag_snap_tx: mpsc::Sender<oneshot::Sender<NodeResult<()>>>,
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
        let watch_hub = Arc::new(WatchHub::with_metrics_and_limit(
            Arc::clone(&metrics),
            cfg.max_watchers_global,
        ));

        let disk_guard = Arc::new(DiskSpaceGuard::init(&cfg.data_dir, cfg.disk_min_free_bytes));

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

        let mvcc_cfg = MvccConfig {
            memory_budget_bytes: cfg.memory_budget_bytes,
            max_range_response_bytes: cfg.max_range_response_bytes,
            ..MvccConfig::default()
        };
        let mvcc = Arc::new(MvccStore::with_cold_backend(cold_log, mvcc_cfg));
        let inflight_limiter = Arc::new(InFlightByteLimiter::new(mvcc.memory_budget_bytes()));
        metrics
            .memory_budget_bytes
            .store(mvcc.memory_budget_bytes() as u64, Ordering::Relaxed);
        metrics
            .disk_min_free_bytes
            .store(disk_guard.min_free_bytes(), Ordering::Relaxed);

        let snap_store = SnapshotStore::open(snap_dir, cfg.wal_sync_mode)?;
        let snap_chain = snap_store.open_latest_chain_streaming()?;

        let (wal, recovery) = GroupCommitWal::open(wal_cfg)?;
        let wal_metrics = wal.metrics();
        let wal_entry_reader = wal.entry_reader();

        // Streaming startup recovery: restore base snapshot directly from file in O(64 KiB) RAM!
        let mut initial_snapshot: Option<(LogIndex, u64, Bytes)> = None;
        let mut last_full_snap_index: LogIndex = 0;
        let mut deltas_since_full: usize = 0;
        if let Some((base_file, delta_files)) = snap_chain {
            let mut br = base_file.open_payload_reader()?;
            let (base_pids, base_cc, prefix) = read_snapshot_envelope_v2_header(&mut br)
                .map_err(|e| NodeError::Storage(kvox_storage::StorageError::Io(e)))?;
            let mut app_reader = Cursor::new(prefix).chain(br);
            mvcc.restore_snapshot_reader(&mut app_reader)?;
            last_full_snap_index = base_file.last_index;
            deltas_since_full = delta_files.len();

            // Keep ONLY compact consensus envelope header (CURP IDs + ClusterConfig, < 4 KiB)
            // for `RaftCore` recovery — NEVER pin the full MVCC snapshot blob in RAM!
            let mut latest_meta = (
                base_file.last_index,
                base_file.last_term,
                encode_snapshot_envelope_v2(&base_pids, base_cc.as_ref(), &Bytes::new()),
            );
            for df in delta_files {
                let mut raw = Vec::with_capacity(df.payload_len as usize);
                df.open_payload_reader()?
                    .read_to_end(&mut raw)
                    .map_err(|e| NodeError::Storage(kvox_storage::StorageError::Io(e)))?;
                let raw_b = Bytes::from(raw);
                let (dpids, dcc, d_app) = decode_snapshot_envelope_v2(&raw_b);
                mvcc.apply_local_delta(&d_app)?;
                latest_meta = (
                    df.last_index,
                    df.last_term,
                    encode_snapshot_envelope_v2(&dpids, dcc.as_ref(), &Bytes::new()),
                );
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
        core.set_log_payload_reader(Arc::new(WalLogPayloadReader {
            inner: wal_entry_reader,
        }));
        // Never retain raw snapshot blob in RAM; portable snapshots are streamed on demand
        // only when a lagging follower/learner requires InstallSnapshot.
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

        let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_CHAN_CAP);
        let transport = {
            let _guard = raft_rt.enter();
            let mut t = PeerTransport::start(
                cfg.node_id,
                cfg.cluster_id,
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

        let (proposal_tx, proposal_rx) = mpsc::channel(PROPOSAL_CHAN_CAP);
        let (read_tx, read_rx) = mpsc::channel(READ_CHAN_CAP);
        let (curp_tx, curp_rx) = mpsc::channel(CURP_CHAN_CAP);
        let (cluster_op_tx, cluster_op_rx) = mpsc::channel(CLUSTER_OP_CHAN_CAP);
        let (defrag_snap_tx, defrag_snap_rx) = mpsc::channel(DEFRAG_CHAN_CAP);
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
            disk_guard: Arc::clone(&disk_guard),
            inflight_limiter,
            draining: AtomicBool::new(false),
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

        // Dedicated FIFO bounded persistence-ack bridge thread (zero per-batch task spawns!).
        let (persist_wait_tx, persist_wait_rx) = crossbeam_channel::bounded::<(
            u64,
            crossbeam_channel::Receiver<kvox_storage::Result<()>>,
        )>(PERSIST_CHAN_CAP);
        let (persist_done_tx, persist_done_rx) = mpsc::channel::<u64>(PERSIST_CHAN_CAP);
        let _ = thread::Builder::new()
            .name("kvox-wal-ack".into())
            .spawn(move || {
                while let Ok((batch_id, ack_rx)) = persist_wait_rx.recv() {
                    match ack_rx.recv() {
                        Ok(Ok(())) => {
                            if persist_done_tx.blocking_send(batch_id).is_err() {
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

        let (snap_done_tx, snap_done_rx) = mpsc::channel::<SnapDoneMsg>(16);
        let (stream_send_done_tx, stream_send_done_rx) = mpsc::channel::<StreamSendDone>(16);
        let (stream_recv_done_tx, stream_recv_done_rx) = mpsc::channel::<StreamRecvDone>(8);

        // Deterministic per-node snapshot stagger so 3 nodes NEVER flush snapshots simultaneously,
        // starting within the first window `(slot + 1) / N` so no node ever exceeds `snapshot_entries`.
        let num_peers = cfg.peers.len().max(1) as u64;
        let stagger_slot = cfg.node_id.saturating_sub(1) % num_peers;
        let next_snapshot_at = if cfg.snapshot_entries > 0 {
            let first = (cfg.snapshot_entries * (stagger_slot + 1)) / num_peers;
            snap_idx + first.max(1)
        } else {
            u64::MAX
        };

        // Background 100ms OS memory RSS & 200ms disk free-space (`statvfs`) self-protection monitor!
        {
            let mon_node = Arc::clone(&node);
            let mut mon_sd = shutdown.clone();
            raft_handle.spawn(async move {
                let mut iv = tokio::time::interval(Duration::from_millis(100));
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut refresh_disk = true;
                loop {
                    tokio::select! {
                        _ = mon_sd.changed() => {
                            if *mon_sd.borrow() {
                                break;
                            }
                        }
                        _ = iv.tick() => {
                            let rss = current_rss_bytes();
                            mon_node.mvcc.update_process_rss(rss);
                            let (disk_low, avail) = if refresh_disk {
                                let (low, av, _total) = mon_node.disk_guard.refresh();
                                mon_node.metrics.disk_avail_bytes.store(av, Ordering::Relaxed);
                                (low, av)
                            } else {
                                (
                                    mon_node.disk_guard.is_low_space(),
                                    mon_node.metrics.disk_avail_bytes.load(Ordering::Relaxed),
                                )
                            };
                            refresh_disk = !refresh_disk;
                            mon_node.metrics.process_rss_bytes.store(rss, Ordering::Relaxed);
                            mon_node.metrics.paged_index_blocks.store(
                                mon_node.mvcc.paged_block_count() as u64,
                                Ordering::Relaxed,
                            );

                            // Proactively flush cold keys to PagedIndex, trim caches, and return
                            // freed allocator arenas to the OS BEFORE deciding on hard redline!
                            let budget = mon_node.mvcc.memory_budget_bytes();
                            if mon_node.mvcc.effective_pressure_bytes() >= budget.saturating_mul(70) / 100 {
                                let mv = Arc::clone(&mon_node.mvcc);
                                let agg = mon_node.mvcc.is_memory_redline();
                                let _ = tokio::task::spawn_blocking(move || {
                                    let _ = mv.relieve_memory_pressure(agg);
                                    kvox_storage::trim_process_allocator();
                                }).await;
                                let post_rss = current_rss_bytes();
                                mon_node.mvcc.update_process_rss(post_rss);
                                mon_node.metrics.process_rss_bytes.store(post_rss, Ordering::Relaxed);
                                mon_node.metrics.paged_index_blocks.store(
                                    mon_node.mvcc.paged_block_count() as u64,
                                    Ordering::Relaxed,
                                );
                            }

                            // Fail-closed proactive NOSPACE activation if disk or RAM hits redline!
                            if mon_node.is_leader()
                                && !mon_node.mvcc.has_nospace_alarm()
                                && (disk_low || mon_node.mvcc.is_memory_redline())
                            {
                                tracing::warn!(
                                    node_id = mon_node.cfg.node_id,
                                    disk_low,
                                    disk_avail_bytes = avail,
                                    disk_min_free = mon_node.disk_guard.min_free_bytes(),
                                    rss_bytes = rss,
                                    mem_budget = budget,
                                    "resource redline reached; activating NOSPACE fail-closed alarm"
                                );
                                let _ = mon_node
                                    .propose(StateMachineCommand::Alarm {
                                        action: AlarmAction::Activate,
                                        member_id: mon_node.cfg.node_id,
                                        alarm: AlarmType::NoSpace,
                                    })
                                    .await;
                            }
                        }
                    }
                }
            });
        }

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
        let driver_rt_handle = raft_handle.clone();
        raft_handle.spawn(async move {
            let mut driver = RaftDriver {
                node: driver_node,
                rt_handle: driver_rt_handle,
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
                stream_send_done_tx,
                stream_recv_done_tx,
                stream_snap_senders: FxHashMap::default(),
                next_stream_snap_id: 1,
                incoming_stream_snap: None,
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
                curp_committed_order: VecDeque::new(),
                auto_compact_history: VecDeque::new(),
                last_auto_compact_rev: 0,
                last_wall_sample: (SystemTime::now(), Instant::now()),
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
                    stream_send_done_rx,
                    stream_recv_done_rx,
                    shutdown,
                )
                .await;
        });

        Ok(node)
    }

    #[inline]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn is_ready(&self) -> bool {
        !self.is_draining() && self.leader_id().is_some()
    }

    /// Automatic graceful shutdown preparation on `SIGTERM`/`SIGINT`:
    /// 1. Marks node as draining (`/readyz` immediately returns `503`).
    /// 2. If currently Leader in a multi-voter cluster, automatically picks the healthiest
    ///    up-to-date voting follower and executes `MoveLeader` (waiting up to
    ///    `graceful_transfer_timeout_ms`, default 2s).
    pub async fn prepare_graceful_shutdown(&self) {
        self.draining.store(true, Ordering::Release);
        self.metrics.is_ready.store(0, Ordering::Release);

        if !self.is_leader() || self.shared.voter_count.load(Ordering::Acquire) <= 1 {
            return;
        }
        tracing::info!(
            node_id = self.cfg.node_id,
            "SIGTERM graceful shutdown: initiating automatic MoveLeader handoff"
        );
        let (tx, rx) = oneshot::channel();
        if self
            .cluster_op_tx
            .try_send(ClusterOpReq::GracefulTransfer { reply: tx })
            .is_ok()
        {
            let timeout = Duration::from_millis(self.cfg.graceful_transfer_timeout_ms.max(200));
            match tokio::time::timeout(timeout, rx).await {
                Ok(Ok(Ok(()))) => {
                    tracing::info!(
                        node_id = self.cfg.node_id,
                        new_leader = ?self.leader_id(),
                        "automatic MoveLeader handoff completed cleanly before exit"
                    );
                }
                Ok(Ok(Err(e))) => {
                    tracing::warn!(node_id = self.cfg.node_id, error = %e, "graceful MoveLeader returned error");
                }
                _ => {
                    tracing::warn!(
                        node_id = self.cfg.node_id,
                        "graceful MoveLeader timed out; proceeding with drain"
                    );
                }
            }
        }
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
        let req_idx = self
            .shared
            .commit_index
            .load(Ordering::Acquire)
            .max(self.shared.max_curp_log_index.load(Ordering::Acquire));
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
            self.shared
                .commit_index
                .load(Ordering::Acquire)
                .max(self.shared.max_curp_log_index.load(Ordering::Acquire))
        } else {
            self.metrics
                .read_index_fallbacks_total
                .fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = oneshot::channel();
            self.read_tx
                .try_send(ReadIndexReq { reply: tx })
                .map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => {
                        NodeError::ResourceExhausted("read queue saturated".into())
                    }
                    mpsc::error::TrySendError::Closed(_) => NodeError::Canceled,
                })?;
            rx.await
                .map_err(|_| NodeError::Canceled)??
                .max(self.shared.max_curp_log_index.load(Ordering::Acquire))
        };

        // Wait for MVCC state machine apply if lagging by microseconds (waking immediately on step-down).
        self.wait_applied_as_leader(required_index, term_before)
            .await?;

        let out = self.mvcc.range(req)?;
        if lease_ok && !single_node {
            std::sync::atomic::fence(Ordering::Acquire);
            let still_valid = self.shared.is_leader.load(Ordering::Acquire)
                && self.shared.term.load(Ordering::Acquire) == term_before
                && self.clock.now_ms() < self.shared.lease_valid_until_ms.load(Ordering::Acquire);
            if !still_valid {
                let (tx, rx) = oneshot::channel();
                self.read_tx
                    .try_send(ReadIndexReq { reply: tx })
                    .map_err(|e| match e {
                        mpsc::error::TrySendError::Full(_) => {
                            NodeError::ResourceExhausted("read queue saturated".into())
                        }
                        mpsc::error::TrySendError::Closed(_) => NodeError::Canceled,
                    })?;
                let ri = rx.await.map_err(|_| NodeError::Canceled)??;
                self.wait_applied_as_leader(ri, self.shared.term.load(Ordering::Acquire))
                    .await?;
                return Ok(self.mvcc.range(req)?);
            }
        }
        Ok(out)
    }

    async fn wait_applied_as_leader(
        &self,
        required_index: LogIndex,
        term_before: u64,
    ) -> NodeResult<()> {
        if self.shared.applied_index.load(Ordering::Acquire) < required_index {
            let mut watch_rx = self.applied_rx.clone();
            let _ = watch_rx
                .wait_for(|&idx| {
                    idx >= required_index
                        || !self.shared.is_leader.load(Ordering::Acquire)
                        || self.shared.term.load(Ordering::Acquire) != term_before
                })
                .await;
            if self.shared.applied_index.load(Ordering::Acquire) < required_index {
                return Err(NodeError::Consensus(ConsensusError::NotLeader {
                    leader_id: self.leader_id(),
                }));
            }
        }
        Ok(())
    }

    /// Executes one paginated page of a streaming `Kv.RangeStream` query (bypassing the
    /// non-streaming `max_range_response_bytes` fuse because callers paginate in small pages).
    pub async fn range_stream_page(
        &self,
        req: &RangeCmd,
        serializable: bool,
    ) -> NodeResult<RangeOutput> {
        if !serializable {
            self.linearizable_barrier().await?;
        }
        Ok(self.mvcc.range_with_byte_limit(req, 0)?)
    }

    /// Executes a read-only `Txn` via the 0-RTT LeaseRead / Batched ReadIndex linearizable
    /// path without proposing to Raft or incurring a WAL `F_FULLFSYNC`.
    pub async fn eval_readonly_txn(&self, txn: &TxnCmd) -> NodeResult<TxnOutput> {
        if !self.is_leader() {
            return Err(NodeError::Consensus(ConsensusError::NotLeader {
                leader_id: self.leader_id(),
            }));
        }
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
            self.shared
                .commit_index
                .load(Ordering::Acquire)
                .max(self.shared.max_curp_log_index.load(Ordering::Acquire))
        } else {
            self.metrics
                .read_index_fallbacks_total
                .fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = oneshot::channel();
            self.read_tx
                .try_send(ReadIndexReq { reply: tx })
                .map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => {
                        NodeError::ResourceExhausted("read queue saturated".into())
                    }
                    mpsc::error::TrySendError::Closed(_) => NodeError::Canceled,
                })?;
            rx.await
                .map_err(|_| NodeError::Canceled)??
                .max(self.shared.max_curp_log_index.load(Ordering::Acquire))
        };

        self.wait_applied_as_leader(required_index, term_before)
            .await?;

        Ok(self.mvcc.eval_readonly_txn(txn)?)
    }

    /// Lock-free fast check used on the direct HTTP/2 write path: returns `false` if NOSPACE
    /// alarm is active, disk free space is below safe watermark, memory hit hard redline,
    /// or backend usage would exceed `--quota-backend-bytes`.
    #[inline]
    pub fn write_quota_fast_ok(&self, estimated_cost: usize) -> bool {
        if self.mvcc.has_nospace_alarm()
            || self.disk_guard.is_low_space()
            || self.mvcc.is_memory_redline()
        {
            return false;
        }
        if let Some(quota) = self.cfg.effective_quota_bytes() {
            if self.mvcc.approx_db_size() + estimated_cost as i64 >= quota {
                return false;
            }
        }
        true
    }

    /// Enforces `--quota-backend-bytes`, real disk free-space watermark (`statvfs`),
    /// adaptive memory hard redline (85% budget), and `NOSPACE` alarm semantics.
    /// When any resource ceiling is hit, activates the replicated `NOSPACE` alarm (allowing
    /// `Range`/`Delete`/`Compact`/`Defragment` for self-healing) and returns `NoSpace`.
    pub async fn enforce_write_quota(&self, estimated_cost: usize) -> NodeResult<()> {
        if self.mvcc.has_nospace_alarm() {
            return Err(NodeError::Mvcc(MvccError::NoSpace));
        }
        let quota_hit = self
            .cfg
            .effective_quota_bytes()
            .is_some_and(|quota| self.mvcc.approx_db_size() + estimated_cost as i64 >= quota);
        let disk_hit = self.disk_guard.is_low_space();
        let mem_hit = self.mvcc.is_memory_redline();
        if quota_hit || disk_hit || mem_hit {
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
        Ok(())
    }

    /// Runs crash-atomic online backend defragmentation:
    /// 1. Releases emergency disk reserve ballast so full-disk self-healing never deadlocks.
    /// 2. Rewrites live cold records into fresh synced segments (old segments kept intact).
    /// 3. Atomically commits a fresh post-defrag local V3 full snapshot pointing ONLY to new segments.
    /// 4. Immediately reclaims obsolete cold segments, trims caches, refreshes RSS & disk space.
    /// 5. Auto-disarms `NOSPACE` when quota, disk watermark, AND memory redline all recover.
    pub async fn defragment(&self) -> NodeResult<i64> {
        self.disk_guard.release_reserve_for_defrag();

        let mvcc = Arc::clone(&self.mvcc);
        let rewrite_res = tokio::task::spawn_blocking(move || mvcc.defragment_rewrite())
            .await
            .map_err(|_| NodeError::Canceled)?;
        if let Err(e) = rewrite_res {
            self.disk_guard.finish_defrag();
            return Err(NodeError::Mvcc(e));
        }

        // Commit a fresh full local V3 snapshot atomically BEFORE old segments are deleted!
        let (tx, rx) = oneshot::channel();
        if self.defrag_snap_tx.send(tx).await.is_ok() {
            let _ = rx.await;
        }
        // Ensure GC, aggressive memory relief, and OS allocator trimming run even if applied_index == 0.
        let mvcc2 = Arc::clone(&self.mvcc);
        let _ = tokio::task::spawn_blocking(move || {
            let _ = mvcc2.gc_cold_segments();
            let _ = mvcc2.relieve_memory_pressure(true);
            kvox_storage::trim_process_allocator();
        })
        .await;

        self.disk_guard.finish_defrag();
        let rss = current_rss_bytes();
        self.mvcc.update_process_rss(rss);
        self.metrics.process_rss_bytes.store(rss, Ordering::Relaxed);
        self.metrics
            .paged_index_blocks
            .store(self.mvcc.paged_block_count() as u64, Ordering::Relaxed);
        let new_size = self.mvcc.approx_db_size();

        // Auto-disarm NOSPACE alarm if defragmentation recovered quota, disk space, and RAM!
        if self.mvcc.has_nospace_alarm() {
            let below_quota = self
                .cfg
                .effective_quota_bytes()
                .is_none_or(|q| new_size < q);
            let disk_ok = !self.disk_guard.is_low_space();
            let mem_ok = self.mvcc.is_memory_redline_recovered();
            if below_quota && disk_ok && mem_ok {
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
    /// Returns `Err` if this node is not leader or the bounded proposal queue is full.
    #[inline]
    pub fn try_propose_direct(
        &self,
        cmd: StateMachineCommand,
        stream_id: u32,
        tx: mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
    ) -> Result<(), StateMachineCommand> {
        if !self.is_leader() || self.is_draining() {
            return Err(cmd);
        }
        let req = ProposalReq {
            cmd,
            propose_id: None,
            reply: DirectProposalReply::Callback { stream_id, tx },
        };
        match self.proposal_tx.try_send(req) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(r)) | Err(mpsc::error::TrySendError::Closed(r)) => {
                Err(r.cmd)
            }
        }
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
            .try_send(ProposalReq {
                cmd,
                propose_id: None,
                reply: DirectProposalReply::Oneshot(tx),
            })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => {
                    NodeError::ResourceExhausted("raft proposal queue saturated".into())
                }
                mpsc::error::TrySendError::Closed(_) => NodeError::Canceled,
            })?;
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
            .try_send(CurpReq::Propose {
                id,
                cmd,
                spans,
                reply: tx,
            })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => {
                    NodeError::ResourceExhausted("curp proposal queue saturated".into())
                }
                mpsc::error::TrySendError::Closed(_) => NodeError::Canceled,
            })?;
        rx.await.map_err(|_| NodeError::Canceled)?
    }

    /// Ensures a linearizable read barrier on the leader (used by `Cluster.MemberList` & `RangeStream`).
    pub async fn linearizable_barrier(&self) -> NodeResult<()> {
        if !self.is_leader() {
            return Err(NodeError::Consensus(ConsensusError::NotLeader {
                leader_id: self.leader_id(),
            }));
        }
        let term_before = self.shared.term.load(Ordering::Acquire);
        let now_ms = self.clock.now_ms();
        let valid_until = self.shared.lease_valid_until_ms.load(Ordering::Acquire);
        let single_node = self.shared.voter_count.load(Ordering::Acquire) == 1;
        let lease_ok = self.shared.lease_read_enabled
            && self.shared.is_leader.load(Ordering::Acquire)
            && (single_node || now_ms < valid_until);
        let required_index = if lease_ok {
            self.shared
                .commit_index
                .load(Ordering::Acquire)
                .max(self.shared.max_curp_log_index.load(Ordering::Acquire))
        } else {
            let (tx, rx) = oneshot::channel();
            self.read_tx
                .try_send(ReadIndexReq { reply: tx })
                .map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => {
                        NodeError::ResourceExhausted("read queue saturated".into())
                    }
                    mpsc::error::TrySendError::Closed(_) => NodeError::Canceled,
                })?;
            rx.await
                .map_err(|_| NodeError::Canceled)??
                .max(self.shared.max_curp_log_index.load(Ordering::Acquire))
        };
        self.wait_applied_as_leader(required_index, term_before)
            .await?;
        Ok(())
    }

    pub async fn member_add(
        &self,
        peer_urls: Vec<String>,
        is_learner: bool,
    ) -> NodeResult<(MemberInfo, Vec<MemberInfo>)> {
        let (tx, rx) = oneshot::channel();
        self.cluster_op_tx
            .try_send(ClusterOpReq::MemberAdd {
                peer_urls,
                is_learner,
                reply: tx,
            })
            .map_err(|_| NodeError::ResourceExhausted("cluster op queue full".into()))?;
        rx.await.map_err(|_| NodeError::Canceled)?
    }

    pub async fn member_remove(&self, id: NodeId) -> NodeResult<Vec<MemberInfo>> {
        let (tx, rx) = oneshot::channel();
        self.cluster_op_tx
            .try_send(ClusterOpReq::MemberRemove { id, reply: tx })
            .map_err(|_| NodeError::ResourceExhausted("cluster op queue full".into()))?;
        rx.await.map_err(|_| NodeError::Canceled)?
    }

    pub async fn member_promote(&self, id: NodeId) -> NodeResult<Vec<MemberInfo>> {
        let (tx, rx) = oneshot::channel();
        self.cluster_op_tx
            .try_send(ClusterOpReq::MemberPromote { id, reply: tx })
            .map_err(|_| NodeError::ResourceExhausted("cluster op queue full".into()))?;
        rx.await.map_err(|_| NodeError::Canceled)?
    }

    pub async fn member_update(
        &self,
        id: NodeId,
        peer_urls: Vec<String>,
    ) -> NodeResult<Vec<MemberInfo>> {
        let (tx, rx) = oneshot::channel();
        self.cluster_op_tx
            .try_send(ClusterOpReq::MemberUpdate {
                id,
                peer_urls,
                reply: tx,
            })
            .map_err(|_| NodeError::ResourceExhausted("cluster op queue full".into()))?;
        rx.await.map_err(|_| NodeError::Canceled)?
    }

    pub async fn move_leader(&self, target_id: NodeId) -> NodeResult<()> {
        let (tx, rx) = oneshot::channel();
        self.cluster_op_tx
            .try_send(ClusterOpReq::MoveLeader {
                target_id,
                reply: tx,
            })
            .map_err(|_| NodeError::ResourceExhausted("cluster op queue full".into()))?;
        rx.await.map_err(|_| NodeError::Canceled)?
    }

    /// Waits for a CURP proposal to commit & apply via Raft slow path (`after_sync`).
    pub async fn curp_wait_synced(&self, id: ProposeId) -> NodeResult<(u64, CommandResult)> {
        let (tx, rx) = oneshot::channel();
        self.curp_tx
            .try_send(CurpReq::WaitSynced { id, reply: tx })
            .map_err(|_| NodeError::ResourceExhausted("curp queue full".into()))?;
        rx.await.map_err(|_| NodeError::Canceled)?
    }
}

type CurpSyncWaiter = oneshot::Sender<NodeResult<(u64, CommandResult)>>;

struct SnapDoneMsg {
    snap_idx: LogIndex,
    is_full: bool,
    succeeded: bool,
    referenced_segs: FxHashSet<u32>,
    notify: Option<oneshot::Sender<NodeResult<()>>>,
}

struct StreamChunkAck {
    term: u64,
    accepted: bool,
    next_offset: u64,
    done: bool,
    match_index: LogIndex,
    echo_send_ms: u64,
}

struct StreamSendDone {
    peer_id: NodeId,
    snapshot_id: u64,
    term: u64,
    success: bool,
    match_index: LogIndex,
    echo_send_ms: u64,
}

struct IncomingStreamSnap {
    snapshot_id: u64,
    leader_id: NodeId,
    term: u64,
    last_included_index: LogIndex,
    last_included_term: u64,
    send_ms: u64,
    expected_offset: u64,
    path: PathBuf,
    file: Option<File>,
}

impl Drop for IncomingStreamSnap {
    fn drop(&mut self) {
        self.file.take();
        let _ = fs::remove_file(&self.path);
    }
}

struct StreamRecvDone {
    term: u64,
    leader_id: NodeId,
    snapshot_id: u64,
    last_included_index: LogIndex,
    last_included_term: u64,
    snap_pids: Vec<ProposeId>,
    snap_cc: Option<ClusterConfig>,
    referenced_segs: FxHashSet<u32>,
    send_ms: u64,
    succeeded: bool,
}

struct RaftDriver {
    node: Arc<KvoxNode>,
    rt_handle: tokio::runtime::Handle,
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
    snap_done_tx: mpsc::Sender<SnapDoneMsg>,
    stream_send_done_tx: mpsc::Sender<StreamSendDone>,
    stream_recv_done_tx: mpsc::Sender<StreamRecvDone>,
    stream_snap_senders: FxHashMap<u64, mpsc::Sender<StreamChunkAck>>,
    next_stream_snap_id: u64,
    incoming_stream_snap: Option<IncomingStreamSnap>,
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
    curp_committed_order: VecDeque<ProposeId>,
    /// Periodic auto-compaction `(timestamp, revision)` history samples (Leader only).
    auto_compact_history: VecDeque<(Instant, i64)>,
    last_auto_compact_rev: i64,
    /// Wall-clock vs monotonic-clock pair for zero-config OS clock-jump detection.
    last_wall_sample: (SystemTime, Instant),
    was_leader: bool,
}

impl RaftDriver {
    #[allow(clippy::too_many_arguments)]
    async fn run(
        &mut self,
        mut proposal_rx: mpsc::Receiver<ProposalReq>,
        mut read_rx: mpsc::Receiver<ReadIndexReq>,
        mut curp_rx: mpsc::Receiver<CurpReq>,
        mut cluster_op_rx: mpsc::Receiver<ClusterOpReq>,
        mut inbound_rx: mpsc::Receiver<RaftMessage>,
        mut persist_done_rx: mpsc::Receiver<u64>,
        mut snap_done_rx: mpsc::Receiver<SnapDoneMsg>,
        mut defrag_snap_rx: mpsc::Receiver<oneshot::Sender<NodeResult<()>>>,
        mut stream_send_done_rx: mpsc::Receiver<StreamSendDone>,
        mut stream_recv_done_rx: mpsc::Receiver<StreamRecvDone>,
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
                    self.handle_inbound_msg(msg, now);
                    for _ in 0..256 {
                        match inbound_rx.try_recv() {
                            Ok(m) => self.handle_inbound_msg(m, now),
                            Err(_) => break,
                        }
                    }
                    self.process_ready(now);
                }

                Some(sdone) = stream_send_done_rx.recv() => {
                    self.stream_snap_senders.remove(&sdone.snapshot_id);
                    let now = self.node.clock.now_ms();
                    self.core.handle_streamed_snapshot_complete(
                        sdone.peer_id,
                        sdone.term,
                        sdone.success,
                        sdone.match_index,
                        sdone.echo_send_ms,
                        now,
                    );
                    self.process_ready(now);
                }

                Some(rdone) = stream_recv_done_rx.recv() => {
                    let now = self.node.clock.now_ms();
                    if rdone.succeeded {
                        self.node.mvcc.set_pinned_snapshot_segs(rdone.referenced_segs);
                        self.node
                            .lease_tracker
                            .reset_all_from_store(&self.node.mvcc.list_leases());
                        self.applied_index = rdone.last_included_index;
                        self.last_snapshot_index = rdone.last_included_index;
                        self.last_full_snap_index = rdone.last_included_index;
                        self.deltas_since_full = 0;
                        let _ = self.applied_tx.send(rdone.last_included_index);
                        let _ = self.wal.purge_before(rdone.last_included_index);
                        self.core.complete_streamed_snapshot_install(
                            rdone.term,
                            rdone.leader_id,
                            rdone.snapshot_id,
                            rdone.last_included_index,
                            rdone.last_included_term,
                            rdone.snap_pids,
                            rdone.snap_cc,
                            rdone.send_ms,
                            now,
                        );
                    } else {
                        self.transport.send(OutboundMessage {
                            to: rdone.leader_id,
                            msg: RaftMessage::InstallSnapshotChunkResp {
                                term: self.core.term(),
                                from: self.node.cfg.node_id,
                                snapshot_id: rdone.snapshot_id,
                                accepted: false,
                                next_offset: 0,
                                done: true,
                                match_index: 0,
                                echo_send_ms: rdone.send_ms,
                            },
                        });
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
                        if self.node.mvcc.is_soft_memory_pressure() {
                            kvox_storage::trim_process_allocator();
                        }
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
                    self.check_wall_clock_health(now);
                    self.core.tick(now);

                    lease_tick_counter += 1;
                    if lease_tick_counter % 20 == 0 && self.core.is_leader() {
                        self.check_expired_leases(now);
                    }
                    // Server-side auto-compaction check (every 100ms for responsive tests & low overhead).
                    if lease_tick_counter % 10 == 0 && self.core.is_leader() {
                        self.maybe_run_auto_compaction(now);
                    }
                    // Evict cold persisted+applied RaftLog payloads to WAL pread if log RAM grows large.
                    if lease_tick_counter % 25 == 0 {
                        let max_hot_log = (self.node.cfg.snapshot_bytes as usize / 2)
                            .clamp(4 * 1024 * 1024, 32 * 1024 * 1024);
                        self.core.evict_cold_log_payloads(self.applied_index, max_hot_log);
                    }
                    // Periodically announce our human-readable name & client URL to the leader
                    // when joining as a new learner/member or booting from `--initial-cluster`.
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

    /// Detects OS Wall-Clock jumps relative to monotonic clock and immediately degrades
    /// `LeaseRead` to Batched `ReadIndex` until clocks stabilize.
    fn check_wall_clock_health(&mut self, now_ms: u64) {
        let cur_wall = SystemTime::now();
        let cur_mono = Instant::now();
        let (prev_wall, prev_mono) = self.last_wall_sample;
        let mono_ms = cur_mono.saturating_duration_since(prev_mono).as_millis() as i64;
        let wall_ms = match cur_wall.duration_since(prev_wall) {
            Ok(d) => d.as_millis() as i64,
            Err(e) => -(e.duration().as_millis() as i64),
        };
        self.last_wall_sample = (cur_wall, cur_mono);
        // Flag wall-clock jump backwards > 50ms OR skew vs monotonic > 150ms in a single 10ms tick.
        if wall_ms < -50 || (wall_ms - mono_ms).abs() > 150 {
            tracing::warn!(
                wall_ms,
                mono_ms,
                "wall clock jump detected; degrading LeaseRead to Batched ReadIndex"
            );
            self.core.report_clock_anomaly(now_ms);
        }
    }

    /// Leader-driven server-side MVCC auto-compaction (`periodic` or `revision` mode).
    fn maybe_run_auto_compaction(&mut self, now_ms: u64) {
        let Some(retention) = self.node.cfg.auto_compaction else {
            return;
        };
        let cur_rev = self.node.mvcc.current_revision();
        let comp_rev = self.node.mvcc.compacted_revision();
        let target_rev: Option<i64> = match retention {
            AutoCompactionRetention::Revision(keep) => {
                let target = cur_rev - keep;
                if target > comp_rev && target > self.last_auto_compact_rev {
                    Some(target)
                } else {
                    None
                }
            }
            AutoCompactionRetention::Periodic(dur) => {
                let now = Instant::now();
                let sample_interval =
                    (dur / 10).clamp(Duration::from_millis(100), Duration::from_secs(5));
                let should_push = self
                    .auto_compact_history
                    .back()
                    .is_none_or(|(t, _)| now.saturating_duration_since(*t) >= sample_interval);
                if should_push {
                    self.auto_compact_history.push_back((now, cur_rev));
                    while self.auto_compact_history.len() > 2048 {
                        self.auto_compact_history.pop_front();
                    }
                }
                let mut candidate: Option<i64> = None;
                while let Some(&(ts, rev)) = self.auto_compact_history.front() {
                    if now.saturating_duration_since(ts) >= dur {
                        candidate = Some(rev);
                        self.auto_compact_history.pop_front();
                    } else {
                        break;
                    }
                }
                candidate
                    .filter(|&t| t > comp_rev && t > self.last_auto_compact_rev && t <= cur_rev)
            }
        };

        if let Some(target) = target_rev {
            let cmd = StateMachineCommand::Compact { revision: target };
            if self
                .core
                .propose_batch(vec![(None, cmd.encode())], now_ms)
                .is_ok()
            {
                self.last_auto_compact_rev = target;
                self.node
                    .metrics
                    .auto_compactions_total
                    .fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    target_rev = target,
                    cur_rev,
                    "auto-compaction proposed Compact via Raft"
                );
            }
        }
    }

    fn handle_inbound_msg(&mut self, msg: RaftMessage, now_ms: u64) {
        match msg {
            RaftMessage::InstallSnapshotChunkReq {
                term,
                leader_id,
                snapshot_id,
                last_included_index,
                last_included_term,
                offset,
                data,
                done,
                send_ms,
            } => {
                self.handle_incoming_snapshot_chunk(
                    term,
                    leader_id,
                    snapshot_id,
                    last_included_index,
                    last_included_term,
                    offset,
                    data,
                    done,
                    send_ms,
                    now_ms,
                );
            }
            RaftMessage::InstallSnapshotChunkResp {
                term,
                from,
                snapshot_id,
                accepted,
                next_offset,
                done,
                match_index,
                echo_send_ms,
            } => {
                if let Some(tx) = self.stream_snap_senders.get(&snapshot_id) {
                    let _ = tx.try_send(StreamChunkAck {
                        term,
                        accepted,
                        next_offset,
                        done,
                        match_index,
                        echo_send_ms,
                    });
                } else if done {
                    self.core.handle_streamed_snapshot_complete(
                        from,
                        term,
                        accepted,
                        match_index,
                        echo_send_ms,
                        now_ms,
                    );
                }
            }
            other => self.core.step(other, now_ms),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_incoming_snapshot_chunk(
        &mut self,
        term: u64,
        leader_id: NodeId,
        snapshot_id: u64,
        last_included_index: LogIndex,
        last_included_term: u64,
        offset: u64,
        data: Bytes,
        done: bool,
        send_ms: u64,
        now_ms: u64,
    ) {
        let self_id = self.node.cfg.node_id;
        match self
            .core
            .validate_snapshot_chunk_term(term, leader_id, last_included_index, now_ms)
        {
            ChunkInstallAction::RejectStaleTerm(cur_term) => {
                self.transport.send(OutboundMessage {
                    to: leader_id,
                    msg: RaftMessage::InstallSnapshotChunkResp {
                        term: cur_term,
                        from: self_id,
                        snapshot_id,
                        accepted: false,
                        next_offset: 0,
                        done: true,
                        match_index: 0,
                        echo_send_ms: send_ms,
                    },
                });
                return;
            }
            ChunkInstallAction::AlreadyCommitted(cidx) => {
                self.transport.send(OutboundMessage {
                    to: leader_id,
                    msg: RaftMessage::InstallSnapshotChunkResp {
                        term: self.core.term(),
                        from: self_id,
                        snapshot_id,
                        accepted: true,
                        next_offset: 0,
                        done: true,
                        match_index: cidx,
                        echo_send_ms: send_ms,
                    },
                });
                return;
            }
            ChunkInstallAction::Accept => {}
        }

        let need_new = match &self.incoming_stream_snap {
            Some(cur) => cur.snapshot_id != snapshot_id || offset == 0,
            None => true,
        };
        if need_new {
            if offset != 0 {
                self.transport.send(OutboundMessage {
                    to: leader_id,
                    msg: RaftMessage::InstallSnapshotChunkResp {
                        term: self.core.term(),
                        from: self_id,
                        snapshot_id,
                        accepted: false,
                        next_offset: 0,
                        done: false,
                        match_index: 0,
                        echo_send_ms: send_ms,
                    },
                });
                return;
            }
            // Drop any previous partial staging file before creating the new one.
            self.incoming_stream_snap = None;
            let snap_dir = self.node.cfg.data_dir.join("snap");
            let _ = fs::create_dir_all(&snap_dir);
            let path = snap_dir.join(format!(".recv-{snapshot_id}.tmp"));
            let file = match OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&path)
            {
                Ok(f) => f,
                Err(e) => {
                    tracing::error!(snapshot_id, error = %e, "failed to create streaming snapshot staging file");
                    self.transport.send(OutboundMessage {
                        to: leader_id,
                        msg: RaftMessage::InstallSnapshotChunkResp {
                            term: self.core.term(),
                            from: self_id,
                            snapshot_id,
                            accepted: false,
                            next_offset: 0,
                            done: true,
                            match_index: 0,
                            echo_send_ms: send_ms,
                        },
                    });
                    return;
                }
            };
            self.incoming_stream_snap = Some(IncomingStreamSnap {
                snapshot_id,
                leader_id,
                term,
                last_included_index,
                last_included_term,
                send_ms,
                expected_offset: 0,
                path,
                file: Some(file),
            });
        }

        let Some(state) = self.incoming_stream_snap.as_mut() else {
            return;
        };
        if offset != state.expected_offset {
            self.transport.send(OutboundMessage {
                to: leader_id,
                msg: RaftMessage::InstallSnapshotChunkResp {
                    term: self.core.term(),
                    from: self_id,
                    snapshot_id,
                    accepted: false,
                    next_offset: state.expected_offset,
                    done: false,
                    match_index: 0,
                    echo_send_ms: send_ms,
                },
            });
            return;
        }
        if let Some(ref mut f) = state.file {
            if let Err(e) = f.write_all(&data) {
                tracing::error!(snapshot_id, error = %e, "failed writing streaming snapshot chunk");
                self.incoming_stream_snap = None;
                self.transport.send(OutboundMessage {
                    to: leader_id,
                    msg: RaftMessage::InstallSnapshotChunkResp {
                        term: self.core.term(),
                        from: self_id,
                        snapshot_id,
                        accepted: false,
                        next_offset: 0,
                        done: true,
                        match_index: 0,
                        echo_send_ms: send_ms,
                    },
                });
                return;
            }
        }
        state.expected_offset = state.expected_offset.saturating_add(data.len() as u64);
        let next_off = state.expected_offset;

        if !done {
            self.transport.send(OutboundMessage {
                to: leader_id,
                msg: RaftMessage::InstallSnapshotChunkResp {
                    term: self.core.term(),
                    from: self_id,
                    snapshot_id,
                    accepted: true,
                    next_offset: next_off,
                    done: false,
                    match_index: 0,
                    echo_send_ms: send_ms,
                },
            });
            return;
        }

        // Final chunk arrived: close writer and stream-restore in blocking pool (O(64 KiB) RAM)!
        let Some(mut finished) = self.incoming_stream_snap.take() else {
            return;
        };
        if let Some(mut f) = finished.file.take() {
            let _ = f.flush();
        }
        let path = finished.path.clone();
        // Prevent Drop from deleting `path` before blocking task reads it; task will unlink it.
        finished.path = PathBuf::new();
        let mvcc = Arc::clone(&self.node.mvcc);
        let snap_store = self.snap_store.clone();
        let pacer = Arc::clone(&self.pacer);
        let rate = self.node.cfg.snapshot_rate_bytes_per_sec;
        let done_tx = self.stream_recv_done_tx.clone();
        let f_term = finished.term;
        let f_leader = finished.leader_id;
        let f_snap_id = finished.snapshot_id;
        let f_idx = finished.last_included_index;
        let f_sterm = finished.last_included_term;
        let f_send_ms = finished.send_ms;

        tokio::task::spawn_blocking(move || {
            let res: std::io::Result<(Vec<ProposeId>, Option<ClusterConfig>, FxHashSet<u32>)> =
                (|| {
                    let f = File::open(&path)?;
                    let mut br = BufReader::with_capacity(64 * 1024, f);
                    let (snap_pids, snap_cc, prefix) = read_snapshot_envelope_v2_header(&mut br)?;
                    let mut app_reader = Cursor::new(prefix).chain(br);
                    mvcc.restore_snapshot_reader(&mut app_reader)
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                    let (_path, segs) = snap_store
                        .save_streaming_paced(
                            SnapshotKind::Full,
                            0,
                            f_idx,
                            f_sterm,
                            rate,
                            Some(&pacer),
                            |w| {
                                write_snapshot_envelope_v2_header(&snap_pids, snap_cc.as_ref(), w)
                                    .map_err(kvox_storage::StorageError::Io)?;
                                let (_rev, ref_segs) = mvcc.stream_local_full(w).map_err(|e| {
                                    kvox_storage::StorageError::Io(std::io::Error::other(
                                        e.to_string(),
                                    ))
                                })?;
                                Ok(ref_segs)
                            },
                        )
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                    Ok((snap_pids, snap_cc, segs))
                })();
            let _ = fs::remove_file(&path);
            match res {
                Ok((snap_pids, snap_cc, referenced_segs)) => {
                    let _ = done_tx.blocking_send(StreamRecvDone {
                        term: f_term,
                        leader_id: f_leader,
                        snapshot_id: f_snap_id,
                        last_included_index: f_idx,
                        last_included_term: f_sterm,
                        snap_pids,
                        snap_cc,
                        referenced_segs,
                        send_ms: f_send_ms,
                        succeeded: true,
                    });
                }
                Err(e) => {
                    tracing::error!(f_idx, error = %e, "streaming InstallSnapshot restore failed");
                    let _ = done_tx.blocking_send(StreamRecvDone {
                        term: f_term,
                        leader_id: f_leader,
                        snapshot_id: f_snap_id,
                        last_included_index: f_idx,
                        last_included_term: f_sterm,
                        snap_pids: Vec::new(),
                        snap_cc: None,
                        referenced_segs: FxHashSet::default(),
                        send_ms: f_send_ms,
                        succeeded: false,
                    });
                }
            }
        });
    }

    fn stage_and_maybe_flush(
        &mut self,
        first: ProposalReq,
        rx: &mut mpsc::Receiver<ProposalReq>,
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
            ClusterOpReq::GracefulTransfer { reply } => {
                if !self.core.is_leader() || self.core.cluster_config().voter_count() <= 1 {
                    let _ = reply.send(Ok(()));
                    return;
                }
                let Some(target_id) = self.core.best_transfer_target(now_ms) else {
                    let _ = reply.send(Err(NodeError::NoLeader));
                    return;
                };
                match self.core.transfer_leadership(target_id, now_ms) {
                    Ok(()) => {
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
        // Stream portable snapshots lazily ONLY to lagging followers/learners behind our
        // compacted Raft log (using true O(128 KiB) chunked streaming for v0.6.0+ peers,
        // or single-frame fallback for legacy v0.5.0 peers).
        let lagging_peers = self.core.peers_needing_snapshot();
        if !lagging_peers.is_empty() {
            let mut need_legacy = false;
            for peer in lagging_peers {
                if self.transport.peer_supports_stream_snapshot(peer) {
                    if let Some(peer_q) = self.transport.peer_queue(peer) {
                        self.spawn_streaming_snapshot_sender(peer, peer_q, now_ms);
                        continue;
                    }
                }
                need_legacy = true;
            }
            if need_legacy {
                let snap_idx = self.applied_index;
                let snap_term = self.core.term_at(snap_idx).unwrap_or(self.core.term());
                let curp_ids = self.core.collect_curp_ids_for_snapshot(snap_idx, snap_term);
                let portable_app = self.node.mvcc.snapshot_bytes();
                let enveloped = encode_snapshot_envelope_v2(
                    &curp_ids,
                    Some(self.core.cluster_config()),
                    &portable_app,
                );
                self.core.set_snapshot_blob(snap_idx, snap_term, enveloped);
                self.core.send_pending_snapshots(now_ms);
            }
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

        // 8. Immediate cold RaftLog payload eviction to WAL pread whenever in-memory log bytes
        // exceed half the byte-snapshot threshold (eliminating 250ms burst accumulation!).
        if self.node.cfg.snapshot_bytes > 0 {
            let max_hot_log = (self.node.cfg.snapshot_bytes as usize / 2)
                .clamp(4 * 1024 * 1024, 32 * 1024 * 1024);
            if self.core.log_in_memory_bytes() > max_hot_log {
                let freed = self
                    .core
                    .evict_cold_log_payloads(self.applied_index, max_hot_log);
                if freed > 0 && self.node.mvcc.is_soft_memory_pressure() {
                    kvox_storage::trim_process_allocator();
                }
            }
        }

        // 9. Dual-threshold staggered non-blocking background snapshot & WAL reclamation:
        // triggers on EITHER `entries >= snapshot_entries` OR `raft_log_bytes >= snapshot_bytes`
        // (eliminating large-value RaftLog OOM!).
        let hit_entry_thresh =
            self.node.cfg.snapshot_entries > 0 && self.applied_index >= self.next_snapshot_at;
        let hit_byte_thresh = self.node.cfg.snapshot_bytes > 0
            && self.core.log_total_bytes() as u64 >= self.node.cfg.snapshot_bytes;
        if !self.snapshot_in_progress
            && self.applied_index > self.last_snapshot_index
            && (hit_entry_thresh || hit_byte_thresh)
        {
            self.take_local_snapshot(false, None);
        }
    }

    fn spawn_streaming_snapshot_sender(
        &mut self,
        peer_id: NodeId,
        peer_queue: Arc<crate::peer::PeerOutQueue>,
        send_ms: u64,
    ) {
        self.core.mark_snapshot_inflight(peer_id, true);
        let snapshot_id = self.next_stream_snap_id;
        self.next_stream_snap_id = self.next_stream_snap_id.wrapping_add(1).max(1);
        let (ack_tx, mut ack_rx) = mpsc::channel::<StreamChunkAck>(16);
        self.stream_snap_senders.insert(snapshot_id, ack_tx);

        let term = self.core.term();
        let leader_id = self.node.cfg.node_id;
        let snap_idx = self.applied_index;
        let snap_term = self.core.term_at(snap_idx).unwrap_or(term);
        let curp_ids = self.core.collect_curp_ids_for_snapshot(snap_idx, snap_term);
        let cc = self.core.cluster_config().clone();
        let mvcc = Arc::clone(&self.node.mvcc);
        // Pin exact MVCC point-in-time SYNCHRONOUSLY at `snap_idx` BEFORE subsequent entries apply!
        let pit = mvcc.begin_snapshot(false, false);
        let snap_dir = self.node.cfg.data_dir.join("snap");
        let done_tx = self.stream_send_done_tx.clone();

        self.rt_handle.spawn(async move {
            let tmp_path = snap_dir.join(format!(".send-{peer_id}-{snapshot_id}.tmp"));
            let path_for_write = tmp_path.clone();

            // 1. Stream RCS2 header + pinned MVCS portable payload into staging file (O(64 KiB) RAM).
            let write_res: std::io::Result<u64> = tokio::task::spawn_blocking(move || {
                let _ = fs::create_dir_all(&snap_dir);
                let mut f = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&path_for_write)?;
                {
                    let mut bw = BufWriter::with_capacity(64 * 1024, &mut f);
                    write_snapshot_envelope_v2_header(&curp_ids, Some(&cc), &mut bw)?;
                    mvcc.stream_portable_snapshot_pinned(pit, &mut bw)
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                    bw.flush()?;
                }
                f.seek(SeekFrom::End(0))
            })
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())));

            let total_len = match write_res {
                Ok(n) => n,
                Err(e) => {
                    tracing::warn!(peer_id, snapshot_id, error = %e, "failed staging streaming snapshot");
                    let _ = fs::remove_file(&tmp_path);
                    let _ = done_tx
                        .send(StreamSendDone {
                            peer_id,
                            snapshot_id,
                            term,
                            success: false,
                            match_index: 0,
                            echo_send_ms: send_ms,
                        })
                        .await;
                    return;
                }
            };

            // 2. Stream 128 KiB chunks with stop-and-wait flow control over bounded peer queue!
            let mut file = match File::open(&tmp_path) {
                Ok(f) => f,
                Err(_) => {
                    let _ = fs::remove_file(&tmp_path);
                    let _ = done_tx
                        .send(StreamSendDone {
                            peer_id,
                            snapshot_id,
                            term,
                            success: false,
                            match_index: 0,
                            echo_send_ms: send_ms,
                        })
                        .await;
                    return;
                }
            };

            let mut offset = 0u64;
            let mut buf = vec![0u8; STREAM_SNAP_CHUNK_BYTES];
            let mut final_res = StreamSendDone {
                peer_id,
                snapshot_id,
                term,
                success: false,
                match_index: 0,
                echo_send_ms: send_ms,
            };

            loop {
                if file.seek(SeekFrom::Start(offset)).is_err() {
                    break;
                }
                let want = ((total_len.saturating_sub(offset)) as usize).min(buf.len());
                if want > 0 && file.read_exact(&mut buf[..want]).is_err() {
                    break;
                }
                let next_off = offset + want as u64;
                let done = next_off >= total_len;
                peer_queue.push(RaftMessage::InstallSnapshotChunkReq {
                    term,
                    leader_id,
                    snapshot_id,
                    last_included_index: snap_idx,
                    last_included_term: snap_term,
                    offset,
                    data: Bytes::copy_from_slice(&buf[..want]),
                    done,
                    send_ms,
                });

                let timeout = if done {
                    Duration::from_secs(30)
                } else {
                    Duration::from_secs(5)
                };
                match tokio::time::timeout(timeout, ack_rx.recv()).await {
                    Ok(Some(ack)) => {
                        if ack.term > term {
                            final_res.term = ack.term;
                            break;
                        }
                        if ack.done {
                            final_res.term = ack.term;
                            final_res.success = ack.accepted;
                            final_res.match_index = ack.match_index;
                            final_res.echo_send_ms = ack.echo_send_ms;
                            break;
                        }
                        if ack.accepted {
                            offset = ack.next_offset;
                        } else {
                            offset = ack.next_offset.min(total_len);
                        }
                    }
                    _ => break,
                }
            }

            drop(file);
            let _ = fs::remove_file(&tmp_path);
            let _ = done_tx.send(final_res).await;
        });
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

        let prev_is_leader = self.node.shared.is_leader.swap(is_leader, Ordering::AcqRel);
        self.node
            .shared
            .leader_id
            .store(self.core.leader_id().unwrap_or(0), Ordering::Release);
        let prev_term = self.node.shared.term.swap(term, Ordering::AcqRel);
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
        self.node
            .shared
            .max_curp_log_index
            .store(self.core.max_curp_log_index(), Ordering::Release);
        if (prev_is_leader && !is_leader) || prev_term != term {
            // Wake any reader awaiting `applied_index >= required_index` so it immediately returns NotLeader.
            self.applied_tx.send_modify(|_| {});
        }

        // Mirror gauges into Prometheus metrics.
        let now_ms = self.node.clock.now_ms();
        self.node.metrics.is_ready.store(
            u64::from(!self.node.is_draining() && self.core.leader_id().is_some()),
            Ordering::Release,
        );
        self.node.metrics.lease_read_degraded.store(
            u64::from(self.core.is_lease_degraded(now_ms)),
            Ordering::Relaxed,
        );
        self.node
            .metrics
            .lease_read_degradations_total
            .store(self.core.lease_degradations_total(), Ordering::Relaxed);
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
        let curp_ids = self.core.collect_curp_ids_for_snapshot(snap_idx, snap_term);
        let snap_cluster_cfg = self.core.cluster_config().clone();
        let is_full = force_full
            || self.last_full_snap_index == 0
            || self.deltas_since_full >= 16
            || self.node.mvcc.should_take_full_snapshot();
        let base_idx = self.last_full_snap_index;
        let rate = self.node.cfg.snapshot_rate_bytes_per_sec;
        let mvcc = Arc::clone(&self.node.mvcc);
        // Pin exact MVCC point-in-time SYNCHRONOUSLY at `snap_idx` BEFORE subsequent entries apply!
        let pit = mvcc.begin_snapshot(is_full, !is_full);
        let store = self.snap_store.clone();
        let wal = self.wal.clone();
        let pacer = Arc::clone(&self.pacer);
        let done_tx = self.snap_done_tx.clone();

        tokio::task::spawn_blocking(move || {
            if is_full {
                // True O(64 KiB) streaming local V3 full snapshot (`MVC3`) straight to disk!
                let mut pit_opt = Some(pit);
                let save_res = store.save_streaming_paced(
                    SnapshotKind::Full,
                    0,
                    snap_idx,
                    snap_term,
                    rate,
                    Some(&pacer),
                    |w| {
                        write_snapshot_envelope_v2_header(&curp_ids, Some(&snap_cluster_cfg), w)
                            .map_err(kvox_storage::StorageError::Io)?;
                        let p = pit_opt.take().ok_or_else(|| {
                            kvox_storage::StorageError::Io(std::io::Error::other(
                                "snapshot pin consumed twice",
                            ))
                        })?;
                        let (_rev, segs) = mvcc.stream_local_full_pinned(p, w).map_err(|e| {
                            kvox_storage::StorageError::Io(std::io::Error::other(e.to_string()))
                        })?;
                        Ok(segs)
                    },
                );
                let referenced_segs = match save_res {
                    Ok((_path, segs)) => segs,
                    Err(e) => {
                        tracing::warn!(snap_idx, error = %e, "background streaming local snapshot save failed");
                        if let Some(tx) = notify {
                            let _ = tx.send(Err(NodeError::Storage(e)));
                        }
                        let _ = done_tx.blocking_send(SnapDoneMsg {
                            snap_idx,
                            is_full: true,
                            succeeded: false,
                            referenced_segs: FxHashSet::default(),
                            notify: None,
                        });
                        return;
                    }
                };
                let _ = wal.purge_before(snap_idx);
                let _ = done_tx.blocking_send(SnapDoneMsg {
                    snap_idx,
                    is_full: true,
                    succeeded: true,
                    referenced_segs,
                    notify,
                });
                return;
            }

            let captured = match mvcc.snapshot_local_delta_pinned(pit) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(snap_idx, error = %e, "background local delta snapshot capture failed");
                    if let Some(tx) = notify {
                        let _ = tx.send(Err(NodeError::Mvcc(e)));
                    }
                    let _ = done_tx.blocking_send(SnapDoneMsg {
                        snap_idx,
                        is_full: false,
                        succeeded: false,
                        referenced_segs: FxHashSet::default(),
                        notify: None,
                    });
                    return;
                }
            };
            let enveloped =
                encode_snapshot_envelope_v2(&curp_ids, Some(&snap_cluster_cfg), &captured.data);
            let snap = Snapshot::delta(snap_idx, snap_term, base_idx, enveloped);
            if let Err(e) = store.save_paced(&snap, rate, Some(&pacer)) {
                tracing::warn!(snap_idx, error = %e, "background paced delta snapshot save failed");
                if let Some(tx) = notify {
                    let _ = tx.send(Err(NodeError::Storage(e)));
                }
                let _ = done_tx.blocking_send(SnapDoneMsg {
                    snap_idx,
                    is_full: false,
                    succeeded: false,
                    referenced_segs: FxHashSet::default(),
                    notify: None,
                });
                return;
            }
            let _ = wal.purge_before(snap_idx);
            let _ = done_tx.blocking_send(SnapDoneMsg {
                snap_idx,
                is_full: false,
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
