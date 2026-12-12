use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use kvox_consensus::{
    decode_snapshot_envelope_v3, encode_snapshot_envelope_v3, read_snapshot_envelope_v3_header,
    write_snapshot_envelope_v3_header, ChunkInstallAction, Clock, ClusterConfig, ConfChange,
    ConsensusError, CurpFastAck, CurpProposeOutcome, EntryType, HardState, KeySpan,
    LinearizableReadDecision, LogEntry, LogIndex, LogPayloadReader, MemberInfo, NodeId,
    OutboundMessage, PersistBatch, ProposeId, RaftConfig, RaftCore, RaftMessage, Role,
    SnapshotEnvelopeMeta, SpecEntry, SystemClock,
};
use kvox_mvcc::{
    AlarmAction, AlarmType, CommandResult, KeyRange, MvccConfig, MvccError, MvccStore, RangeCmd,
    RangeOutput, StagedRestore, StateMachineCommand, StoredKv, TxnCmd, TxnOutput,
};
use kvox_storage::{
    effective_memory_usage_bytes, ColdLogConfig, DiskColdLog, EncryptionProvider, GroupCommitWal,
    IoPacer, Snapshot, SnapshotKind, SnapshotStore, WalConfig, WalCurpSpec, WalEntry,
    WalEntryReader, WalHardState, WalMetrics, WalRecord,
};
use parking_lot::RwLock;
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};
use tonic::transport::{Channel, Endpoint};

use crate::audit::{format_audit_key, AuditLogger};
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
const CURP_CHAN_CAP: usize = 2048;
const CLUSTER_OP_CHAN_CAP: usize = 256;
const DEFRAG_CHAN_CAP: usize = 16;
const PERSIST_CHAN_CAP: usize = 512;

mod driver;
mod types;

pub use driver::ranges_to_spans;
use driver::*;
pub use types::*;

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
    /// Set fail-closed if WAL or snapshot persistence fails; stops Raft and rejects all RPCs.
    pub persist_poisoned: AtomicBool,
    pub cluster_config: RwLock<ClusterConfig>,
    pub peer_tls_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    pub peer_tls_connector: Option<Arc<ReloadableTlsConnector>>,
    /// Optional pure-Rust AES-256-GCM Encryption-at-Rest provider (`None` = zero-overhead plaintext).
    pub encryption: Option<Arc<EncryptionProvider>>,
    /// Optional structured JSONL security audit logger (`None` = zero overhead).
    pub audit: Option<Arc<AuditLogger>>,

    wal_ctrl: GroupCommitWal,
    proposal_tx: mpsc::Sender<ProposalReq>,
    forward_tx: mpsc::Sender<ForwardWriteReq>,
    pub read_hub: Arc<ReadIndexHub>,
    curp_tx: mpsc::Sender<CurpReq>,
    cluster_op_tx: mpsc::Sender<ClusterOpReq>,
    defrag_snap_tx: mpsc::Sender<(bool, oneshot::Sender<NodeResult<()>>)>,
    applied_rx: watch::Receiver<LogIndex>,
    fatal_rx: watch::Receiver<Option<String>>,
    raft_done_rx: watch::Receiver<bool>,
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
    pub fn start(mut cfg: ServerConfig, shutdown: watch::Receiver<bool>) -> NodeResult<Arc<Self>> {
        let clock = Arc::new(SystemClock::new());
        let lease_tracker = Arc::new(LeaseTracker::with_checkpoint_interval(
            Duration::from_millis(cfg.lease_checkpoint_interval_ms),
        ));
        let metrics = Arc::new(ServerMetrics::default());
        let watch_hub = Arc::new(WatchHub::with_metrics_and_limit(
            Arc::clone(&metrics),
            cfg.max_watchers_global,
        ));

        let disk_guard = Arc::new(DiskSpaceGuard::init(&cfg.data_dir, cfg.disk_min_free_bytes));

        let encryption = match cfg.encryption_config.as_ref() {
            Some(path) => {
                let enc = EncryptionProvider::from_file(path)?;
                metrics
                    .encryption_enabled
                    .store(u64::from(enc.is_encrypting()), Ordering::Relaxed);
                Some(enc)
            }
            None => None,
        };

        let audit = match cfg.audit_log_path.as_ref() {
            Some(path) => {
                let max_bytes = cfg.audit_log_max_mb.max(1).saturating_mul(1024 * 1024);
                Some(
                    AuditLogger::open(cfg.node_id, path, max_bytes, Arc::clone(&metrics))
                        .map_err(|e| NodeError::Storage(kvox_storage::StorageError::Io(e)))?,
                )
            }
            None => None,
        };

        let wal_dir = cfg.data_dir.join("wal");
        let snap_dir = cfg.data_dir.join("snap");
        let cold_dir = cfg.data_dir.join("cold");

        let mut wal_cfg = WalConfig::new(wal_dir, cfg.wal_sync_mode);
        wal_cfg.segment_size = cfg.wal_segment_size;
        wal_cfg.encryption = encryption.clone();
        let pacer = Arc::clone(&wal_cfg.pacer);

        // Open SnapshotStore FIRST so we can scan the exact set of cold segments pinned by
        // the durable on-disk snapshot chain BEFORE opening DiskColdLog:
        // - Segments referenced by durable snapshots undergo strict CRC32C + AEAD checks.
        // - Unreferenced newer cold segments tolerate power-loss tail truncation (WAL replays them).
        let snap_store =
            SnapshotStore::open_with_encryption(snap_dir, cfg.wal_sync_mode, encryption.clone())?;
        let snap_chain = snap_store.open_latest_chain_streaming()?;

        let mut referenced_cold_segs = FxHashSet::default();
        let mut snap_cluster_id: Option<u64> = None;
        if let Some((ref base_file, ref delta_files)) = snap_chain {
            let mut br = base_file.open_payload_reader()?;
            let (base_meta, prefix) = read_snapshot_envelope_v3_header(&mut br)
                .map_err(|e| NodeError::Storage(kvox_storage::StorageError::Io(e)))?;
            snap_cluster_id = base_meta.cluster_id.filter(|&c| c != 0);
            let mut app_reader = Cursor::new(prefix).chain(br);
            MvccStore::scan_local_snapshot_referenced_segs(
                &mut app_reader,
                &mut referenced_cold_segs,
            )?;
            for df in delta_files {
                let mut raw = Vec::with_capacity(df.payload_len as usize);
                df.open_payload_reader()?
                    .read_to_end(&mut raw)
                    .map_err(|e| NodeError::Storage(kvox_storage::StorageError::Io(e)))?;
                let raw_b = Bytes::from(raw);
                let (dmeta, d_app) = decode_snapshot_envelope_v3(&raw_b);
                if let Some(cid) = dmeta.cluster_id.filter(|&c| c != 0) {
                    snap_cluster_id = Some(cid);
                }
                MvccStore::scan_local_delta_referenced_segs(&d_app, &mut referenced_cold_segs)?;
            }
        }

        let mut cold_cfg = ColdLogConfig::new(cold_dir, cfg.wal_sync_mode);
        cold_cfg.segment_bytes = cfg.cold_segment_bytes;
        cold_cfg.cache_bytes = cfg.cold_cache_bytes;
        cold_cfg.pacer = Some(Arc::clone(&pacer));
        cold_cfg.encryption = encryption.clone();
        let cold_log = Arc::new(DiskColdLog::open_with_referenced_segs(
            cold_cfg,
            Some(&referenced_cold_segs),
        )?);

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

        let (wal, recovery) = GroupCommitWal::open(wal_cfg)?;
        let wal_metrics = wal.metrics();
        let wal_entry_reader = wal.entry_reader();

        // Persist & reconcile durable `ClusterID` across WAL and snapshots.
        let persisted_cid = recovery.cluster_id.or(snap_cluster_id).filter(|&c| c != 0);
        if let Some(cid) = persisted_cid {
            if cfg.cluster_id != 0 && cfg.cluster_id != cid {
                tracing::warn!(
                    configured = cfg.cluster_id,
                    persisted = cid,
                    "configured cluster_id differs from persisted durable cluster_id; preserving persisted ID"
                );
            }
            cfg.cluster_id = cid;
        }
        if recovery.cluster_id.is_none() && cfg.cluster_id != 0 {
            let ack = wal.submit(vec![WalRecord::ClusterId(cfg.cluster_id)])?;
            ack.recv().map_err(|_| {
                NodeError::Storage(kvox_storage::StorageError::Io(std::io::Error::other(
                    "WAL ack channel closed while persisting ClusterId",
                )))
            })??;
        }

        // Streaming startup recovery: restore base snapshot directly from file in O(64 KiB) RAM!
        let mut initial_snapshot: Option<(LogIndex, u64, Bytes)> = None;
        let mut last_full_snap_index: LogIndex = 0;
        let mut deltas_since_full: usize = 0;
        if let Some((base_file, delta_files)) = snap_chain {
            let mut br = base_file.open_payload_reader()?;
            let (base_meta, prefix) = read_snapshot_envelope_v3_header(&mut br)
                .map_err(|e| NodeError::Storage(kvox_storage::StorageError::Io(e)))?;
            let mut app_reader = Cursor::new(prefix).chain(br);
            mvcc.restore_snapshot_reader(&mut app_reader)?;
            last_full_snap_index = base_file.last_index;
            deltas_since_full = delta_files.len();

            // Keep ONLY compact consensus envelope header (CURP IDs + ClusterConfig + HardState +
            // ClusterID, < 4 KiB) for `RaftCore` recovery — NEVER pin the full MVCC snapshot in RAM!
            let mut latest_meta = (
                base_file.last_index,
                base_file.last_term,
                encode_snapshot_envelope_v3(&base_meta, &Bytes::new()),
            );
            for df in delta_files {
                let mut raw = Vec::with_capacity(df.payload_len as usize);
                df.open_payload_reader()?
                    .read_to_end(&mut raw)
                    .map_err(|e| NodeError::Storage(kvox_storage::StorageError::Io(e)))?;
                let raw_b = Bytes::from(raw);
                let (dmeta, d_app) = decode_snapshot_envelope_v3(&raw_b);
                mvcc.apply_local_delta(&d_app)?;
                latest_meta = (
                    df.last_index,
                    df.last_term,
                    encode_snapshot_envelope_v3(&dmeta, &Bytes::new()),
                );
            }
            mvcc.set_pinned_snapshot_segs(referenced_cold_segs);
            lease_tracker.reset_all_from_store(&mvcc.list_leases_with_remaining());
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
        let mut max_existing_lease = mvcc
            .list_leases()
            .iter()
            .map(|&(id, _)| id)
            .max()
            .unwrap_or(0);
        for e in &entries {
            if e.entry_type == EntryType::Normal && !e.data.is_empty() {
                if let Ok(StateMachineCommand::LeaseGrant { id, .. }) =
                    StateMachineCommand::decode(e.data.clone())
                {
                    if id > max_existing_lease {
                        max_existing_lease = id;
                    }
                }
            }
        }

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
        if client_tls_enabled
            && peer_tls_enabled
            && cfg.client_tls.client_cert_auth
            && cfg.peer_tls.client_cert_auth
            && cfg.client_tls.trusted_ca_file.is_some()
            && cfg.client_tls.trusted_ca_file == cfg.peer_tls.trusted_ca_file
        {
            tracing::warn!(
                ca = ?cfg.client_tls.trusted_ca_file,
                "SECURITY WARNING: client-tls and peer-tls share the same trusted-ca-file; use separate Client CA and Peer CA in production to prevent client certs from authenticating to peer ports"
            );
        }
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
        rcfg.strict_reconfig_check = cfg.strict_reconfig_check;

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

        // Dedicated single-thread Tokio runtime isolating Raft consensus & peer TCP I/O
        // from client gRPC worker threads while eliminating cross-thread wakeups between
        // peer socket readers (`read_peer_stream`) and `RaftDriver` on every heartbeat RTT!
        let raft_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("kvox-raft")
            .enable_all()
            .build()
            .map_err(|e| NodeError::Storage(kvox_storage::StorageError::Io(e)))?;

        let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_CHAN_CAP);
        let transport = {
            let _guard = raft_rt.enter();
            let peer_addrs = cfg.effective_peer_listen_addrs();
            PeerTransport::start(
                cfg.node_id,
                cfg.cluster_id,
                &peer_addrs,
                &cfg.peers,
                active_cluster_cfg.clone(),
                inbound_tx,
                cfg.peer_latency_ms,
                peer_tls_acceptor.clone(),
                peer_tls_connector.clone(),
                shutdown.clone(),
            )
        };

        let (proposal_tx, proposal_rx) = mpsc::channel(PROPOSAL_CHAN_CAP);
        let (forward_tx, forward_rx) = mpsc::channel(PROPOSAL_CHAN_CAP);
        let read_hub = Arc::new(ReadIndexHub::new());
        let (curp_tx, curp_rx) = mpsc::channel(CURP_CHAN_CAP);
        let (cluster_op_tx, cluster_op_rx) = mpsc::channel(CLUSTER_OP_CHAN_CAP);
        let (defrag_snap_tx, defrag_snap_rx) = mpsc::channel(DEFRAG_CHAN_CAP);
        let (applied_tx, applied_rx) = watch::channel(snap_idx);
        let (fatal_tx, fatal_rx) = watch::channel::<Option<String>>(None);

        let shared = Arc::new(SharedRaftState {
            is_leader: AtomicBool::new(false),
            is_learner: AtomicBool::new(init_is_learner),
            term_ready: AtomicBool::new(false),
            follower_read_ready: AtomicBool::new(false),
            peer_forward_ready: AtomicBool::new(false),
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

        // Guarantee strictly positive 63-bit lease IDs even when `cfg.node_id` is an FNV-1a hash
        // with bit 23 set (`(node_id as i64) << 40` would overflow negative!), AND seed above every
        // lease persisted in snapshots or recovered WAL entries to eliminate restart collisions.
        let masked_prefix = ((cfg.node_id & 0x007F_FFFF) as i64) << 40;
        let init_lease_base = (masked_prefix | 1)
            .max(max_existing_lease.saturating_add(1))
            .max(1);

        let raft_handle = raft_rt.handle().clone();
        let (raft_done_tx, raft_done_rx) = watch::channel(false);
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
            persist_poisoned: AtomicBool::new(false),
            cluster_config: RwLock::new(active_cluster_cfg),
            peer_tls_acceptor,
            peer_tls_connector,
            encryption,
            audit,
            wal_ctrl: wal.clone(),
            proposal_tx,
            forward_tx,
            read_hub,
            curp_tx,
            cluster_op_tx,
            defrag_snap_tx,
            applied_rx,
            fatal_rx,
            raft_done_rx,
            next_lease_id: AtomicI64::new(init_lease_base),
            peer_channels: RwLock::new(FxHashMap::default()),
            raft_rt: parking_lot::Mutex::new(Some(raft_rt)),
        });

        // Dedicated FIFO bounded persistence-ack bridge thread (zero per-batch task spawns!).
        // Fail-Closed Invariant: on ANY WAL or snapshot persistence error, immediately notify
        // `RaftDriver` with `Err(reason)` and exit the bridge loop so no subsequent batch can
        // ever be confirmed past a failed batch (eliminating silent WAL holes!).
        let (persist_wait_tx, persist_wait_rx) = crossbeam_channel::bounded::<(
            u64,
            crossbeam_channel::Receiver<kvox_storage::Result<()>>,
        )>(PERSIST_CHAN_CAP);
        let (persist_done_tx, persist_done_rx) =
            mpsc::channel::<Result<u64, String>>(PERSIST_CHAN_CAP);
        let _ = thread::Builder::new()
            .name("kvox-wal-ack".into())
            .spawn(move || {
                while let Ok((batch_id, ack_rx)) = persist_wait_rx.recv() {
                    match ack_rx.recv() {
                        Ok(Ok(())) => {
                            if persist_done_tx.blocking_send(Ok(batch_id)).is_err() {
                                break;
                            }
                        }
                        Ok(Err(e)) => {
                            let msg = format!("WAL/snapshot persist failed for batch {batch_id}: {e}");
                            tracing::error!(batch_id, error = %e, "FATAL: WAL/snapshot persist failed; poisoning node fail-closed");
                            let _ = persist_done_tx.blocking_send(Err(msg));
                            break;
                        }
                        Err(_) => {
                            let _ = persist_done_tx
                                .blocking_send(Err(format!("WAL ack channel dropped for batch {batch_id}")));
                            break;
                        }
                    }
                }
            });

        let (snap_done_tx, snap_done_rx) = mpsc::channel::<SnapDoneMsg>(16);
        let (stream_send_done_tx, stream_send_done_rx) = mpsc::channel::<StreamSendDone>(16);
        let (stream_recv_done_tx, stream_recv_done_rx) = mpsc::channel::<StreamRecvDone>(8);
        let (stream_chunk_written_tx, stream_chunk_written_rx) =
            mpsc::channel::<StreamChunkWritten>(32);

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
                            let budget = mon_node.mvcc.memory_budget_bytes();
                            let rss = effective_memory_usage_bytes(budget);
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
                            if mon_node.mvcc.effective_pressure_bytes() >= budget.saturating_mul(70) / 100 {
                                let mv = Arc::clone(&mon_node.mvcc);
                                let agg = mon_node.mvcc.is_memory_redline();
                                let _ = tokio::task::spawn_blocking(move || {
                                    let _ = mv.relieve_memory_pressure(agg);
                                    kvox_storage::trim_process_allocator();
                                }).await;
                                let post_rss = effective_memory_usage_bytes(budget);
                                mon_node.mvcc.update_process_rss(post_rss);
                                mon_node.metrics.process_rss_bytes.store(post_rss, Ordering::Relaxed);
                                mon_node.metrics.paged_index_blocks.store(
                                    mon_node.mvcc.paged_block_count() as u64,
                                    Ordering::Relaxed,
                                );
                            }

                            // Fail-closed proactive NOSPACE activation if disk or RAM hits redline
                            // (both Leader AND Follower report strictly their own `member_id`).
                            if !mon_node
                                .mvcc
                                .has_alarm_for_member(mon_node.cfg.node_id, AlarmType::NoSpace)
                                && (disk_low || mon_node.mvcc.is_memory_redline())
                            {
                                tracing::warn!(
                                    node_id = mon_node.cfg.node_id,
                                    is_leader = mon_node.is_leader(),
                                    disk_low,
                                    disk_avail_bytes = avail,
                                    disk_min_free = mon_node.disk_guard.min_free_bytes(),
                                    rss_bytes = rss,
                                    mem_budget = budget,
                                    "resource redline reached; reporting NOSPACE fail-closed alarm"
                                );
                                mon_node.report_local_alarm(true, AlarmType::NoSpace).await;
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
                fatal_tx,
                applied_tx,
                applied_index: snap_idx,
                last_snapshot_index: snap_idx,
                last_full_snap_index,
                deltas_since_full,
                next_snapshot_at,
                snapshot_in_progress: false,
                stream_restore_in_progress: false,
                stream_restore_keepalive: None,
                paused_apply_entries: Vec::new(),
                pending_defrag_snaps: Vec::new(),
                pending_defrag_sync_purge: false,
                snap_done_tx,
                stream_send_done_tx,
                stream_recv_done_tx,
                stream_chunk_written_tx,
                stream_snap_senders: FxHashMap::default(),
                next_stream_snap_id: 1,
                incoming_stream_snap: None,
                last_submitted_batch_id: 0,
                last_persisted_batch_id: 0,
                staged_proposals: Vec::with_capacity(512),
                estimated_concurrency: 1,
                coalesce_deadline: None,
                wal_submit_ts: VecDeque::with_capacity(64),
                avg_wal_sync_us: 5_000,
                pending_proposals: FxHashMap::default(),
                pending_forwarded_writes: FxHashMap::default(),
                next_forward_req_id: 1,
                pending_conf_changes: FxHashMap::default(),
                pending_move_leader: None,
                inflight_read_batches: VecDeque::with_capacity(8),
                est_read_concurrency: 1,
                last_proposed_auth_index: 0,
                unapplied_rev_deltas: VecDeque::new(),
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
                    forward_rx,
                    curp_rx,
                    cluster_op_rx,
                    inbound_rx,
                    persist_done_rx,
                    snap_done_rx,
                    defrag_snap_rx,
                    stream_send_done_rx,
                    stream_recv_done_rx,
                    stream_chunk_written_rx,
                    shutdown,
                )
                .await;
            let _ = raft_done_tx.send(true);
        });

        Ok(node)
    }

    #[inline]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn is_poisoned(&self) -> bool {
        self.persist_poisoned.load(Ordering::Acquire)
    }

    pub fn subscribe_fatal(&self) -> watch::Receiver<Option<String>> {
        self.fatal_rx.clone()
    }

    /// Waits up to `timeout` for `RaftDriver` to exit its event loop and flush the cold log
    /// cleanly during graceful `SIGTERM`/`SIGINT` shutdown.
    pub async fn wait_raft_shutdown(&self, timeout: Duration) {
        let mut rx = self.raft_done_rx.clone();
        if *rx.borrow() {
            return;
        }
        let _ = tokio::time::timeout(timeout, async {
            while rx.changed().await.is_ok() {
                if *rx.borrow() {
                    break;
                }
            }
        })
        .await;
    }

    #[inline]
    pub fn is_ready(&self) -> bool {
        !self.is_draining() && !self.is_poisoned() && self.leader_id().is_some()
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

    /// Emits a structured security audit event when `--audit-log-path` is configured (zero overhead when off).
    #[inline]
    pub fn audit_event(
        &self,
        event: &'static str,
        outcome: &'static str,
        actor: impl Into<String>,
        target: Option<String>,
        detail: Option<String>,
    ) {
        if let Some(ref logger) = self.audit {
            logger.record(event, outcome, actor, target, detail);
        }
    }

    /// Resolves a redacted, safe actor label for audit logging without EVER exposing raw Bearer tokens.
    pub fn audit_actor(&self, creds: &AuthCreds) -> String {
        if self.is_auth_enabled() {
            if let Ok(id) = self.verify_auth_raw(creds) {
                return id.username;
            }
        }
        match creds {
            AuthCreds::CertCn(cn) => format!("cert:{cn}"),
            AuthCreds::Token(_) => "token-caller".to_string(),
            AuthCreds::None => "anonymous".to_string(),
        }
    }

    fn verify_auth_raw(&self, creds: &AuthCreds) -> NodeResult<kvox_mvcc::AuthIdentity> {
        match creds {
            AuthCreds::Token(tok) => Ok(self.mvcc.auth_verify_token(tok, Self::unix_now_secs())?),
            AuthCreds::CertCn(cn) if self.cfg.client_tls.client_cert_auth => {
                Ok(self.mvcc.auth_verify_cert_cn(cn)?)
            }
            _ => Err(NodeError::Mvcc(MvccError::InvalidAuthToken)),
        }
    }

    /// Resolves caller identity from explicit Bearer token OR verified mTLS client cert `CN`
    /// (native etcd priority: explicit token always takes precedence over mTLS cert `CN`).
    pub fn verify_auth(&self, creds: &AuthCreds) -> NodeResult<kvox_mvcc::AuthIdentity> {
        match self.verify_auth_raw(creds) {
            Ok(id) => Ok(id),
            Err(err) => {
                if let Some(ref logger) = self.audit {
                    let actor = match creds {
                        AuthCreds::CertCn(cn) => format!("cert:{cn}"),
                        AuthCreds::Token(_) => "invalid-token".to_string(),
                        AuthCreds::None => "anonymous".to_string(),
                    };
                    logger.record(
                        "rbac_denied",
                        "denied",
                        actor,
                        None,
                        Some("unauthenticated".into()),
                    );
                }
                Err(err)
            }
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
            self.audit_event(
                "rbac_denied",
                "denied",
                id.username,
                Some("root".into()),
                Some("root permission required".into()),
            );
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
            self.audit_event(
                "rbac_denied",
                "denied",
                id.username,
                Some(format_audit_key(key)),
                Some(if need_write {
                    "kv write denied".into()
                } else {
                    "kv read denied".into()
                }),
            );
            Err(NodeError::Mvcc(MvccError::PermissionDenied))
        }
    }

    /// Checks RBAC permissions for `Put`: WRITE on `key`, READ on `key` when `prev_kv=true`,
    /// and WRITE on all keys currently attached to `lease` when `lease != 0` (matching etcd).
    pub fn check_put_permission(
        &self,
        creds: &AuthCreds,
        key: &[u8],
        prev_kv: bool,
        lease: i64,
    ) -> NodeResult<()> {
        if !self.is_auth_enabled() {
            return Ok(());
        }
        let id = self.verify_auth(creds)?;
        if id.is_root {
            return Ok(());
        }
        if !self
            .mvcc
            .auth_is_range_permitted(&id.username, key, &[], true)
        {
            self.audit_event(
                "rbac_denied",
                "denied",
                id.username,
                Some(format_audit_key(key)),
                Some("put write denied".into()),
            );
            return Err(NodeError::Mvcc(MvccError::PermissionDenied));
        }
        if prev_kv
            && !self
                .mvcc
                .auth_is_range_permitted(&id.username, key, &[], false)
        {
            self.audit_event(
                "rbac_denied",
                "denied",
                id.username,
                Some(format_audit_key(key)),
                Some("put prev_kv read denied".into()),
            );
            return Err(NodeError::Mvcc(MvccError::PermissionDenied));
        }
        if lease != 0 {
            if let Some(info) = self.mvcc.lease_info(lease) {
                for lk in &info.keys {
                    if !self
                        .mvcc
                        .auth_is_range_permitted(&id.username, lk, &[], true)
                    {
                        self.audit_event(
                            "rbac_denied",
                            "denied",
                            id.username,
                            Some(format_audit_key(lk)),
                            Some("put lease key write denied".into()),
                        );
                        return Err(NodeError::Mvcc(MvccError::PermissionDenied));
                    }
                }
            }
        }
        Ok(())
    }

    /// Checks RBAC permissions for `DeleteRange`: WRITE on `[key, range_end)`, and READ on
    /// `[key, range_end)` when `prev_kv=true` (matching etcd).
    pub fn check_delete_permission(
        &self,
        creds: &AuthCreds,
        key: &[u8],
        range_end: &[u8],
        prev_kv: bool,
    ) -> NodeResult<()> {
        if !self.is_auth_enabled() {
            return Ok(());
        }
        let id = self.verify_auth(creds)?;
        if id.is_root {
            return Ok(());
        }
        if !self
            .mvcc
            .auth_is_range_permitted(&id.username, key, range_end, true)
        {
            self.audit_event(
                "rbac_denied",
                "denied",
                id.username,
                Some(format_audit_key(key)),
                Some("delete write denied".into()),
            );
            return Err(NodeError::Mvcc(MvccError::PermissionDenied));
        }
        if prev_kv
            && !self
                .mvcc
                .auth_is_range_permitted(&id.username, key, range_end, false)
        {
            self.audit_event(
                "rbac_denied",
                "denied",
                id.username,
                Some(format_audit_key(key)),
                Some("delete prev_kv read denied".into()),
            );
            return Err(NodeError::Mvcc(MvccError::PermissionDenied));
        }
        Ok(())
    }

    /// Checks RBAC permissions for `LeaseRevoke` / `LeaseKeepAlive`: caller must be authenticated
    /// and hold WRITE permission on every key currently attached to `lease_id` (matching etcd).
    pub fn check_lease_write_permission(&self, creds: &AuthCreds, lease_id: i64) -> NodeResult<()> {
        if !self.is_auth_enabled() {
            return Ok(());
        }
        let auth_rev = self.mvcc.auth_revision();
        let id = self.verify_auth(creds)?;
        if id.is_root {
            return Ok(());
        }
        if let Some(info) = self.mvcc.lease_info(lease_id) {
            for lk in &info.keys {
                if !self
                    .mvcc
                    .auth_is_range_permitted(&id.username, lk, &[], true)
                {
                    self.audit_event(
                        "rbac_denied",
                        "denied",
                        id.username,
                        Some(format_audit_key(lk)),
                        Some("lease write denied".into()),
                    );
                    return Err(NodeError::Mvcc(MvccError::PermissionDenied));
                }
            }
        }
        if self.mvcc.auth_revision() != auth_rev {
            return Err(NodeError::Mvcc(MvccError::InvalidAuthToken));
        }
        Ok(())
    }

    /// Checks RBAC permissions for `LeaseTimeToLive(keys=true)`: caller must hold READ
    /// permission on every key attached to `lease_id`. Returns observed `auth_revision`.
    pub fn check_lease_read_permission(&self, creds: &AuthCreds, lease_id: i64) -> NodeResult<u64> {
        let auth_rev = self.mvcc.auth_revision();
        if !self.is_auth_enabled() {
            return Ok(auth_rev);
        }
        let id = self.verify_auth(creds)?;
        if id.is_root {
            return Ok(auth_rev);
        }
        if let Some(info) = self.mvcc.lease_info(lease_id) {
            for lk in &info.keys {
                if !self
                    .mvcc
                    .auth_is_range_permitted(&id.username, lk, &[], false)
                {
                    self.audit_event(
                        "rbac_denied",
                        "denied",
                        id.username,
                        Some(format_audit_key(lk)),
                        Some("lease read denied".into()),
                    );
                    return Err(NodeError::Mvcc(MvccError::PermissionDenied));
                }
            }
        }
        Ok(auth_rev)
    }

    /// Checks RBAC permissions for `LeaseLeases`: caller must be authenticated and hold READ
    /// permission on every key attached to all active leases (matching etcd).
    pub fn check_lease_leases_permission(
        &self,
        creds: &AuthCreds,
        leases: &[kvox_mvcc::LeaseInfo],
    ) -> NodeResult<()> {
        if !self.is_auth_enabled() {
            return Ok(());
        }
        let auth_rev = self.mvcc.auth_revision();
        let id = self.verify_auth(creds)?;
        if id.is_root {
            return Ok(());
        }
        for l in leases {
            for lk in &l.keys {
                if !self
                    .mvcc
                    .auth_is_range_permitted(&id.username, lk, &[], false)
                {
                    self.audit_event(
                        "rbac_denied",
                        "denied",
                        id.username,
                        Some(format_audit_key(lk)),
                        Some("lease list read denied".into()),
                    );
                    return Err(NodeError::Mvcc(MvccError::PermissionDenied));
                }
            }
        }
        if self.mvcc.auth_revision() != auth_rev {
            return Err(NodeError::Mvcc(MvccError::InvalidAuthToken));
        }
        Ok(())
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
                        if p.prev_kv && !mvcc.auth_is_range_permitted(user, &p.key, &[], false) {
                            return Err(MvccError::PermissionDenied);
                        }
                        if p.lease != 0 {
                            if let Some(info) = mvcc.lease_info(p.lease) {
                                for lk in &info.keys {
                                    if !mvcc.auth_is_range_permitted(user, lk, &[], true) {
                                        return Err(MvccError::PermissionDenied);
                                    }
                                }
                            }
                        }
                    }
                    kvox_mvcc::TxnOp::DeleteRange(d) => {
                        if !mvcc.auth_is_range_permitted(user, &d.key, &d.range_end, true) {
                            return Err(MvccError::PermissionDenied);
                        }
                        if d.prev_kv
                            && !mvcc.auth_is_range_permitted(user, &d.key, &d.range_end, false)
                        {
                            return Err(MvccError::PermissionDenied);
                        }
                    }
                    kvox_mvcc::TxnOp::Txn(nested) => check_txn_rec(mvcc, user, nested)?,
                }
            }
            Ok(())
        }
        if let Err(err) = check_txn_rec(&self.mvcc, &id.username, txn) {
            self.audit_event(
                "rbac_denied",
                "denied",
                id.username,
                None,
                Some("txn permission denied".into()),
            );
            return Err(NodeError::Mvcc(err));
        }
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
        loop {
            let cur = self.next_lease_id.load(Ordering::Acquire);
            let candidate = if cur <= 0 { 1 } else { cur };
            let next = if candidate == i64::MAX {
                1
            } else {
                candidate + 1
            };
            if self
                .next_lease_id
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
                && self.mvcc.lease_info(candidate).is_none()
            {
                return candidate;
            }
        }
    }

    pub fn observe_lease_id(&self, id: i64) {
        if id > 0 && id < i64::MAX {
            let _ = self.next_lease_id.fetch_max(id + 1, Ordering::AcqRel);
        }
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
        let domain = crate::config::extract_url_host(&uri);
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

    /// Synchronous zero-allocation 0-RTT LeaseRead / serializable fast path for single-key
    /// latest `Range`, returning `(rev, kv, was_lease_hit)` without touching global metric atomics
    /// so the HTTP/2 connection loop can flush metrics once per batch.
    #[inline]
    pub fn try_inline_fast_get_raw(
        &self,
        key: &[u8],
        serializable: bool,
    ) -> Option<NodeResult<(i64, Option<StoredKv>, bool)>> {
        if self.is_poisoned() {
            return Some(Err(NodeError::Storage(kvox_storage::StorageError::Io(
                std::io::Error::other("node poisoned after persistence failure"),
            ))));
        }
        if serializable {
            return Some(
                self.mvcc
                    .fast_point_read_slice(key)
                    .map(|(rev, kv)| (rev, kv, false))
                    .map_err(NodeError::Mvcc),
            );
        }

        if !self.shared.lease_read_enabled
            || !self.shared.is_leader.load(Ordering::Acquire)
            || !self.shared.term_ready.load(Ordering::Acquire)
        {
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
            .map(|(rev, kv)| (rev, kv, true))
            .map_err(NodeError::Mvcc);
        // Post-read LeaseRead barrier: if a leadership transfer (`MoveLeader`) or term change
        // revoked our lease while this worker thread was preempted between the pre-check and
        // the MVCC read, reject the inline result and fall back to quorum ReadIndex.
        if !single_node {
            std::sync::atomic::fence(Ordering::Acquire);
            let still_valid = self.shared.is_leader.load(Ordering::Acquire)
                && self.shared.term_ready.load(Ordering::Acquire)
                && self.shared.term.load(Ordering::Acquire) == term_before
                && self.clock.now_ms() < self.shared.lease_valid_until_ms.load(Ordering::Acquire);
            if !still_valid {
                return None;
            }
        }
        Some(res)
    }

    /// Zero-refcount synchronous 0-RTT LeaseRead / serializable fast path passing a borrowed
    /// [`kvox_mvcc::KvSliceRef`] directly to closure `f`, returning `(out, term, was_lease_hit)`
    /// while enforcing the exact same `term_ready` + post-read lease re-verification barrier.
    #[inline]
    pub fn try_inline_fast_get_with<R, F>(
        &self,
        key: &[u8],
        serializable: bool,
        mut f: F,
    ) -> Option<NodeResult<(R, bool)>>
    where
        F: FnMut(i64, u64, Option<kvox_mvcc::KvSliceRef<'_>>) -> R,
    {
        if self.is_poisoned() {
            return Some(Err(NodeError::Storage(kvox_storage::StorageError::Io(
                std::io::Error::other("node poisoned after persistence failure"),
            ))));
        }
        if serializable {
            let term = self.current_term();
            return Some(
                self.mvcc
                    .fast_point_read_with(key, |rev, kv| f(rev, term, kv))
                    .map(|out| (out, false))
                    .map_err(NodeError::Mvcc),
            );
        }

        if !self.shared.lease_read_enabled
            || !self.shared.is_leader.load(Ordering::Acquire)
            || !self.shared.term_ready.load(Ordering::Acquire)
        {
            return None;
        }
        let term_before = self.shared.term.load(Ordering::Acquire);
        let single_node = self.shared.voter_count.load(Ordering::Acquire) == 1;
        // Skip redundant pre-read `clock.now_ms()` syscall; strict post-read monotonic check
        // `clock.now_ms() < lease_valid_until_ms` after `fence(Acquire)` guarantees `t_read <=
        // t_after < lease_valid_until_ms` while cutting clock syscalls in half at 1M+ QPS!
        if !single_node && self.shared.lease_valid_until_ms.load(Ordering::Acquire) == 0 {
            return None;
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
            .fast_point_read_with(key, |rev, kv| f(rev, term_before, kv))
            .map(|out| (out, true))
            .map_err(NodeError::Mvcc);
        if !single_node {
            std::sync::atomic::fence(Ordering::Acquire);
            let still_valid = self.shared.is_leader.load(Ordering::Acquire)
                && self.shared.term_ready.load(Ordering::Acquire)
                && self.shared.term.load(Ordering::Acquire) == term_before
                && self.clock.now_ms() < self.shared.lease_valid_until_ms.load(Ordering::Acquire);
            if !still_valid {
                return None;
            }
        }
        Some(res)
    }

    /// Synchronous zero-allocation 0-RTT LeaseRead fast path for single-key latest `Range`.
    /// Returns `Some(Ok((rev, kv)))` when served completely inline without awaiting!
    #[inline]
    pub fn try_inline_fast_get(
        &self,
        key: &[u8],
        serializable: bool,
    ) -> Option<NodeResult<(i64, Option<StoredKv>)>> {
        match self.try_inline_fast_get_raw(key, serializable)? {
            Ok((rev, kv, was_lease)) => {
                self.metrics.kv_range_total.fetch_add(1, Ordering::Relaxed);
                if was_lease {
                    self.metrics
                        .lease_read_hits_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                Some(Ok((rev, kv)))
            }
            Err(e) => Some(Err(e)),
        }
    }

    #[inline]
    pub fn subscribe_applied(&self) -> watch::Receiver<LogIndex> {
        self.applied_rx.clone()
    }

    /// Returns `true` when this Voting Follower can serve Raft §6.4 linearizable reads locally
    /// via lightweight `ReadIndexReq/ReadIndexResp` without forwarding large payloads to Leader.
    #[inline]
    pub fn can_follower_read_index(&self) -> bool {
        !self.is_draining()
            && !self.is_poisoned()
            && !self.is_learner()
            && self.shared.follower_read_ready.load(Ordering::Acquire)
    }

    /// Returns `true` when this Voting Follower can forward KV write proposals to Leader over
    /// the persistent binary `KVPX` peer socket instead of spawning `tonic` HTTP/2 calls.
    #[inline]
    pub fn can_peer_forward_writes(&self) -> bool {
        !self.is_draining()
            && !self.is_poisoned()
            && !self.is_learner()
            && self.shared.peer_forward_ready.load(Ordering::Acquire)
    }

    /// Enrolls a batch of `count` concurrent linearizable reads into the next UNBROADCAST
    /// Raft §6.4 `ReadIndex` round (supported on both Leader and Voting Followers!).
    /// Returns `(slot, enroll_term)`.
    #[inline]
    pub fn enroll_read_index_batch(&self, count: usize) -> NodeResult<(Arc<ReadBatchSlot>, u64)> {
        if self.is_poisoned() {
            return Err(NodeError::Storage(kvox_storage::StorageError::Io(
                std::io::Error::other("node poisoned after persistence failure"),
            )));
        }
        let as_leader = self.is_leader();
        if as_leader {
            if !self.shared.term_ready.load(Ordering::Acquire) {
                return Err(NodeError::Consensus(ConsensusError::LeaderNotReady));
            }
        } else if !self.can_follower_read_index() {
            return Err(NodeError::Consensus(ConsensusError::NotLeader {
                leader_id: self.leader_id(),
            }));
        }
        let enroll_term = self.shared.term.load(Ordering::Acquire);
        if as_leader {
            if !self.is_leader() {
                return Err(NodeError::Consensus(ConsensusError::NotLeader {
                    leader_id: self.leader_id(),
                }));
            }
        } else if !self.can_follower_read_index() {
            return Err(NodeError::Consensus(ConsensusError::NotLeader {
                leader_id: self.leader_id(),
            }));
        }
        let slot = self.read_hub.enroll_batch(count);
        Ok((slot, enroll_term))
    }

    /// Interprets a completed `ReadBatchSlot` result for a reader enrolled in `enroll_term`.
    #[inline]
    pub fn interpret_read_slot(
        &self,
        slot_res: Result<(u64, LogIndex), ()>,
        enroll_term: u64,
    ) -> NodeResult<(u64, LogIndex)> {
        if self.is_poisoned() {
            return Err(NodeError::Storage(kvox_storage::StorageError::Io(
                std::io::Error::other("node poisoned after persistence failure"),
            )));
        }
        match slot_res {
            Ok((confirmed_term, read_index)) if confirmed_term == enroll_term => {
                let required = if self.is_leader() {
                    read_index.max(self.shared.max_curp_log_index.load(Ordering::Acquire))
                } else {
                    read_index
                };
                Ok((confirmed_term, required))
            }
            _ => Err(NodeError::Consensus(ConsensusError::NotLeader {
                leader_id: self.leader_id(),
            })),
        }
    }

    async fn request_read_index(&self) -> NodeResult<(u64, LogIndex)> {
        self.metrics
            .read_index_fallbacks_total
            .fetch_add(1, Ordering::Relaxed);
        let (slot, enroll_term) = self.enroll_read_index_batch(1)?;
        let res = slot.wait().await.ok_or(());
        self.interpret_read_slot(res, enroll_term)
    }

    /// Executes closure `f` under strict linearizability (using opt-in `LeaseRead` on Leader,
    /// quorum Batched `ReadIndex` on Leader by default, OR Raft §6.4 local Follower `ReadIndex`
    /// on Voting Followers once local `applied_index >= read_index`).
    pub async fn linearizable_read_with<T, F>(&self, f: F) -> NodeResult<T>
    where
        F: Fn() -> NodeResult<T>,
    {
        if self.is_poisoned() {
            return Err(NodeError::Storage(kvox_storage::StorageError::Io(
                std::io::Error::other("node poisoned after persistence failure"),
            )));
        }
        let as_leader = self.is_leader();
        if !as_leader && !self.can_follower_read_index() {
            return Err(NodeError::Consensus(ConsensusError::NotLeader {
                leader_id: self.leader_id(),
            }));
        }

        if as_leader {
            let term_before = self.shared.term.load(Ordering::Acquire);
            let now_ms = self.clock.now_ms();
            let valid_until = self.shared.lease_valid_until_ms.load(Ordering::Acquire);
            let single_node = self.shared.voter_count.load(Ordering::Acquire) == 1;
            let lease_ok = self.shared.lease_read_enabled
                && self.shared.is_leader.load(Ordering::Acquire)
                && self.shared.term_ready.load(Ordering::Acquire)
                && (single_node || now_ms < valid_until);

            if lease_ok {
                self.metrics
                    .lease_read_hits_total
                    .fetch_add(1, Ordering::Relaxed);
                let required_index = self
                    .shared
                    .commit_index
                    .load(Ordering::Acquire)
                    .max(self.shared.max_curp_log_index.load(Ordering::Acquire));
                self.wait_applied_for_read(required_index, term_before, true)
                    .await?;
                let out = f()?;
                if !single_node {
                    std::sync::atomic::fence(Ordering::Acquire);
                    let still_valid = self.shared.is_leader.load(Ordering::Acquire)
                        && self.shared.term_ready.load(Ordering::Acquire)
                        && self.shared.term.load(Ordering::Acquire) == term_before
                        && self.clock.now_ms()
                            < self.shared.lease_valid_until_ms.load(Ordering::Acquire);
                    if !still_valid {
                        let (confirmed_term, ri) = self.request_read_index().await?;
                        self.wait_applied_for_read(ri, confirmed_term, self.is_leader())
                            .await?;
                        return f();
                    }
                }
                return Ok(out);
            }
        }

        let (confirmed_term, required_index) = self.request_read_index().await?;
        self.wait_applied_for_read(required_index, confirmed_term, as_leader)
            .await?;
        f()
    }

    /// Executes a `Range` query:
    /// - `serializable`: reads local `MvccStore` directly (zero RTT, zero Raft overhead).
    /// - `linearizable`: quorum Batched `ReadIndex` (Leader OR local Follower `ReadIndex`) by
    ///   default, or opt-in `LeaseRead` on Leader with strict `term_ready` + post-read check.
    pub async fn range(&self, req: &RangeCmd, serializable: bool) -> NodeResult<RangeOutput> {
        self.metrics.kv_range_total.fetch_add(1, Ordering::Relaxed);
        if self.is_poisoned() {
            return Err(NodeError::Storage(kvox_storage::StorageError::Io(
                std::io::Error::other("node poisoned after persistence failure"),
            )));
        }

        if serializable {
            return Ok(self.mvcc.range(req)?);
        }

        self.linearizable_read_with(|| Ok(self.mvcc.range(req)?))
            .await
    }

    async fn wait_applied_for_read(
        &self,
        required_index: LogIndex,
        term_before: u64,
        require_leader: bool,
    ) -> NodeResult<()> {
        if self.shared.applied_index.load(Ordering::Acquire) < required_index {
            let mut watch_rx = self.applied_rx.clone();
            let _ = watch_rx
                .wait_for(|&idx| {
                    idx >= required_index
                        || self.is_poisoned()
                        || self.shared.term.load(Ordering::Acquire) != term_before
                        || self.is_learner()
                        || (require_leader && !self.shared.is_leader.load(Ordering::Acquire))
                        || (!require_leader
                            && !self.shared.is_leader.load(Ordering::Acquire)
                            && self.leader_id().is_none())
                })
                .await;
            if self.is_poisoned() {
                return Err(NodeError::Storage(kvox_storage::StorageError::Io(
                    std::io::Error::other("node poisoned after persistence failure"),
                )));
            }
            if self.shared.applied_index.load(Ordering::Acquire) < required_index
                || self.shared.term.load(Ordering::Acquire) != term_before
            {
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
        if self.is_poisoned() {
            return Err(NodeError::Storage(kvox_storage::StorageError::Io(
                std::io::Error::other("node poisoned after persistence failure"),
            )));
        }
        if serializable {
            return Ok(self.mvcc.range_with_byte_limit(req, 0)?);
        }
        self.linearizable_read_with(|| Ok(self.mvcc.range_with_byte_limit(req, 0)?))
            .await
    }

    /// Executes a read-only `Txn` via linearizable read (Batched `ReadIndex` or opt-in
    /// `LeaseRead` with post-read lease re-verification) without proposing to Raft.
    pub async fn eval_readonly_txn(&self, txn: &TxnCmd) -> NodeResult<TxnOutput> {
        self.linearizable_read_with(|| Ok(self.mvcc.eval_readonly_txn(txn)?))
            .await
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
            self.report_local_alarm(true, AlarmType::NoSpace).await;
            return Err(NodeError::Mvcc(MvccError::NoSpace));
        }
        Ok(())
    }

    /// Reports or disarms an alarm strictly for THIS node (`self.cfg.node_id`):
    /// - Leader proposes directly through Raft (with internal consensus authority).
    /// - Follower dispatches `RaftMessage::AlarmReport` over the authenticated Peer transport.
    pub async fn report_local_alarm(&self, activate: bool, alarm: AlarmType) {
        if self.is_poisoned() {
            return;
        }
        if self.is_leader() {
            let action = if activate {
                AlarmAction::Activate
            } else {
                AlarmAction::Deactivate
            };
            let _ = self
                .propose(StateMachineCommand::Alarm {
                    action,
                    member_id: self.cfg.node_id,
                    alarm,
                })
                .await;
        } else {
            let alarm_u8 = match alarm {
                AlarmType::None => 0,
                AlarmType::NoSpace => 1,
                AlarmType::Corrupt => 2,
            };
            let _ = self.cluster_op_tx.try_send(ClusterOpReq::ReportAlarm {
                activate,
                alarm: alarm_u8,
            });
        }
    }

    /// Rotates WAL segment, commits a fresh full snapshot encrypted under the currently active
    /// encryption key (pruning stale-key snapshots), and synchronously purges old closed WAL segments.
    /// Invoked automatically on `SIGHUP` / hot key rotation and during `defragment()`.
    pub async fn rotate_encryption_storage(&self) -> NodeResult<()> {
        let wal = self.wal_ctrl.clone();
        tokio::task::spawn_blocking(move || wal.rotate_segment())
            .await
            .map_err(|_| NodeError::Canceled)??;

        // Wait briefly for any already-committed entries sealed into the rotated WAL segment
        // to apply so the new Full snapshot strictly covers them and purges the old WAL file.
        let target_commit = self.commit_index();
        if self.applied_index() < target_commit {
            let mut rx = self.applied_rx.clone();
            let _ = tokio::time::timeout(
                Duration::from_millis(500),
                rx.wait_for(|&idx| idx >= target_commit || self.is_poisoned()),
            )
            .await;
        }

        let (tx, rx) = oneshot::channel();
        if self.defrag_snap_tx.send((true, tx)).await.is_ok() {
            let _ = rx.await;
        }
        Ok(())
    }

    /// Runs crash-atomic online backend defragmentation:
    /// 1. Releases emergency disk reserve ballast so full-disk self-healing never deadlocks.
    /// 2. Rewrites live cold records into fresh synced segments (under the active encryption key
    ///    when Encryption-at-Rest is enabled; old segments kept intact until snapshot commits).
    /// 3. If Encryption-at-Rest is enabled, rotates the active WAL segment so old-key WAL records
    ///    are sealed before snapshot commit.
    /// 4. Atomically commits a fresh post-defrag local full snapshot pointing ONLY to new segments
    ///    (pruning stale-key snapshots and synchronously purging covered WAL segments).
    /// 5. Immediately reclaims obsolete cold segments, trims caches, refreshes RSS & disk space.
    /// 6. Auto-disarms `NOSPACE` when quota, disk watermark, AND memory redline all recover.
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

        let has_encryption = self.encryption.is_some();
        if has_encryption {
            let wal = self.wal_ctrl.clone();
            let _ = tokio::task::spawn_blocking(move || wal.rotate_segment()).await;
            let target_commit = self.commit_index();
            if self.applied_index() < target_commit {
                let mut rx = self.applied_rx.clone();
                let _ = tokio::time::timeout(
                    Duration::from_millis(500),
                    rx.wait_for(|&idx| idx >= target_commit || self.is_poisoned()),
                )
                .await;
            }
        }

        // Commit a fresh full local snapshot atomically BEFORE old segments are deleted!
        let (tx, rx) = oneshot::channel();
        if self.defrag_snap_tx.send((has_encryption, tx)).await.is_ok() {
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
        let rss = effective_memory_usage_bytes(self.mvcc.memory_budget_bytes());
        self.mvcc.update_process_rss(rss);
        self.metrics.process_rss_bytes.store(rss, Ordering::Relaxed);
        self.metrics
            .paged_index_blocks
            .store(self.mvcc.paged_block_count() as u64, Ordering::Relaxed);
        let new_size = self.mvcc.approx_db_size();

        // Auto-disarm THIS node's own NOSPACE alarm (NEVER member_id=0, which would clear
        // another member's active alarm!) via internal authenticated Raft/peer channel.
        if self
            .mvcc
            .has_alarm_for_member(self.cfg.node_id, AlarmType::NoSpace)
        {
            let below_quota = self
                .cfg
                .effective_quota_bytes()
                .is_none_or(|q| new_size < q);
            let disk_ok = !self.disk_guard.is_low_space();
            let mem_ok = self.mvcc.is_memory_redline_recovered();
            if below_quota && disk_ok && mem_ok {
                self.report_local_alarm(false, AlarmType::NoSpace).await;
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
        if !self.is_leader() || self.is_draining() || self.is_poisoned() {
            return Err(cmd);
        }
        let req = ProposalReq {
            cmd,
            pre_encoded: None,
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

    /// Non-blocking zero-spawn Follower-to-Leader binary proposal forward directly from the
    /// HTTP/2 connection loop over the persistent `KVPX` peer socket.
    /// `auth_rev` carries `self.mvcc.auth_revision()` captured after local RBAC validation when
    /// Auth/RBAC is enabled (`0` when Auth is disabled).
    #[inline]
    pub fn try_forward_propose_direct(
        &self,
        cmd: StateMachineCommand,
        auth_rev: u64,
        stream_id: u32,
        tx: mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
    ) -> Result<(), StateMachineCommand> {
        if !self.can_peer_forward_writes() {
            return Err(cmd);
        }
        let req = ForwardWriteReq {
            cmd,
            auth_rev,
            stream_id,
            tx,
        };
        match self.forward_tx.try_send(req) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(r)) | Err(mpsc::error::TrySendError::Closed(r)) => {
                Err(r.cmd)
            }
        }
    }

    /// Proposes a deterministic write command through pipelined Raft.
    pub async fn propose(&self, cmd: StateMachineCommand) -> NodeResult<CommandResult> {
        if self.is_poisoned() {
            return Err(NodeError::Storage(kvox_storage::StorageError::Io(
                std::io::Error::other("node poisoned after persistence failure"),
            )));
        }
        if !self.is_leader() {
            return Err(NodeError::Consensus(ConsensusError::NotLeader {
                leader_id: self.leader_id(),
            }));
        }
        let (tx, rx) = oneshot::channel();
        self.proposal_tx
            .try_send(ProposalReq {
                cmd,
                pre_encoded: None,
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
        if self.is_poisoned() {
            return Err(NodeError::Storage(kvox_storage::StorageError::Io(
                std::io::Error::other("node poisoned after persistence failure"),
            )));
        }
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

    /// Ensures a linearizable read barrier on the leader (always uses quorum `ReadIndex` on
    /// multi-node clusters so there is never an unverified lease window after returning).
    pub async fn linearizable_barrier(&self) -> NodeResult<()> {
        if self.is_poisoned() {
            return Err(NodeError::Storage(kvox_storage::StorageError::Io(
                std::io::Error::other("node poisoned after persistence failure"),
            )));
        }
        if !self.is_leader() {
            return Err(NodeError::Consensus(ConsensusError::NotLeader {
                leader_id: self.leader_id(),
            }));
        }
        let (confirmed_term, required_index) = self.request_read_index().await?;
        self.wait_applied_for_read(required_index, confirmed_term, true)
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

    pub async fn transfer_leader_for_remove(&self, id: NodeId) -> NodeResult<()> {
        let (tx, rx) = oneshot::channel();
        self.cluster_op_tx
            .try_send(ClusterOpReq::TransferForSelfRemove { id, reply: tx })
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

#[cfg(test)]
mod tests;
