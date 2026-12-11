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
    effective_memory_usage_bytes, ColdLogConfig, DiskColdLog, GroupCommitWal, IoPacer, Snapshot,
    SnapshotKind, SnapshotStore, WalConfig, WalCurpSpec, WalEntry, WalEntryReader, WalHardState,
    WalMetrics, WalRecord,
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

/// Maximum number of concurrent unbroadcast Raft §6.4 `ReadIndex` rounds pipelined in flight
/// on a Leader (each round strictly seals BEFORE heartbeat broadcast and assigns a unique
/// monotonically increasing `read_round` — never reusing an already-sent heartbeat!).
const MAX_LEADER_INFLIGHT_READ_ROUNDS: usize = 1;
/// Followers keep 1 in-flight `ReadIndexReq` to coalesce all local follower reads into O(1)
/// cross-node RPCs per RTT.
const MAX_FOLLOWER_INFLIGHT_READ_ROUNDS: usize = 1;

const FWD_STATUS_OK: u8 = 0;
const FWD_STATUS_NOT_LEADER: u8 = 1;
const FWD_STATUS_NO_SPACE: u8 = 2;
const FWD_STATUS_RETRYABLE: u8 = 3;
const FWD_STATUS_LEASE_NOT_FOUND: u8 = 4;
const FWD_STATUS_KEY_NOT_FOUND: u8 = 5;
const FWD_STATUS_CODEC: u8 = 6;
const FWD_STATUS_COMPACTED: u8 = 7;
const FWD_STATUS_FUTURE_REV: u8 = 8;
const FWD_STATUS_CANCELED: u8 = 9;
const FWD_STATUS_EMPTY_KEY: u8 = 10;
const FWD_STATUS_VALUE_PROVIDED: u8 = 11;
const FWD_STATUS_LEASE_PROVIDED: u8 = 12;
const FWD_STATUS_TOO_MANY_OPS: u8 = 13;
const FWD_STATUS_DUP_KEY_IN_TXN: u8 = 14;
const FWD_STATUS_INVALID_SORT: u8 = 15;
const FWD_STATUS_RESPONSE_TOO_LARGE: u8 = 16;

fn encode_forward_resp_fields(res: &NodeResult<CommandResult>) -> (u8, Bytes) {
    match res {
        Ok(cmd_res) => match cmd_res.encode_wire() {
            Some(b) => (FWD_STATUS_OK, b),
            None => (FWD_STATUS_CANCELED, Bytes::new()),
        },
        Err(NodeError::Consensus(ConsensusError::NotLeader { leader_id })) => (
            FWD_STATUS_NOT_LEADER,
            Bytes::copy_from_slice(&leader_id.unwrap_or(0).to_le_bytes()),
        ),
        Err(NodeError::Consensus(
            ConsensusError::LeaderNotReady | ConsensusError::TransferInProgress,
        )) => (FWD_STATUS_RETRYABLE, Bytes::new()),
        Err(NodeError::Mvcc(MvccError::NoSpace)) => (FWD_STATUS_NO_SPACE, Bytes::new()),
        Err(NodeError::Mvcc(MvccError::LeaseNotFound(id))) => (
            FWD_STATUS_LEASE_NOT_FOUND,
            Bytes::copy_from_slice(&id.to_le_bytes()),
        ),
        Err(NodeError::Mvcc(MvccError::KeyNotFound)) => (FWD_STATUS_KEY_NOT_FOUND, Bytes::new()),
        Err(NodeError::Mvcc(MvccError::Codec(msg))) => {
            (FWD_STATUS_CODEC, Bytes::copy_from_slice(msg.as_bytes()))
        }
        Err(NodeError::Mvcc(MvccError::Compacted(rev))) => (
            FWD_STATUS_COMPACTED,
            Bytes::copy_from_slice(&rev.to_le_bytes()),
        ),
        Err(NodeError::Mvcc(MvccError::FutureRev(rev))) => (
            FWD_STATUS_FUTURE_REV,
            Bytes::copy_from_slice(&rev.to_le_bytes()),
        ),
        Err(NodeError::Mvcc(MvccError::EmptyKey)) => (FWD_STATUS_EMPTY_KEY, Bytes::new()),
        Err(NodeError::Mvcc(MvccError::ValueProvided)) => (FWD_STATUS_VALUE_PROVIDED, Bytes::new()),
        Err(NodeError::Mvcc(MvccError::LeaseProvided)) => (FWD_STATUS_LEASE_PROVIDED, Bytes::new()),
        Err(NodeError::Mvcc(MvccError::TooManyOps)) => (FWD_STATUS_TOO_MANY_OPS, Bytes::new()),
        Err(NodeError::Mvcc(MvccError::DuplicateKeyInTxn)) => {
            (FWD_STATUS_DUP_KEY_IN_TXN, Bytes::new())
        }
        Err(NodeError::Mvcc(MvccError::InvalidSortOption)) => {
            (FWD_STATUS_INVALID_SORT, Bytes::new())
        }
        Err(NodeError::Mvcc(MvccError::ResponseTooLarge(sz))) => (
            FWD_STATUS_RESPONSE_TOO_LARGE,
            Bytes::copy_from_slice(&(*sz as u64).to_le_bytes()),
        ),
        Err(_) => (FWD_STATUS_CANCELED, Bytes::new()),
    }
}

fn decode_forward_resp(status: u8, payload: Bytes) -> NodeResult<CommandResult> {
    match status {
        FWD_STATUS_OK => CommandResult::decode_wire(payload).map_err(NodeError::Mvcc),
        FWD_STATUS_NOT_LEADER => {
            let lid = if payload.len() >= 8 {
                let id = u64::from_le_bytes(payload[..8].try_into().unwrap_or([0; 8]));
                if id == 0 {
                    None
                } else {
                    Some(id)
                }
            } else {
                None
            };
            Err(NodeError::Consensus(ConsensusError::NotLeader {
                leader_id: lid,
            }))
        }
        FWD_STATUS_NO_SPACE => Err(NodeError::Mvcc(MvccError::NoSpace)),
        FWD_STATUS_RETRYABLE => Err(NodeError::Consensus(ConsensusError::LeaderNotReady)),
        FWD_STATUS_LEASE_NOT_FOUND => {
            let id = if payload.len() >= 8 {
                i64::from_le_bytes(payload[..8].try_into().unwrap_or([0; 8]))
            } else {
                0
            };
            Err(NodeError::Mvcc(MvccError::LeaseNotFound(id)))
        }
        FWD_STATUS_KEY_NOT_FOUND => Err(NodeError::Mvcc(MvccError::KeyNotFound)),
        FWD_STATUS_CODEC => Err(NodeError::Mvcc(MvccError::Codec(
            String::from_utf8_lossy(&payload).into_owned(),
        ))),
        FWD_STATUS_COMPACTED => {
            let rev = if payload.len() >= 8 {
                i64::from_le_bytes(payload[..8].try_into().unwrap_or([0; 8]))
            } else {
                0
            };
            Err(NodeError::Mvcc(MvccError::Compacted(rev)))
        }
        FWD_STATUS_FUTURE_REV => {
            let rev = if payload.len() >= 8 {
                i64::from_le_bytes(payload[..8].try_into().unwrap_or([0; 8]))
            } else {
                0
            };
            Err(NodeError::Mvcc(MvccError::FutureRev(rev)))
        }
        FWD_STATUS_EMPTY_KEY => Err(NodeError::Mvcc(MvccError::EmptyKey)),
        FWD_STATUS_VALUE_PROVIDED => Err(NodeError::Mvcc(MvccError::ValueProvided)),
        FWD_STATUS_LEASE_PROVIDED => Err(NodeError::Mvcc(MvccError::LeaseProvided)),
        FWD_STATUS_TOO_MANY_OPS => Err(NodeError::Mvcc(MvccError::TooManyOps)),
        FWD_STATUS_DUP_KEY_IN_TXN => Err(NodeError::Mvcc(MvccError::DuplicateKeyInTxn)),
        FWD_STATUS_INVALID_SORT => Err(NodeError::Mvcc(MvccError::InvalidSortOption)),
        FWD_STATUS_RESPONSE_TOO_LARGE => {
            let sz = if payload.len() >= 8 {
                u64::from_le_bytes(payload[..8].try_into().unwrap_or([0; 8])) as usize
            } else {
                0
            };
            Err(NodeError::Mvcc(MvccError::ResponseTooLarge(sz)))
        }
        _ => Err(NodeError::Canceled),
    }
}

pub enum DirectProposalReply {
    Oneshot(oneshot::Sender<NodeResult<CommandResult>>),
    Callback {
        stream_id: u32,
        tx: mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
    },
    /// Zero-copy binary peer forward reply emitted directly from Leader's `RaftDriver`.
    PeerForward {
        to: NodeId,
        req_id: u64,
    },
}

impl DirectProposalReply {
    fn send_with_transport(
        self,
        self_id: NodeId,
        term: u64,
        res: NodeResult<CommandResult>,
        transport: &PeerTransport,
    ) {
        match self {
            Self::Oneshot(tx) => {
                let _ = tx.send(res);
            }
            Self::Callback { stream_id, tx } => {
                let _ = tx.try_send((stream_id, term, res));
            }
            Self::PeerForward { to, req_id } => {
                let (status, payload) = encode_forward_resp_fields(&res);
                transport.send(OutboundMessage {
                    to,
                    msg: RaftMessage::ForwardProposeResp {
                        from: self_id,
                        req_id,
                        term,
                        status,
                        payload,
                    },
                });
            }
        }
    }
}

struct ProposalReq {
    cmd: StateMachineCommand,
    pre_encoded: Option<Bytes>,
    propose_id: Option<ProposeId>,
    reply: DirectProposalReply,
}

struct ForwardWriteReq {
    cmd: StateMachineCommand,
    stream_id: u32,
    tx: mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
}

struct PendingForwardedWrite {
    stream_id: u32,
    tx: mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
    term: u64,
    sent_at: Instant,
}

/// Per-generation completion slot shared by all concurrent readers coalesced into ONE
/// unbroadcast Raft §6.4 `ReadIndex` quorum heartbeat round.
///
/// Zero thundering herd: resolving generation `K` ONLY wakes tasks waiting on generation `K`
/// (never waking generation `K + 1` waiters), with zero `RwLock` or per-read allocations!
pub struct ReadBatchSlot {
    /// 0 = pending, 1 = quorum confirmed, 2 = failed (step-down / LeaderNotReady / shutdown)
    state: AtomicU8,
    term: AtomicU64,
    read_index: AtomicU64,
    notify: tokio::sync::Notify,
}

impl ReadBatchSlot {
    #[inline]
    fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
            term: AtomicU64::new(0),
            read_index: AtomicU64::new(0),
            notify: tokio::sync::Notify::new(),
        }
    }

    #[inline]
    fn complete_ok(&self, term: u64, read_index: LogIndex) {
        self.term.store(term, Ordering::Relaxed);
        self.read_index.store(read_index, Ordering::Relaxed);
        self.state.store(1, Ordering::Release);
        self.notify.notify_waiters();
    }

    #[inline]
    fn fail(&self) {
        self.state.store(2, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Non-blocking status check: returns `None` while pending, `Some(Ok((term, read_index)))`
    /// once quorum-confirmed, or `Some(Err(()))` if invalidated.
    #[inline]
    pub fn poll_ready(&self) -> Option<Result<(u64, LogIndex), ()>> {
        match self.state.load(Ordering::Acquire) {
            0 => None,
            1 => Some(Ok((
                self.term.load(Ordering::Relaxed),
                self.read_index.load(Ordering::Relaxed),
            ))),
            _ => Some(Err(())),
        }
    }

    /// Returns a `Notified` future for race-free waiting inside a connection event loop.
    #[inline]
    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    pub async fn wait(&self) -> Option<(u64, LogIndex)> {
        loop {
            if let Some(res) = self.poll_ready() {
                return res.ok();
            }
            let notified = self.notify.notified();
            if let Some(res) = self.poll_ready() {
                return res.ok();
            }
            notified.await;
        }
    }
}

struct ReadHubInner {
    /// Current UNBROADCAST slot that newly arriving reads enroll into.
    /// Strict Raft §6.4 Invariant: NO heartbeat for `staged_slot` has been broadcast yet;
    /// `RaftDriver` MUST seal & replace `staged_slot` BEFORE recording `commit_index`
    /// and broadcasting the quorum heartbeat for the sealed slot.
    staged_slot: Option<Arc<ReadBatchSlot>>,
    staged_count: usize,
    staged_enrolls: usize,
    notified: bool,
}

/// Zero-thundering-herd Batched `ReadIndex` coalescer (strictly Raft §6.4 compliant).
///
/// Coalesces all concurrent reads arriving BEFORE the next quorum heartbeat hits the wire into
/// a single shared `Arc<ReadBatchSlot>` (one allocation per entire batch of 64–128 reads),
/// guaranteeing a read arriving AFTER a heartbeat was sent ALWAYS waits for a brand-new round.
pub struct ReadIndexHub {
    inner: parking_lot::Mutex<ReadHubInner>,
    staged_count_atomic: AtomicUsize,
    staged_enrolls_atomic: AtomicUsize,
    driver_notify: tokio::sync::Notify,
}

impl ReadIndexHub {
    fn new() -> Self {
        Self {
            inner: parking_lot::Mutex::new(ReadHubInner {
                staged_slot: None,
                staged_count: 0,
                staged_enrolls: 0,
                notified: false,
            }),
            staged_count_atomic: AtomicUsize::new(0),
            staged_enrolls_atomic: AtomicUsize::new(0),
            driver_notify: tokio::sync::Notify::new(),
        }
    }

    /// Enrolls `count` concurrent reads into the next UNBROADCAST generation slot.
    #[inline]
    pub fn enroll_batch(&self, count: usize) -> Arc<ReadBatchSlot> {
        let mut g = self.inner.lock();
        let slot = match g.staged_slot {
            Some(ref existing) => Arc::clone(existing),
            None => {
                let fresh = Arc::new(ReadBatchSlot::new());
                g.staged_slot = Some(Arc::clone(&fresh));
                fresh
            }
        };
        g.staged_count = g.staged_count.saturating_add(count.max(1));
        g.staged_enrolls = g.staged_enrolls.saturating_add(1);
        self.staged_count_atomic
            .store(g.staged_count, Ordering::Release);
        self.staged_enrolls_atomic
            .store(g.staged_enrolls, Ordering::Release);
        let should_notify = !g.notified;
        if should_notify {
            g.notified = true;
        }
        drop(g);
        if should_notify {
            self.driver_notify.notify_one();
        }
        slot
    }

    #[inline]
    pub fn has_staged(&self) -> bool {
        self.staged_count_atomic.load(Ordering::Acquire) > 0
    }

    #[inline]
    pub fn staged_count(&self) -> usize {
        self.staged_count_atomic.load(Ordering::Acquire)
    }

    #[inline]
    pub fn staged_enrolls(&self) -> usize {
        self.staged_enrolls_atomic.load(Ordering::Acquire)
    }

    /// Atomically seals all reads currently waiting in `staged_slot` and resets `staged_slot`
    /// to `None` so any subsequent read is guaranteed to wait for a future heartbeat round.
    #[inline]
    fn seal_staged(&self) -> Option<(Arc<ReadBatchSlot>, usize)> {
        let mut g = self.inner.lock();
        let slot = g.staged_slot.take()?;
        let count = g.staged_count;
        g.staged_count = 0;
        g.staged_enrolls = 0;
        g.notified = false;
        self.staged_count_atomic.store(0, Ordering::Release);
        self.staged_enrolls_atomic.store(0, Ordering::Release);
        Some((slot, count))
    }

    fn fail_staged(&self) {
        let slot = {
            let mut g = self.inner.lock();
            g.staged_count = 0;
            g.staged_enrolls = 0;
            g.notified = false;
            self.staged_count_atomic.store(0, Ordering::Release);
            self.staged_enrolls_atomic.store(0, Ordering::Release);
            g.staged_slot.take()
        };
        if let Some(s) = slot {
            s.fail();
        }
    }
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
    /// Validates `--strict-reconfig-check` for removing the current leader (`id == self`) and
    /// transfers leadership to the healthiest voting follower so single-step `RemoveNode(leader)`
    /// never stalls a 2→1 or 4→3 cluster.
    TransferForSelfRemove {
        id: NodeId,
        reply: oneshot::Sender<NodeResult<()>>,
    },
    /// Follower-to-leader internal alarm report (activated/disarmed strictly for `self.cfg.node_id`).
    ReportAlarm { activate: bool, alarm: u8 },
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
    /// `true` iff this node is Leader AND has committed its `term_start_index` entry in `current_term`.
    pub term_ready: AtomicBool,
    /// `true` iff this node is a Voting Follower connected to a Leader supporting Raft §6.4
    /// Follower-local `ReadIndex` (`PEER_FEAT_FOLLOWER_READ_INDEX`).
    pub follower_read_ready: AtomicBool,
    /// `true` iff this node is a Voting Follower connected to a Leader supporting zero-copy
    /// binary proposal forwarding (`PEER_FEAT_PEER_FORWARD`).
    pub peer_forward_ready: AtomicBool,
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
    /// Set fail-closed if WAL or snapshot persistence fails; stops Raft and rejects all RPCs.
    pub persist_poisoned: AtomicBool,
    pub cluster_config: RwLock<ClusterConfig>,
    pub peer_tls_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    pub peer_tls_connector: Option<Arc<ReloadableTlsConnector>>,

    proposal_tx: mpsc::Sender<ProposalReq>,
    forward_tx: mpsc::Sender<ForwardWriteReq>,
    pub read_hub: Arc<ReadIndexHub>,
    curp_tx: mpsc::Sender<CurpReq>,
    cluster_op_tx: mpsc::Sender<ClusterOpReq>,
    defrag_snap_tx: mpsc::Sender<oneshot::Sender<NodeResult<()>>>,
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

        let wal_dir = cfg.data_dir.join("wal");
        let snap_dir = cfg.data_dir.join("snap");
        let cold_dir = cfg.data_dir.join("cold");

        let mut wal_cfg = WalConfig::new(wal_dir, cfg.wal_sync_mode);
        wal_cfg.segment_size = cfg.wal_segment_size;
        let pacer = Arc::clone(&wal_cfg.pacer);

        // Open SnapshotStore FIRST so we can scan the exact set of cold segments pinned by
        // the durable on-disk snapshot chain BEFORE opening DiskColdLog:
        // - Segments referenced by durable snapshots undergo strict CRC32C bit-rot checks.
        // - Unreferenced newer cold segments tolerate power-loss tail truncation (WAL replays them).
        let snap_store = SnapshotStore::open(snap_dir, cfg.wal_sync_mode)?;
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
            return Err(NodeError::Mvcc(MvccError::PermissionDenied));
        }
        if prev_kv
            && !self
                .mvcc
                .auth_is_range_permitted(&id.username, key, &[], false)
        {
            return Err(NodeError::Mvcc(MvccError::PermissionDenied));
        }
        if lease != 0 {
            if let Some(info) = self.mvcc.lease_info(lease) {
                for lk in &info.keys {
                    if !self
                        .mvcc
                        .auth_is_range_permitted(&id.username, lk, &[], true)
                    {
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
            return Err(NodeError::Mvcc(MvccError::PermissionDenied));
        }
        if prev_kv
            && !self
                .mvcc
                .auth_is_range_permitted(&id.username, key, range_end, false)
        {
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
    #[inline]
    pub fn try_forward_propose_direct(
        &self,
        cmd: StateMachineCommand,
        stream_id: u32,
        tx: mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
    ) -> Result<(), StateMachineCommand> {
        if !self.can_peer_forward_writes() {
            return Err(cmd);
        }
        let req = ForwardWriteReq { cmd, stream_id, tx };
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

type CurpSyncWaiter = oneshot::Sender<NodeResult<(u64, CommandResult)>>;

struct SnapDoneMsg {
    snap_idx: LogIndex,
    is_full: bool,
    succeeded: bool,
    error_msg: Option<String>,
    referenced_segs: FxHashSet<u32>,
    notifies: Vec<oneshot::Sender<NodeResult<()>>>,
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

enum ChunkWriteCmd {
    Write {
        data: Bytes,
        next_offset: u64,
        send_ms: u64,
    },
    Finish {
        data: Bytes,
        f_hs: HardState,
        f_cid: u64,
        send_ms: u64,
    },
    Abort,
}

struct StreamChunkWritten {
    snapshot_id: u64,
    leader_id: NodeId,
    next_offset: u64,
    send_ms: u64,
    ok: bool,
}

struct IncomingStreamSnap {
    snapshot_id: u64,
    expected_offset: u64,
    cmd_tx: crossbeam_channel::Sender<ChunkWriteCmd>,
}

impl Drop for IncomingStreamSnap {
    fn drop(&mut self) {
        let _ = self.cmd_tx.try_send(ChunkWriteCmd::Abort);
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
    staged: Option<StagedRestore>,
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
    fatal_tx: watch::Sender<Option<String>>,
    applied_tx: watch::Sender<LogIndex>,
    applied_index: LogIndex,
    last_snapshot_index: LogIndex,
    last_full_snap_index: LogIndex,
    deltas_since_full: usize,
    next_snapshot_at: LogIndex,
    snapshot_in_progress: bool,
    /// Strict fence while a received streaming snapshot is staging & persisting to disk:
    /// pauses applying committed AppendEntries, blocks concurrent snapshots & duplicate restores.
    stream_restore_in_progress: bool,
    /// `(leader_id, snapshot_id, received_bytes, send_ms)` for periodic progress keepalives.
    stream_restore_keepalive: Option<(NodeId, u64, u64, u64)>,
    paused_apply_entries: Vec<LogEntry>,
    pending_defrag_snaps: Vec<oneshot::Sender<NodeResult<()>>>,
    snap_done_tx: mpsc::Sender<SnapDoneMsg>,
    stream_send_done_tx: mpsc::Sender<StreamSendDone>,
    stream_recv_done_tx: mpsc::Sender<StreamRecvDone>,
    stream_chunk_written_tx: mpsc::Sender<StreamChunkWritten>,
    stream_snap_senders: FxHashMap<u64, mpsc::Sender<StreamChunkAck>>,
    next_stream_snap_id: u64,
    incoming_stream_snap: Option<IncomingStreamSnap>,
    last_submitted_batch_id: u64,
    last_persisted_batch_id: u64,
    staged_proposals: Vec<ProposalReq>,
    /// Tracks total active write concurrency (`pending_proposals + staged_proposals`,
    /// measured cleanly as disjoint sets when WAL finishes), preventing C/2 double-half-wave
    /// oscillation while keeping concurrency < 8 at 0µs added delay.
    estimated_concurrency: usize,
    coalesce_deadline: Option<tokio::time::Instant>,
    /// Submit timestamps of in-flight WAL persist batches for EWMA sync-latency measurement.
    wal_submit_ts: VecDeque<(u64, Instant)>,
    /// Smoothed WAL sync latency in microseconds (bypasses `F_FULLFSYNC` coalesce stalls when
    /// running on fast NVMe or `--wal-sync-mode=fsync`).
    avg_wal_sync_us: u64,

    /// In-flight Leader proposals indexed by Raft log index: `(reply, cached_decoded_cmd)` so
    /// Leader `apply_committed_entries` moves the already-decoded command with ZERO second decode!
    pending_proposals: FxHashMap<LogIndex, (DirectProposalReply, Option<StateMachineCommand>)>,
    /// In-flight Follower-to-Leader binary forwarded writes keyed by local `req_id`.
    pending_forwarded_writes: FxHashMap<u64, PendingForwardedWrite>,
    next_forward_req_id: u64,
    pending_conf_changes: FxHashMap<LogIndex, PendingConfReply>,
    pending_move_leader: Option<(
        NodeId,
        tokio::time::Instant,
        oneshot::Sender<NodeResult<()>>,
    )>,
    /// Active in-flight coalesced `ReadIndex` rounds `(read_id, slot, term, batch_count)` in strict FIFO
    /// order (strictly 1 active round per node -> `O(1)` heartbeats per RTT across all 3 nodes!).
    inflight_read_batches: VecDeque<(u64, Arc<ReadBatchSlot>, u64, usize)>,
    /// True active read concurrency (`inflight_read_count + staged_count`, measured cleanly as
    /// disjoint sets right before `resolve_ready_read_batches` wakes clients), eliminating `C/2`
    /// two-half-wave oscillation on `conns=16` while keeping `< 16` at strictly `0µs`.
    est_read_concurrency: usize,
    /// Per-index deterministic MVCC revision deltas for unapplied Leader log entries
    /// `(log_index, Some(delta) | None)` — enables concurrent disjoint CURP fast-path
    /// speculative revisions AND instant self-healing as soon as any conflicting entry commits.
    unapplied_rev_deltas: VecDeque<(LogIndex, Option<i64>)>,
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
        mut forward_rx: mpsc::Receiver<ForwardWriteReq>,
        mut curp_rx: mpsc::Receiver<CurpReq>,
        mut cluster_op_rx: mpsc::Receiver<ClusterOpReq>,
        mut inbound_rx: mpsc::Receiver<RaftMessage>,
        mut persist_done_rx: mpsc::Receiver<Result<u64, String>>,
        mut snap_done_rx: mpsc::Receiver<SnapDoneMsg>,
        mut defrag_snap_rx: mpsc::Receiver<oneshot::Sender<NodeResult<()>>>,
        mut stream_send_done_rx: mpsc::Receiver<StreamSendDone>,
        mut stream_recv_done_rx: mpsc::Receiver<StreamRecvDone>,
        mut stream_chunk_written_rx: mpsc::Receiver<StreamChunkWritten>,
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

                persist_res = persist_done_rx.recv() => {
                    match persist_res {
                        Some(Ok(batch_id)) => {
                            let mut max_id = batch_id;
                            let mut fatal_err: Option<String> = None;
                            while let Ok(next) = persist_done_rx.try_recv() {
                                match next {
                                    Ok(next_id) => {
                                        if next_id > max_id {
                                            max_id = next_id;
                                        }
                                    }
                                    Err(e) => {
                                        fatal_err = Some(e);
                                        break;
                                    }
                                }
                            }
                            if let Some(reason) = fatal_err {
                                self.enter_fatal_persist_failure(&reason);
                                break;
                            }
                            if max_id > self.last_persisted_batch_id {
                                self.last_persisted_batch_id = max_id;
                            }
                            let mut latest_sync_us: Option<u64> = None;
                            while let Some(&(bid, ts)) = self.wal_submit_ts.front() {
                                if bid <= max_id {
                                    self.wal_submit_ts.pop_front();
                                    latest_sync_us = Some(ts.elapsed().as_micros() as u64);
                                } else {
                                    break;
                                }
                            }
                            if let Some(us) = latest_sync_us {
                                self.avg_wal_sync_us = (self.avg_wal_sync_us * 3 + us) / 4;
                            }
                            let now = self.node.clock.now_ms();
                            while self.staged_proposals.len() < 4096 {
                                match proposal_rx.try_recv() {
                                    Ok(r) => self.staged_proposals.push(r),
                                    Err(_) => break,
                                }
                            }
                            // Measure exact disjoint concurrency BEFORE `on_persisted` + `process_ready`
                            // replies to `pending_proposals`: `pending_proposals` (not yet replied)
                            // and `staged_proposals` (arrived while WAL was busy) are 100% disjoint!
                            let in_system =
                                self.pending_proposals.len() + self.staged_proposals.len();
                            if in_system > 0 {
                                if in_system >= self.estimated_concurrency {
                                    self.estimated_concurrency = in_system;
                                } else {
                                    self.estimated_concurrency =
                                        (self.estimated_concurrency * 3 + in_system) / 4;
                                }
                            }
                            self.core.on_persisted(max_id, now);
                            // Apply & reply to the just-persisted wave FIRST so awakened clients
                            // immediately race back into the next wave before we start waiting!
                            self.process_ready(now);
                            if self.node.is_poisoned() {
                                break;
                            }
                            while self.staged_proposals.len() < 4096 {
                                match proposal_rx.try_recv() {
                                    Ok(r) => self.staged_proposals.push(r),
                                    Err(_) => break,
                                }
                            }
                            if self.last_persisted_batch_id >= self.last_submitted_batch_id
                                && !self.staged_proposals.is_empty()
                            {
                                let prev_len = self.staged_proposals.len();
                                self.maybe_flush_or_arm_coalesce(now);
                                if self.staged_proposals.len() < prev_len {
                                    self.process_ready(now);
                                    if self.node.is_poisoned() {
                                        break;
                                    }
                                }
                            }
                        }
                        Some(Err(reason)) => {
                            self.enter_fatal_persist_failure(&reason);
                            break;
                        }
                        None => {
                            if !*shutdown.borrow() {
                                self.enter_fatal_persist_failure("WAL acknowledgement thread terminated unexpectedly");
                            }
                            break;
                        }
                    }
                }

                Some(msg) = inbound_rx.recv() => {
                    let now = self.node.clock.now_ms();
                    let had_pending = !self.pending_proposals.is_empty();
                    self.handle_inbound_msg(msg, now);
                    for _ in 0..256 {
                        match inbound_rx.try_recv() {
                            Ok(m) => self.handle_inbound_msg(m, now),
                            Err(_) => break,
                        }
                    }
                    self.process_ready(now);
                    if self.node.is_poisoned() {
                        break;
                    }
                    // When an in-flight wave just committed & replied to all waiting clients while
                    // our local WAL is idle, immediately tighten any commit-gated coalesce deadline
                    // to 1200µs (or flush right now if returning clients already reached `target`).
                    if had_pending
                        && self.pending_proposals.is_empty()
                        && self.last_persisted_batch_id >= self.last_submitted_batch_id
                    {
                        while self.staged_proposals.len() < 4096 {
                            match proposal_rx.try_recv() {
                                Ok(r) => self.staged_proposals.push(r),
                                Err(_) => break,
                            }
                        }
                        if !self.staged_proposals.is_empty() {
                            let prev_len = self.staged_proposals.len();
                            self.maybe_flush_or_arm_coalesce(now);
                            if self.staged_proposals.len() < prev_len {
                                self.process_ready(now);
                                if self.node.is_poisoned() {
                                    break;
                                }
                            }
                        }
                    }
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

                Some(cw) = stream_chunk_written_rx.recv() => {
                    let now = self.node.clock.now_ms();
                    if cw.ok {
                        self.core.enqueue_outbound_requiring_hard_state(OutboundMessage {
                            to: cw.leader_id,
                            msg: RaftMessage::InstallSnapshotChunkResp {
                                term: self.core.term(),
                                from: self.node.cfg.node_id,
                                snapshot_id: cw.snapshot_id,
                                accepted: true,
                                next_offset: cw.next_offset,
                                done: false,
                                match_index: 0,
                                echo_send_ms: cw.send_ms,
                            },
                        });
                    } else {
                        if self
                            .incoming_stream_snap
                            .as_ref()
                            .is_some_and(|s| s.snapshot_id == cw.snapshot_id)
                        {
                            self.incoming_stream_snap = None;
                        }
                        self.core.enqueue_outbound_requiring_hard_state(OutboundMessage {
                            to: cw.leader_id,
                            msg: RaftMessage::InstallSnapshotChunkResp {
                                term: self.core.term(),
                                from: self.node.cfg.node_id,
                                snapshot_id: cw.snapshot_id,
                                accepted: false,
                                next_offset: 0,
                                done: true,
                                match_index: 0,
                                echo_send_ms: cw.send_ms,
                            },
                        });
                    }
                    self.process_ready(now);
                }

                Some(rdone) = stream_recv_done_rx.recv() => {
                    let now = self.node.clock.now_ms();
                    self.stream_restore_in_progress = false;
                    self.stream_restore_keepalive = None;
                    if rdone.succeeded {
                        if let Some(staged) = rdone.staged {
                            // Local V3 snapshot is ALREADY durably synced on disk -> atomically
                            // swap live MVCC state and pinned cold segments on the single apply thread!
                            self.node
                                .mvcc
                                .commit_staged_restore(staged, rdone.referenced_segs);
                        } else {
                            self.node.mvcc.set_pinned_snapshot_segs(rdone.referenced_segs);
                        }
                        self.node
                            .lease_tracker
                            .reset_all_from_store(&self.node.mvcc.list_leases_with_remaining());
                        self.node
                            .watch_hub
                            .on_snapshot_installed(self.node.mvcc.current_revision());
                        self.applied_index = rdone.last_included_index;
                        self.last_snapshot_index = rdone.last_included_index;
                        self.last_full_snap_index = rdone.last_included_index;
                        self.deltas_since_full = 0;
                        let _ = self.applied_tx.send(rdone.last_included_index);
                        // Compact RaftLog BEFORE purging WAL segments, and run WAL purge OFF kvox-raft!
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
                        let wal_purge = self.wal.clone();
                        let purge_idx = rdone.last_included_index;
                        tokio::task::spawn_blocking(move || {
                            let _ = wal_purge.purge_before(purge_idx);
                        });
                    } else {
                        self.core.enqueue_outbound_requiring_hard_state(OutboundMessage {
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
                    // Drain any committed entries buffered while restore was fenced!
                    let paused = std::mem::take(&mut self.paused_apply_entries);
                    if !paused.is_empty() {
                        self.apply_committed_entries(paused);
                    }
                    self.maybe_start_queued_defrag_snap();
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

                Some(first_fwd) = forward_rx.recv() => {
                    let now = self.node.clock.now_ms();
                    self.handle_local_forward_writes(first_fwd, &mut forward_rx);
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

                _ = self.node.read_hub.driver_notify.notified() => {
                    let now = self.node.clock.now_ms();
                    if self.maybe_launch_staged_reads(now) {
                        self.process_ready(now);
                    }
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
                        // Strict ordering invariant: compact in-memory RaftLog FIRST so no
                        // `WalEntryReader` pread can target purged WAL segments, THEN purge WAL
                        // asynchronously OFF the `kvox-raft` thread!
                        self.core.compact_log_only(done.snap_idx);
                        let wal_purge = self.wal.clone();
                        let purge_idx = done.snap_idx;
                        tokio::task::spawn_blocking(move || {
                            let _ = wal_purge.purge_before(purge_idx);
                        });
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
                        for tx in done.notifies {
                            let _ = tx.send(Ok(()));
                        }
                    } else {
                        let reason = done
                            .error_msg
                            .unwrap_or_else(|| "background local snapshot failed".into());
                        for tx in done.notifies {
                            let _ = tx.send(Err(NodeError::Storage(
                                kvox_storage::StorageError::Io(std::io::Error::other(reason.clone())),
                            )));
                        }
                    }
                    self.maybe_start_queued_defrag_snap();
                    self.maybe_trigger_local_snapshot();
                }

                Some(notify_tx) = defrag_snap_rx.recv() => {
                    if self.snapshot_in_progress || self.stream_restore_in_progress {
                        self.pending_defrag_snaps.push(notify_tx);
                    } else {
                        self.take_local_snapshot(true, vec![notify_tx]);
                    }
                }

                _ = tick_int.tick() => {
                    let now = self.node.clock.now_ms();
                    self.check_wall_clock_health(now);
                    self.core.tick(now);
                    if !self.pending_forwarded_writes.is_empty() {
                        let max_age = Duration::from_millis(
                            self.node.cfg.election_timeout_max_ms.saturating_mul(2).max(2_000),
                        );
                        let cur_term = self.core.term();
                        let cur_leader = self.core.leader_id();
                        let still_follower =
                            self.core.role() == Role::Follower && cur_leader.is_some();
                        // Allow a brief grace window across leadership handoffs so an already-sent
                        // `ForwardProposeResp(Ok | NotLeader)` arriving <1ms behind `TimeoutNow` /
                        // `AppendEntries(term+1)` still resolves cleanly without spurious errors.
                        let handoff_grace = Duration::from_millis(150);
                        let mut expired_keys = Vec::new();
                        for (&rid, pf) in &self.pending_forwarded_writes {
                            let age = pf.sent_at.elapsed();
                            if age >= max_age
                                || ((!still_follower || pf.term != cur_term)
                                    && age >= handoff_grace)
                            {
                                expired_keys.push(rid);
                            }
                        }
                        for rid in expired_keys {
                            if let Some(pf) = self.pending_forwarded_writes.remove(&rid) {
                                // Indeterminate after wire transmission -> Canceled (never double-execute!).
                                let _ = pf.tx.try_send((pf.stream_id, cur_term, Err(NodeError::Canceled)));
                            }
                        }
                    }

                    lease_tick_counter += 1;
                    if lease_tick_counter % 20 == 0 && self.core.is_leader() {
                        self.check_expired_leases(now);
                        self.check_lease_checkpoints(now);
                    }
                    // Server-side auto-compaction check (every 100ms for responsive tests & low overhead).
                    if lease_tick_counter % 10 == 0 && self.core.is_leader() {
                        self.maybe_run_auto_compaction(now);
                    }
                    // Evict cold persisted+applied RaftLog payloads to WAL pread if log RAM grows large.
                    if lease_tick_counter % 25 == 0 {
                        let max_hot_log = self.raft_log_hot_budget_bytes();
                        let freed = self
                            .core
                            .evict_cold_log_payloads(self.applied_index, max_hot_log);
                        if freed > 0
                            && (self.node.mvcc.is_soft_memory_pressure()
                                || (self.node.cfg.memory_budget_bytes > 0
                                    && freed >= 1024 * 1024))
                        {
                            kvox_storage::trim_process_allocator();
                        }
                    }
                    // Periodically announce our human-readable name & client URL to the leader
                    // when joining as a new learner/member or booting from `--initial-cluster`.
                    if lease_tick_counter % 10 == 0
                        && !self.core.is_leader()
                        && self.core.leader_id().is_some()
                    {
                        self.maybe_announce_self_attrs();
                    }
                    // Send periodic progress keepalives to leader while a large streamed
                    // snapshot is being restored & synced to disk (adaptive timeout!).
                    if lease_tick_counter % 200 == 0 && self.stream_restore_in_progress {
                        if let Some((lid, sid, off, sm)) = self.stream_restore_keepalive {
                            self.transport.send(OutboundMessage {
                                to: lid,
                                msg: RaftMessage::InstallSnapshotChunkResp {
                                    term: self.core.term(),
                                    from: self.node.cfg.node_id,
                                    snapshot_id: sid,
                                    accepted: true,
                                    next_offset: off,
                                    done: false,
                                    match_index: 0,
                                    echo_send_ms: sm,
                                },
                            });
                        }
                    }
                    self.process_ready(now);
                }
            }
        }
        // Wake any remaining read & forwarded-write waiters cleanly on shutdown,
        // and drain/sync the background cold-log flusher before process exit so no
        // unbuffered `F_NOCACHE` tail write is truncated mid-syscall on SIGTERM.
        self.fail_all_read_batches();
        self.fail_all_forwarded_writes(self.core.term());
        if let Err(e) = self.node.mvcc.cold_backend().sync() {
            tracing::warn!(
                node_id = self.node.cfg.node_id,
                error = %e,
                "cold-log sync during graceful shutdown returned error"
            );
        }
    }

    fn handle_local_forward_writes(
        &mut self,
        first: ForwardWriteReq,
        rx: &mut mpsc::Receiver<ForwardWriteReq>,
    ) {
        let mut batch = Vec::with_capacity(32);
        batch.push(first);
        while batch.len() < 256 {
            match rx.try_recv() {
                Ok(r) => batch.push(r),
                Err(_) => break,
            }
        }
        let self_id = self.node.cfg.node_id;
        let cur_term = self.core.term();
        let can_fwd = self.core.role() == Role::Follower
            && !self.core.is_learner()
            && self
                .core
                .leader_id()
                .is_some_and(|lid| self.transport.peer_supports_peer_forward(lid));
        let Some(leader_id) = self.core.leader_id().filter(|_| can_fwd) else {
            let lid = self.core.leader_id();
            for req in batch {
                let _ = req.tx.try_send((
                    req.stream_id,
                    cur_term,
                    Err(NodeError::Consensus(ConsensusError::NotLeader {
                        leader_id: lid,
                    })),
                ));
            }
            return;
        };
        for req in batch {
            let req_id = self.next_forward_req_id;
            self.next_forward_req_id = self.next_forward_req_id.wrapping_add(1).max(1);
            let data = req.cmd.encode();
            self.pending_forwarded_writes.insert(
                req_id,
                PendingForwardedWrite {
                    stream_id: req.stream_id,
                    tx: req.tx,
                    term: cur_term,
                    sent_at: Instant::now(),
                },
            );
            self.transport.send(OutboundMessage {
                to: leader_id,
                msg: RaftMessage::ForwardProposeReq {
                    from: self_id,
                    req_id,
                    data,
                },
            });
        }
    }

    fn fail_all_forwarded_writes(&mut self, term: u64) {
        for (_, pf) in self.pending_forwarded_writes.drain() {
            let _ = pf
                .tx
                .try_send((pf.stream_id, term, Err(NodeError::Canceled)));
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
                self.core
                    .enqueue_outbound_requiring_hard_state(OutboundMessage {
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
                self.core
                    .enqueue_outbound_requiring_hard_state(OutboundMessage {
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

        // Fence: never allow a second concurrent streaming snapshot install while a restore is
        // already staging/syncing to disk!
        if self.stream_restore_in_progress {
            if let Some((_lid, cur_sid, cur_off, _sm)) = self.stream_restore_keepalive {
                if cur_sid == snapshot_id {
                    // Retransmit of final chunk while restoring: reply non-terminal progress keepalive!
                    self.core
                        .enqueue_outbound_requiring_hard_state(OutboundMessage {
                            to: leader_id,
                            msg: RaftMessage::InstallSnapshotChunkResp {
                                term: self.core.term(),
                                from: self_id,
                                snapshot_id,
                                accepted: true,
                                next_offset: cur_off,
                                done: false,
                                match_index: 0,
                                echo_send_ms: send_ms,
                            },
                        });
                    return;
                }
            }
            self.core
                .enqueue_outbound_requiring_hard_state(OutboundMessage {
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

        let need_new = match &self.incoming_stream_snap {
            Some(cur) => cur.snapshot_id != snapshot_id || offset == 0,
            None => true,
        };
        if need_new {
            if offset != 0 {
                self.core
                    .enqueue_outbound_requiring_hard_state(OutboundMessage {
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
            // Abort any previous partial staging session cleanly off `kvox-raft`.
            self.incoming_stream_snap = None;
            let snap_dir = self.node.cfg.data_dir.join("snap");
            let path = snap_dir.join(format!(".recv-{snapshot_id}.tmp"));
            let (cmd_tx, cmd_rx) = crossbeam_channel::bounded::<ChunkWriteCmd>(8);
            let mvcc = Arc::clone(&self.node.mvcc);
            let snap_store = self.snap_store.clone();
            let pacer = Arc::clone(&self.pacer);
            let rate = self.node.cfg.snapshot_rate_bytes_per_sec;
            let written_tx = self.stream_chunk_written_tx.clone();
            let done_tx = self.stream_recv_done_tx.clone();
            let f_term = term;
            let f_leader = leader_id;
            let f_snap_id = snapshot_id;
            let f_idx = last_included_index;
            let f_sterm = last_included_term;

            // Dedicated blocking writer + atomic staged restore worker (zero file I/O on kvox-raft!).
            tokio::task::spawn_blocking(move || {
                let _ = fs::create_dir_all(&snap_dir);
                let mut file = match OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&path)
                {
                    Ok(f) => f,
                    Err(e) => {
                        tracing::error!(f_snap_id, error = %e, "failed to create streaming snapshot staging file");
                        if let Ok(cmd) = cmd_rx.recv() {
                            match cmd {
                                ChunkWriteCmd::Write { send_ms, .. } => {
                                    let _ = written_tx.blocking_send(StreamChunkWritten {
                                        snapshot_id: f_snap_id,
                                        leader_id: f_leader,
                                        next_offset: 0,
                                        send_ms,
                                        ok: false,
                                    });
                                }
                                ChunkWriteCmd::Finish { send_ms, .. } => {
                                    let _ = done_tx.blocking_send(StreamRecvDone {
                                        term: f_term,
                                        leader_id: f_leader,
                                        snapshot_id: f_snap_id,
                                        last_included_index: f_idx,
                                        last_included_term: f_sterm,
                                        snap_pids: Vec::new(),
                                        snap_cc: None,
                                        referenced_segs: FxHashSet::default(),
                                        staged: None,
                                        send_ms,
                                        succeeded: false,
                                    });
                                }
                                ChunkWriteCmd::Abort => {}
                            }
                        }
                        let _ = fs::remove_file(&path);
                        return;
                    }
                };

                while let Ok(cmd) = cmd_rx.recv() {
                    match cmd {
                        ChunkWriteCmd::Write {
                            data,
                            next_offset,
                            send_ms,
                        } => {
                            let ok = file.write_all(&data).is_ok();
                            let _ = written_tx.blocking_send(StreamChunkWritten {
                                snapshot_id: f_snap_id,
                                leader_id: f_leader,
                                next_offset,
                                send_ms,
                                ok,
                            });
                            if !ok {
                                break;
                            }
                        }
                        ChunkWriteCmd::Finish {
                            data,
                            f_hs,
                            f_cid,
                            send_ms,
                        } => {
                            type RestoredPayload = (
                                Vec<ProposeId>,
                                Option<ClusterConfig>,
                                FxHashSet<u32>,
                                StagedRestore,
                            );
                            let res: std::io::Result<RestoredPayload> = (|| {
                                if !data.is_empty() {
                                    file.write_all(&data)?;
                                }
                                file.flush()?;
                                drop(file);
                                let f = File::open(&path)?;
                                let mut br = BufReader::with_capacity(64 * 1024, f);
                                let (mut meta, prefix) = read_snapshot_envelope_v3_header(&mut br)?;
                                meta.hard_state = Some(f_hs);
                                meta.cluster_id = meta.cluster_id.or(Some(f_cid));
                                let mut app_reader = Cursor::new(prefix).chain(br);
                                // Stage restore OFF-LINE without mutating live MvccStore!
                                let staged = mvcc
                                    .stage_portable_restore_reader(&mut app_reader)
                                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                                // Persist & fsync local V3 snapshot BEFORE swapping live MvccStore!
                                let (_snap_path, segs) = snap_store
                                    .save_streaming_paced(
                                        SnapshotKind::Full,
                                        0,
                                        f_idx,
                                        f_sterm,
                                        rate,
                                        Some(&pacer),
                                        |w| {
                                            write_snapshot_envelope_v3_header(&meta, w)
                                                .map_err(kvox_storage::StorageError::Io)?;
                                            let (_rev, ref_segs) = mvcc
                                                .write_staged_local_full(&staged, w)
                                                .map_err(|e| {
                                                    kvox_storage::StorageError::Io(
                                                        std::io::Error::other(e.to_string()),
                                                    )
                                                })?;
                                            Ok(ref_segs)
                                        },
                                    )
                                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                                Ok((meta.committed_curp, meta.cluster_config, segs, staged))
                            })(
                            );
                            let _ = fs::remove_file(&path);
                            match res {
                                Ok((snap_pids, snap_cc, referenced_segs, staged)) => {
                                    let _ = done_tx.blocking_send(StreamRecvDone {
                                        term: f_term,
                                        leader_id: f_leader,
                                        snapshot_id: f_snap_id,
                                        last_included_index: f_idx,
                                        last_included_term: f_sterm,
                                        snap_pids,
                                        snap_cc,
                                        referenced_segs,
                                        staged: Some(staged),
                                        send_ms,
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
                                        staged: None,
                                        send_ms,
                                        succeeded: false,
                                    });
                                }
                            }
                            return;
                        }
                        ChunkWriteCmd::Abort => break,
                    }
                }
                let _ = fs::remove_file(&path);
            });

            self.incoming_stream_snap = Some(IncomingStreamSnap {
                snapshot_id,
                expected_offset: 0,
                cmd_tx,
            });
        }

        let Some(state) = self.incoming_stream_snap.as_mut() else {
            return;
        };
        if offset != state.expected_offset {
            self.core
                .enqueue_outbound_requiring_hard_state(OutboundMessage {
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
        state.expected_offset = state.expected_offset.saturating_add(data.len() as u64);
        let next_off = state.expected_offset;

        if !done {
            if state
                .cmd_tx
                .try_send(ChunkWriteCmd::Write {
                    data,
                    next_offset: next_off,
                    send_ms,
                })
                .is_err()
            {
                self.incoming_stream_snap = None;
                self.core
                    .enqueue_outbound_requiring_hard_state(OutboundMessage {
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
            }
            return;
        }

        // Final chunk arrived: fence RaftDriver and hand off to worker for atomic staged restore!
        let Some(finished) = self.incoming_stream_snap.take() else {
            return;
        };
        let f_hs = self.core.hard_state();
        let f_cid = self.node.cfg.cluster_id;
        if finished
            .cmd_tx
            .try_send(ChunkWriteCmd::Finish {
                data,
                f_hs,
                f_cid,
                send_ms,
            })
            .is_ok()
        {
            self.stream_restore_in_progress = true;
            self.stream_restore_keepalive = Some((leader_id, snapshot_id, next_off, send_ms));
            // Prevent Drop of `finished` from sending Abort after Finish!
            std::mem::forget(finished);
        } else {
            self.core
                .enqueue_outbound_requiring_hard_state(OutboundMessage {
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
        }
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

    /// Prevents C/2 double-half-wave fragmentation while keeping low/moderate concurrency latency at 0µs:
    /// - Under low/moderate concurrency (`estimated_concurrency < 48`, incl. `c=1` and
    ///   asynchronous external-think-time clients like `kube-apiserver CREATE c=32`): flushes
    ///   IMMEDIATELY whenever `wal_idle` (0µs added delay; natural group commit already batches
    ///   everything arriving during the preceding `F_FULLFSYNC`).
    /// - Under high-concurrency burst saturation (`>= 48`, e.g. `c=128/256/512`): if an earlier
    ///   wave is still awaiting Follower `F_FULLFSYNC` quorum commit (`!pending_proposals.is_empty()`
    ///   on local/LAN links), defers flushing tiny straggler batches until that wave commits
    ///   (capped at 10ms) so stragglers never steal a contending NVMe `F_FULLFSYNC` slot; once
    ///   `pending_proposals` commits and replies, waits up to 1200µs (or flushes IMMEDIATELY as
    ///   soon as `staged_proposals >= 15/16 * estimated_concurrency`) so all awakened clients
    ///   coalesce into ONE synchronized full wave!
    fn maybe_flush_or_arm_coalesce(&mut self, now_ms: u64) {
        let len = self.staged_proposals.len();
        if len == 0 {
            return;
        }
        // Adaptive WAL latency & concurrency guard:
        // - When WAL sync completes in < 800µs (fast NVMe / `--wal-sync-mode=fsync`) OR under
        //   low/moderate concurrency (`< 48`, incl. `c=1`, `WatchFanout`, `Mixed 80R/20W`, and
        //   `kube-apiserver CREATE c=32`): flush IMMEDIATELY with 0µs hold & 0µs timer wait!
        // - Under high-concurrency write saturation (`>= 48`, e.g. `Txn CAS c=128`, `Put c=256/512`):
        //   while Wave #1 awaits Follower `F_FULLFSYNC` commit on local/LAN links, hold tiny
        //   stragglers dynamically up to `2 * avg_wal_sync_us` (8–20ms) so they never collide with
        //   the SSD sync lock; once Wave #1 commits, wait at most 600µs (or flush IMMEDIATELY once
        //   `len >= 7/8 * estimated_concurrency`) to avoid `1 + (C-1)` fragmentation without
        //   incurring 2ms Tokio timer-wheel overshoot!
        let target = (self.estimated_concurrency * 15 / 16).max(8);
        if self.avg_wal_sync_us < 800 || self.estimated_concurrency < 48 || len >= target {
            self.coalesce_deadline = None;
            self.flush_staged_proposals(now_ms);
        } else if !self.pending_proposals.is_empty() && self.node.cfg.peer_latency_ms == 0 {
            let hold_us = self.avg_wal_sync_us.saturating_mul(2).clamp(10_000, 24_000);
            if self.coalesce_deadline.is_none() {
                self.coalesce_deadline =
                    Some(tokio::time::Instant::now() + Duration::from_micros(hold_us));
            }
        } else {
            let wait_us = if self.estimated_concurrency >= 256 {
                1_200
            } else {
                1_000
            };
            let short_dl = tokio::time::Instant::now() + Duration::from_micros(wait_us);
            self.coalesce_deadline = Some(match self.coalesce_deadline {
                Some(cur) => cur.min(short_dl),
                None => short_dl,
            });
        }
    }

    fn flush_staged_proposals(&mut self, now_ms: u64) {
        self.coalesce_deadline = None;
        if self.staged_proposals.is_empty() {
            return;
        }
        let reqs = std::mem::take(&mut self.staged_proposals);
        let sz = reqs.len();
        let total_active = sz + self.pending_proposals.len();
        if total_active >= self.estimated_concurrency {
            self.estimated_concurrency = total_active;
        } else if self.pending_proposals.is_empty() {
            // Fast decay when concurrency genuinely drops (e.g., burst ends -> c=1).
            self.estimated_concurrency = (self.estimated_concurrency + sz) / 2;
        }

        let self_id = self.node.cfg.node_id;
        if !self.core.is_leader() {
            let leader_id = self.core.leader_id();
            let term = self.core.term();
            for r in reqs {
                r.reply.send_with_transport(
                    self_id,
                    term,
                    Err(NodeError::Consensus(ConsensusError::NotLeader {
                        leader_id,
                    })),
                    &self.transport,
                );
            }
            return;
        }

        let mut payloads = Vec::with_capacity(reqs.len());
        let mut raw_lens = Vec::with_capacity(reqs.len());
        for r in &reqs {
            let raw = match &r.pre_encoded {
                Some(b) => b.clone(),
                None => r.cmd.encode(),
            };
            raw_lens.push(raw.len());
            payloads.push((r.propose_id, raw));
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
                for ((idx, req), rlen) in indices.into_iter().zip(reqs).zip(raw_lens) {
                    self.unapplied_rev_deltas.push_back((idx, None));
                    // Cache decoded command on Leader ONLY for small commands (<= 64 KiB) so
                    // multi-MiB OOM storms never pin duplicate decoded buffers in RAM!
                    let cached = (rlen <= 64 * 1024).then_some(req.cmd);
                    self.pending_proposals.insert(idx, (req.reply, cached));
                }
            }
            Err(e) => {
                let term = self.core.term();
                for r in reqs {
                    r.reply.send_with_transport(
                        self_id,
                        term,
                        Err(NodeError::Consensus(e.clone())),
                        &self.transport,
                    );
                }
            }
        }
    }

    fn fail_all_read_batches(&mut self) {
        while let Some((_, slot, _, _)) = self.inflight_read_batches.pop_front() {
            slot.fail();
        }
        self.node.read_hub.fail_staged();
    }

    fn fail_read_batches_by_ids(&mut self, failed_ids: &[u64]) {
        for &fid in failed_ids {
            if let Some(pos) = self
                .inflight_read_batches
                .iter()
                .position(|(id, _, _, _)| *id == fid)
            {
                if let Some((_, slot, _, _)) = self.inflight_read_batches.remove(pos) {
                    slot.fail();
                }
            }
        }
    }

    /// Resolves any completed `ReadIndex` rounds returned by `RaftCore::take_ready()`.
    fn resolve_ready_read_batches(&mut self, ready_reads: &[(u64, LogIndex)], cur_term: u64) {
        // Measure exact disjoint in-system read concurrency (`inflight + staged`) BEFORE
        // waking completed slots so `C/2 + C/2` half-wave limit cycles are detected and merged!
        let inflight_n: usize = self
            .inflight_read_batches
            .iter()
            .map(|(_, _, _, c)| *c)
            .sum();
        let in_system = inflight_n + self.node.read_hub.staged_count();
        if in_system >= self.est_read_concurrency {
            self.est_read_concurrency = in_system;
        } else {
            self.est_read_concurrency = (self.est_read_concurrency * 3 + in_system) / 4;
        }
        for &(read_id, read_idx) in ready_reads {
            if let Some(pos) = self
                .inflight_read_batches
                .iter()
                .position(|(id, _, _, _)| *id == read_id)
            {
                if let Some((_, slot, req_term, _)) = self.inflight_read_batches.remove(pos) {
                    if req_term == cur_term {
                        slot.complete_ok(cur_term, read_idx);
                    } else {
                        slot.fail();
                    }
                }
            }
        }
    }

    #[inline]
    fn max_inflight_read_rounds(&self) -> usize {
        if self.core.is_leader() {
            MAX_LEADER_INFLIGHT_READ_ROUNDS
        } else {
            MAX_FOLLOWER_INFLIGHT_READ_ROUNDS
        }
    }

    #[inline]
    fn raft_log_hot_budget_bytes(&self) -> usize {
        let mut max_hot =
            (self.node.cfg.snapshot_bytes as usize / 2).clamp(4 * 1024 * 1024, 16 * 1024 * 1024);
        if self.node.cfg.memory_budget_bytes > 0 {
            let mem_cap =
                (self.node.cfg.memory_budget_bytes / 16).clamp(1024 * 1024, 16 * 1024 * 1024);
            max_hot = max_hot.min(mem_cap);
        }
        max_hot
    }

    #[inline]
    fn can_launch_read_index_now(&self) -> bool {
        if self.core.is_leader() {
            return true;
        }
        self.core.role() == Role::Follower
            && !self.core.is_learner()
            && self
                .core
                .leader_id()
                .is_some_and(|lid| self.transport.peer_supports_follower_read_index(lid))
    }

    /// Immediately seals all reads currently waiting in `ReadIndexHub`'s UNBROADCAST
    /// generation and starts a quorum heartbeat round (Leader) or lightweight `ReadIndexReq`
    /// (Voting Follower), strictly sealing BEFORE broadcast (Raft §6.4).
    ///
    /// Under multi-connection read concurrency (`est_read_concurrency >= 16`, e.g. `conns=16`
    /// waking across 8 worker cores after the prior `ReadBatchSlot` completes), measures exact
    /// disjoint `in_system = inflight + staged` to break `C/2 + C/2` half-wave limit cycles:
    /// allows up to 75µs for sibling connections already on the other cores to enroll before
    /// sealing so all 16 connections ride ONE single heartbeat round. Low-concurrency clients
    /// (`< 16`, incl. `c=1`) pay strictly `0µs`.
    fn maybe_launch_staged_reads(&mut self, now_ms: u64) -> bool {
        if self.inflight_read_batches.len() >= self.max_inflight_read_rounds() {
            return false;
        }
        if self.core.is_leader() && self.est_read_concurrency >= 12 {
            // Chunk-aware adaptive micro-coalesce:
            // - For staggered 1-to-4-RPC-per-read clients (e.g. `grpc-go` `Go benchmark` &
            //   `kube-apiserver` across 16 connections), wait up to 65µs for sibling connections
            //   to enroll so they share one heartbeat round (halving peer traffic & tail latency).
            // - For pipelined burst clients (`cur > enrolls * 4`, e.g. 8–32 pipelined streams/conn),
            //   skip spinning completely (`0µs`) so minimum round-trip latency is preserved!
            let cur = self.node.read_hub.staged_count();
            let enrolls = self.node.read_hub.staged_enrolls().max(1);
            if cur > 0 && cur <= enrolls.saturating_mul(4) {
                let target = (self.est_read_concurrency * 3 / 4).clamp(16, 80);
                if cur < target {
                    let dl = Instant::now() + Duration::from_micros(65);
                    while self.node.read_hub.staged_count() < target && Instant::now() < dl {
                        std::hint::spin_loop();
                    }
                }
            }
        }
        let Some((slot, count)) = self.node.read_hub.seal_staged() else {
            return false;
        };
        if count > self.est_read_concurrency {
            self.est_read_concurrency = count;
        } else if self.inflight_read_batches.is_empty() && count < 16 {
            self.est_read_concurrency = (self.est_read_concurrency + count) / 2;
        }
        let term = self.core.term();
        if self.core.is_leader() {
            match self.core.request_linearizable_read(now_ms) {
                Ok(LinearizableReadDecision::LeaseImmediate { read_index }) => {
                    slot.complete_ok(term, read_index);
                    false
                }
                Ok(LinearizableReadDecision::ReadIndexPending { read_id }) => {
                    self.inflight_read_batches
                        .push_back((read_id, slot, term, count));
                    true
                }
                Err(_) => {
                    slot.fail();
                    false
                }
            }
        } else if self.core.role() == Role::Follower
            && !self.core.is_learner()
            && self
                .core
                .leader_id()
                .is_some_and(|lid| self.transport.peer_supports_follower_read_index(lid))
        {
            match self.core.request_follower_read_index(now_ms) {
                Ok(req_id) => {
                    self.inflight_read_batches
                        .push_back((req_id, slot, term, count));
                    true
                }
                Err(_) => {
                    slot.fail();
                    false
                }
            }
        } else {
            slot.fail();
            false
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
                // Concurrent non-conflicting CURP speculative MVCC revision invariant:
                // When `!stream_restore_in_progress`, `applied_index == commit_index`, and
                // `applied_index >= last_non_curp_index`, EVERY unapplied log entry in
                // `(applied_index..=prev_last_index]` is a live uncommitted `spec_pool` entry!
                // If `applied_index == prev_last_index`, `base_rev` is live `mvcc.current_revision()`;
                // otherwise if `unapplied_rev_deltas` tracks every `(applied_index..=prev_last_index]`,
                // unapplied entry was a mutually-disjoint predictable CURP command ending at
                // `cur_rev`. Since `propose_curp` returns `FastPending(prev_last_index + 1)` ONLY
                // when `spans` is disjoint from ALL of `spec_pool`, this command commutes with
                // every unapplied entry and receives its exact sequential MVCC revision!
                let prev_last_index = self.core.last_log_index();
                while self
                    .unapplied_rev_deltas
                    .front()
                    .is_some_and(|&(idx, _)| idx <= self.applied_index)
                {
                    self.unapplied_rev_deltas.pop_front();
                }
                let all_committed_applied = !self.stream_restore_in_progress
                    && self.applied_index == self.core.commit_index()
                    && self.applied_index >= self.core.last_non_curp_index();
                let rev = self.node.mvcc.current_revision();
                let spec_base_rev = if !all_committed_applied {
                    None
                } else if self.applied_index == prev_last_index {
                    Some(rev)
                } else {
                    let expected_len = (prev_last_index - self.applied_index) as usize;
                    if self.unapplied_rev_deltas.len() == expected_len {
                        let mut acc = rev;
                        let mut ok = true;
                        for (expected_idx, &(idx, delta)) in
                            (self.applied_index + 1..).zip(self.unapplied_rev_deltas.iter())
                        {
                            if idx != expected_idx {
                                ok = false;
                                break;
                            }
                            match delta {
                                Some(d) => acc += d,
                                None => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        ok.then_some(acc)
                    } else {
                        None
                    }
                };
                let outcome = self.core.propose_curp(id, data, spans, now_ms);
                let leader_id = self.core.leader_id().unwrap_or(0);
                let node_id = self.node.cfg.node_id;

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
                            let is_fresh_append = log_index == Some(prev_last_index + 1);
                            if is_fresh_append {
                                let res = spec_base_rev
                                    .and_then(|br| self.compute_curp_spec_result(&cmd, br, true));
                                let delta = match (spec_base_rev, &res) {
                                    (Some(br), Some(CommandResult::Put(po))) => {
                                        Some(po.revision - br)
                                    }
                                    (Some(br), Some(CommandResult::DeleteRange(do_))) => {
                                        Some(do_.revision - br)
                                    }
                                    (Some(br), Some(CommandResult::Txn(to))) => {
                                        Some(to.revision - br)
                                    }
                                    // Even while an earlier conflicting entry is still committing,
                                    // a simple unconditional Put always advances MVCC revision by
                                    // +1 so `unapplied_rev_deltas` self-heals immediately once the
                                    // single conflicting entry pops off!
                                    _ => match &cmd {
                                        StateMachineCommand::Put(p)
                                            if !p.key.is_empty()
                                                && !p.prev_kv
                                                && !p.ignore_value
                                                && !p.ignore_lease
                                                && p.lease == 0 =>
                                        {
                                            Some(1)
                                        }
                                        _ => None,
                                    },
                                };
                                if let Some(idx) = log_index {
                                    self.unapplied_rev_deltas.push_back((idx, delta));
                                }
                                res
                            } else {
                                // Idempotent duplicate retry of an already-logged CURP entry:
                                // preserve existing deltas and let proxy WaitSynced cleanly.
                                None
                            }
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
                            if idx > prev_last_index {
                                self.unapplied_rev_deltas.push_back((idx, None));
                            }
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
                if !self.core.is_leader() {
                    let _ = reply.send(Err(NodeError::Consensus(ConsensusError::NotLeader {
                        leader_id: self.core.leader_id(),
                    })));
                    return;
                }
                if !self.core.has_inflight_curp(&id) {
                    // Never hang forever waiting for a ProposeId not present in this leader's log/spec_pool.
                    let _ = reply.send(Err(NodeError::Canceled));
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
                let mut norm_urls = Vec::with_capacity(peer_urls.len());
                for u in &peer_urls {
                    match crate::config::validate_peer_url(u) {
                        Ok(n) => norm_urls.push(n),
                        Err(_) => {
                            let _ = reply.send(Err(NodeError::InvalidArgument(
                                "etcdserver: given member URLs are invalid".into(),
                            )));
                            return;
                        }
                    }
                }
                let cc_cur = self.core.cluster_config();
                let new_id = if cc_cur
                    .members
                    .keys()
                    .any(|&id| id > crate::config::HASH_MEMBER_ID_THRESHOLD)
                {
                    let derived = crate::config::derive_member_id_from_peer_urls(&norm_urls);
                    if cc_cur.contains(derived) {
                        cc_cur.alloc_next_member_id()
                    } else {
                        derived
                    }
                } else {
                    cc_cur.alloc_next_member_id()
                };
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
                let mut norm_urls = Vec::with_capacity(peer_urls.len());
                for u in &peer_urls {
                    match crate::config::validate_peer_url(u) {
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
                        // Reject not-yet-appended staged proposals immediately as pre-append
                        // `TransferInProgress` so clients/Followers retry cleanly on the new Leader.
                        let self_id = self.node.cfg.node_id;
                        let term = self.core.term();
                        self.coalesce_deadline = None;
                        for r in self.staged_proposals.drain(..) {
                            r.reply.send_with_transport(
                                self_id,
                                term,
                                Err(NodeError::Consensus(ConsensusError::TransferInProgress)),
                                &self.transport,
                            );
                        }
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
                        let self_id = self.node.cfg.node_id;
                        let term = self.core.term();
                        self.coalesce_deadline = None;
                        for r in self.staged_proposals.drain(..) {
                            r.reply.send_with_transport(
                                self_id,
                                term,
                                Err(NodeError::Consensus(ConsensusError::TransferInProgress)),
                                &self.transport,
                            );
                        }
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
            ClusterOpReq::TransferForSelfRemove { id, reply } => {
                if !self.core.is_leader() {
                    let _ = reply.send(Err(NodeError::Consensus(ConsensusError::NotLeader {
                        leader_id: self.core.leader_id(),
                    })));
                    return;
                }
                if let Err(e) = self.core.check_strict_reconfig_remove(id, now_ms) {
                    let _ = reply.send(Err(NodeError::Consensus(e)));
                    return;
                }
                let Some(target_id) = self.core.best_transfer_target(now_ms) else {
                    let _ = reply.send(Err(NodeError::Consensus(ConsensusError::UnhealthyCluster)));
                    return;
                };
                match self.core.transfer_leadership(target_id, now_ms) {
                    Ok(()) => {
                        self.node
                            .shared
                            .lease_valid_until_ms
                            .store(0, Ordering::Release);
                        let self_id = self.node.cfg.node_id;
                        let term = self.core.term();
                        self.coalesce_deadline = None;
                        for r in self.staged_proposals.drain(..) {
                            r.reply.send_with_transport(
                                self_id,
                                term,
                                Err(NodeError::Consensus(ConsensusError::TransferInProgress)),
                                &self.transport,
                            );
                        }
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
            ClusterOpReq::ReportAlarm { activate, alarm } => {
                if self.core.is_leader() {
                    let alarm_type = match alarm {
                        1 => AlarmType::NoSpace,
                        2 => AlarmType::Corrupt,
                        _ => return,
                    };
                    let has_it = self
                        .node
                        .mvcc
                        .has_alarm_for_member(self.node.cfg.node_id, alarm_type);
                    if activate != has_it {
                        let cmd = StateMachineCommand::Alarm {
                            action: if activate {
                                AlarmAction::Activate
                            } else {
                                AlarmAction::Deactivate
                            },
                            member_id: self.node.cfg.node_id,
                            alarm: alarm_type,
                        };
                        let _ = self.core.propose_batch(vec![(None, cmd.encode())], now_ms);
                    }
                } else {
                    self.core.queue_alarm_report(activate, alarm);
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
        let expired = self.node.lease_tracker.take_expired_for_revoke();
        if expired.is_empty() {
            return;
        }
        let payloads: Vec<(Option<ProposeId>, Bytes)> = expired
            .iter()
            .map(|&id| (None, StateMachineCommand::LeaseRevoke { id }.encode()))
            .collect();
        if self.core.propose_batch(payloads, now_ms).is_err() {
            self.node.lease_tracker.clear_expiring(&expired);
        }
    }

    fn check_lease_checkpoints(&mut self, now_ms: u64) {
        const MAX_CHECKPOINT_BATCH: usize = 1000;
        let due = self
            .node
            .lease_tracker
            .take_due_checkpoints(MAX_CHECKPOINT_BATCH);
        if due.is_empty() {
            return;
        }
        let payload = StateMachineCommand::LeaseCheckpoint { checkpoints: due }.encode();
        let _ = self.core.propose_batch(vec![(None, payload)], now_ms);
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
                let meta = SnapshotEnvelopeMeta {
                    committed_curp: curp_ids,
                    cluster_config: Some(self.core.cluster_config_at(snap_idx)),
                    hard_state: Some(self.core.hard_state()),
                    cluster_id: Some(self.node.cfg.cluster_id),
                };
                let enveloped = encode_snapshot_envelope_v3(&meta, &portable_app);
                self.core.set_snapshot_blob(snap_idx, snap_term, enveloped);
                self.core.send_pending_snapshots(now_ms);
            }
        } else if !self.core.has_inflight_snapshots() {
            self.core.clear_cached_snapshot();
        }
        // Early ReadIndex drain + re-stage BEFORE `take_ready()` so Leader's newly accumulated
        // `ReadIndexHub` batch coalesces with Follower `staged_remote_reads` into ONE heartbeat round!
        let (early_ready_reads, early_failed_reads) = self.core.drain_ready_reads();
        if !early_ready_reads.is_empty() {
            let t = self.core.term();
            self.resolve_ready_read_batches(&early_ready_reads, t);
        }
        if !early_failed_reads.is_empty() {
            self.fail_read_batches_by_ids(&early_failed_reads);
        }
        if self.inflight_read_batches.len() < self.max_inflight_read_rounds()
            && self.can_launch_read_index_now()
            && self.node.read_hub.has_staged()
        {
            self.maybe_launch_staged_reads(now_ms);
        }

        let ready = self.core.take_ready();

        // 0. Reconcile dynamic PeerTransport & shared ClusterConfig BEFORE sending outbound msgs!
        if let Some(cc) = ready.conf_changed {
            self.transport.sync_cluster_config(&cc);
            self.node.update_cluster_config(cc);
        }

        // 1. Send outbound peer messages IMMEDIATELY (parallel with local WAL fsync!),
        // EXCEPT defer `TimeoutNow` until right after Step 4 (`apply_committed_entries`)
        // so any committed `ForwardProposeResp(Ok)` hits the ordered peer TCP stream
        // strictly BEFORE `TimeoutNow` triggers election on the transferee.
        let mut deferred_timeout_nows: SmallVec<[OutboundMessage; 2]> = SmallVec::new();
        for msg in ready.messages {
            if matches!(msg.msg, RaftMessage::TimeoutNow { .. }) {
                deferred_timeout_nows.push(msg);
            } else {
                self.transport.send(msg);
            }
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
                    .reset_all_from_store(&self.node.mvcc.list_leases_with_remaining());
                self.node
                    .watch_hub
                    .on_snapshot_installed(self.node.mvcc.current_revision());
                self.applied_index = snap_idx;
                self.last_snapshot_index = snap_idx;
                self.last_full_snap_index = snap_idx;
                self.deltas_since_full = 0;
                self.core.clear_cached_snapshot();
                self.unapplied_rev_deltas.clear();
                let _ = self.applied_tx.send(snap_idx);
            }
        }

        // 4. Apply committed entries in strict log index order using batched MVCC apply!
        // Strict Fencing Invariant: pause applying committed entries while a streaming
        // snapshot restore is staging/persisting so no concurrent AppendEntries can race
        // with or be clobbered by the atomic snapshot swap.
        if self.stream_restore_in_progress {
            self.paused_apply_entries.extend(ready.committed_entries);
        } else {
            self.apply_committed_entries(ready.committed_entries);
        }

        // 4a. Now that all committed entries (and their `ForwardProposeResp` replies) have been
        // enqueued on the peer sockets, transmit any deferred `TimeoutNow` leadership transfers.
        for msg in deferred_timeout_nows {
            self.transport.send(msg);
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

        // 4c. Process authenticated follower alarm reports (leader only, strictly scoped to `from_id`).
        for (from_id, activate, alarm_u8) in ready.alarm_reports {
            if !self.core.is_leader() {
                continue;
            }
            let alarm_type = match alarm_u8 {
                1 => AlarmType::NoSpace,
                2 => AlarmType::Corrupt,
                _ => continue,
            };
            let has_it = self.node.mvcc.has_alarm_for_member(from_id, alarm_type);
            if activate != has_it {
                let cmd = StateMachineCommand::Alarm {
                    action: if activate {
                        AlarmAction::Activate
                    } else {
                        AlarmAction::Deactivate
                    },
                    member_id: from_id,
                    alarm: alarm_type,
                };
                let _ = self.core.propose_batch(vec![(None, cmd.encode())], now_ms);
            }
        }

        // 4d. Process Follower->Leader binary forwarded write proposals (Leader) and responses (Follower).
        if !ready.forwarded_proposes.is_empty() {
            let self_id = self.node.cfg.node_id;
            let cur_term = self.core.term();
            let mut staged_any = false;
            for (from, req_id, data) in ready.forwarded_proposes {
                if !self.core.is_leader() || self.node.is_draining() {
                    let lid = self.core.leader_id();
                    let (status, payload) = encode_forward_resp_fields(&Err(NodeError::Consensus(
                        ConsensusError::NotLeader { leader_id: lid },
                    )));
                    self.transport.send(OutboundMessage {
                        to: from,
                        msg: RaftMessage::ForwardProposeResp {
                            from: self_id,
                            req_id,
                            term: cur_term,
                            status,
                            payload,
                        },
                    });
                    continue;
                }
                let cmd = match StateMachineCommand::decode(data.clone()) {
                    Ok(c) => c,
                    Err(e) => {
                        let (status, payload) =
                            encode_forward_resp_fields(&Err(NodeError::Mvcc(e)));
                        self.transport.send(OutboundMessage {
                            to: from,
                            msg: RaftMessage::ForwardProposeResp {
                                from: self_id,
                                req_id,
                                term: cur_term,
                                status,
                                payload,
                            },
                        });
                        continue;
                    }
                };
                let est_cost = match &cmd {
                    StateMachineCommand::Put(p) => 256 + p.key.len() + p.value.len(),
                    StateMachineCommand::Txn(t) => t.estimated_write_bytes(),
                    _ => 0,
                };
                if est_cost > 0 && !self.node.write_quota_fast_ok(est_cost) {
                    let (status, payload) =
                        encode_forward_resp_fields(&Err(NodeError::Mvcc(MvccError::NoSpace)));
                    self.transport.send(OutboundMessage {
                        to: from,
                        msg: RaftMessage::ForwardProposeResp {
                            from: self_id,
                            req_id,
                            term: cur_term,
                            status,
                            payload,
                        },
                    });
                    continue;
                }
                self.staged_proposals.push(ProposalReq {
                    cmd,
                    pre_encoded: Some(data),
                    propose_id: None,
                    reply: DirectProposalReply::PeerForward { to: from, req_id },
                });
                staged_any = true;
            }
            if staged_any {
                if self.staged_proposals.len() >= 2048 {
                    self.coalesce_deadline = None;
                    self.flush_staged_proposals(now_ms);
                } else if self.last_persisted_batch_id >= self.last_submitted_batch_id {
                    self.maybe_flush_or_arm_coalesce(now_ms);
                }
            }
        }
        if !ready.forwarded_responses.is_empty() {
            for (_from, req_id, resp_term, status, payload) in ready.forwarded_responses {
                if let Some(pf) = self.pending_forwarded_writes.remove(&req_id) {
                    let res = decode_forward_resp(status, payload);
                    let _ = pf.tx.try_send((pf.stream_id, resp_term, res));
                }
            }
        }

        // 5. Resolve Batched ReadIndex waiters (Leader + Follower) via zero-thundering-herd `ReadBatchSlot`.
        let cur_term = self.core.term();
        if !ready.ready_reads.is_empty() {
            self.resolve_ready_read_batches(&ready.ready_reads, cur_term);
        }
        if !ready.failed_reads.is_empty() {
            self.fail_read_batches_by_ids(&ready.failed_reads);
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
            self.unapplied_rev_deltas.clear();
            self.node
                .lease_tracker
                .reset_all_from_store(&self.node.mvcc.list_leases_with_remaining());
        } else if !is_leader && self.was_leader {
            // Stepped down: fail in-flight leader proposals/reads/conf-changes cleanly so clients retry.
            let self_id = self.node.cfg.node_id;
            let lid = self.core.leader_id();
            let term = self.core.term();
            self.unapplied_rev_deltas.clear();
            for r in self.staged_proposals.drain(..) {
                r.reply.send_with_transport(
                    self_id,
                    term,
                    Err(NodeError::Consensus(ConsensusError::NotLeader {
                        leader_id: lid,
                    })),
                    &self.transport,
                );
            }
            for (_, (reply, _)) in self.pending_proposals.drain() {
                // For already-appended PeerForward entries, emit `Canceled` (indeterminate)
                // so Follower NEVER double-executes an entry that might still commit!
                let err = match &reply {
                    DirectProposalReply::PeerForward { .. } => NodeError::Canceled,
                    _ => NodeError::Consensus(ConsensusError::NotLeader { leader_id: lid }),
                };
                reply.send_with_transport(self_id, term, Err(err), &self.transport);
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
            self.fail_all_read_batches();
            for (_, (tx, _)) in self.pending_curp_fast.drain() {
                let _ = tx.send(Err(NodeError::Consensus(ConsensusError::NotLeader {
                    leader_id: lid,
                })));
            }
            for (_, waiters) in self.pending_curp_sync.drain() {
                for w in waiters {
                    let _ = w.send(Err(NodeError::Consensus(ConsensusError::NotLeader {
                        leader_id: lid,
                    })));
                }
            }
        }
        self.was_leader = is_leader;

        self.sync_shared_state();

        // 7b. Pipelined ReadIndex (Leader + Voting Follower): if capacity remains under
        // `max_inflight_read_rounds()` AND new reads accumulated in the next unbroadcast generation,
        // immediately seal & launch the next round in the same driver turn!
        if self.inflight_read_batches.len() < self.max_inflight_read_rounds()
            && self.can_launch_read_index_now()
            && self.node.read_hub.has_staged()
            && self.maybe_launch_staged_reads(now_ms)
        {
            let next_ready = self.core.take_ready();
            for msg in next_ready.messages {
                self.transport.send(msg);
            }
            // Single-node cluster resolves immediately inside `take_ready()`.
            if !next_ready.ready_reads.is_empty() {
                let t = self.core.term();
                self.resolve_ready_read_batches(&next_ready.ready_reads, t);
            }
            if !next_ready.failed_reads.is_empty() {
                self.fail_read_batches_by_ids(&next_ready.failed_reads);
            }
        }
        // Flush any newly proposed Leader entries produced by `forwarded_proposes` above!
        if self.core.has_ready_work_hint_for_proposals() {
            let extra = self.core.take_ready();
            for msg in extra.messages {
                self.transport.send(msg);
            }
            if let Some(batch) = extra.persist {
                self.last_submitted_batch_id = batch.batch_id;
                self.submit_persist_batch(batch);
            }
            if !extra.committed_entries.is_empty() && !self.stream_restore_in_progress {
                self.apply_committed_entries(extra.committed_entries);
            }
            self.sync_shared_state();
        }

        // 8. Immediate cold RaftLog payload eviction to WAL pread whenever in-memory log bytes
        // exceed the dynamic hot-log budget (eliminating 250ms burst accumulation & OOM spikes!).
        if self.node.cfg.snapshot_bytes > 0 || self.node.cfg.memory_budget_bytes > 0 {
            let max_hot_log = self.raft_log_hot_budget_bytes();
            if self.core.log_in_memory_bytes() > max_hot_log {
                let freed = self
                    .core
                    .evict_cold_log_payloads(self.applied_index, max_hot_log);
                if freed > 0
                    && (self.node.mvcc.is_soft_memory_pressure()
                        || (self.node.cfg.memory_budget_bytes > 0 && freed >= 1024 * 1024))
                {
                    kvox_storage::trim_process_allocator();
                }
            }
        }

        // 9. Dual-threshold staggered non-blocking background snapshot & WAL reclamation:
        // triggers on EITHER `entries >= snapshot_entries` OR `raft_log_bytes >= snapshot_bytes`
        // (eliminating large-value RaftLog OOM!).
        self.maybe_trigger_local_snapshot();
    }

    fn maybe_trigger_local_snapshot(&mut self) {
        let hit_entry_thresh =
            self.node.cfg.snapshot_entries > 0 && self.applied_index >= self.next_snapshot_at;
        let hit_byte_thresh = self.node.cfg.snapshot_bytes > 0
            && self.core.log_total_bytes() as u64 >= self.node.cfg.snapshot_bytes;
        if !self.snapshot_in_progress
            && !self.stream_restore_in_progress
            && self.applied_index > self.last_snapshot_index
            && (hit_entry_thresh || hit_byte_thresh)
        {
            self.take_local_snapshot(false, Vec::new());
        }
    }

    fn apply_committed_entries(&mut self, committed_entries: Vec<LogEntry>) {
        let term = self.core.term();
        let cluster_id = self.node.cfg.cluster_id;
        let member_id = self.node.cfg.node_id;

        let to_apply: Vec<LogEntry> = committed_entries
            .into_iter()
            .filter(|e| e.index > self.applied_index)
            .collect();

        if !to_apply.is_empty() {
            enum DecodedSlot {
                Normal,
                LeaseRevoke(i64),
                LeaseCheckpoint(Vec<(i64, i64)>),
                ConfChange,
                BadCodec,
            }
            let mut decoded_slots: Vec<DecodedSlot> = Vec::with_capacity(to_apply.len());
            let mut valid_cmds: Vec<StateMachineCommand> = Vec::with_capacity(to_apply.len());
            for entry in &to_apply {
                if entry.entry_type == EntryType::ConfChange {
                    decoded_slots.push(DecodedSlot::ConfChange);
                } else if entry.data.is_empty() {
                    decoded_slots.push(DecodedSlot::Normal);
                    valid_cmds.push(StateMachineCommand::Noop);
                } else if let Some(cached_cmd) = self
                    .pending_proposals
                    .get_mut(&entry.index)
                    .and_then(|(_, cmd_opt)| cmd_opt.take())
                {
                    // Leader zero-double-decode fast path: consume the already-decoded command!
                    let slot = match &cached_cmd {
                        StateMachineCommand::LeaseRevoke { id } => DecodedSlot::LeaseRevoke(*id),
                        StateMachineCommand::LeaseCheckpoint { checkpoints } => {
                            DecodedSlot::LeaseCheckpoint(checkpoints.clone())
                        }
                        _ => DecodedSlot::Normal,
                    };
                    valid_cmds.push(cached_cmd);
                    decoded_slots.push(slot);
                } else {
                    match StateMachineCommand::decode(entry.data.clone()) {
                        Ok(cmd) => {
                            let slot = match &cmd {
                                StateMachineCommand::LeaseRevoke { id } => {
                                    DecodedSlot::LeaseRevoke(*id)
                                }
                                StateMachineCommand::LeaseCheckpoint { checkpoints } => {
                                    DecodedSlot::LeaseCheckpoint(checkpoints.clone())
                                }
                                _ => DecodedSlot::Normal,
                            };
                            valid_cmds.push(cmd);
                            decoded_slots.push(slot);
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
                let res = self.node.mvcc.apply_batch(&valid_cmds, emit_events);
                self.node
                    .metrics
                    .backend_commit_latency
                    .observe_ns(apply_t0.elapsed().as_nanos() as u64);
                res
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
                    DecodedSlot::Normal
                    | DecodedSlot::LeaseRevoke(_)
                    | DecodedSlot::LeaseCheckpoint(_) => match out_iter.next() {
                        Some(Ok(out)) => {
                            match &out.result {
                                CommandResult::LeaseGrant { id, ttl, .. } => {
                                    self.node.observe_lease_id(*id);
                                    self.node.lease_tracker.on_grant(*id, *ttl);
                                }
                                CommandResult::LeaseRevoke { .. } => {
                                    if let DecodedSlot::LeaseRevoke(id) = slot {
                                        self.node.lease_tracker.on_revoke(id);
                                    }
                                }
                                CommandResult::LeaseCheckpoint { .. } => {
                                    if let DecodedSlot::LeaseCheckpoint(checkpoints) = slot {
                                        for (id, rem) in checkpoints {
                                            self.node.lease_tracker.on_checkpoint(id, rem);
                                        }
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

                if let Some(pid) = entry.propose_id {
                    if let Some((reply, _)) = self.pending_proposals.remove(&entry.index) {
                        let res_for_prop = match &result {
                            Ok(r) => Ok(r.clone()),
                            Err(NodeError::Mvcc(e)) => Err(NodeError::Mvcc(e.clone())),
                            Err(_) => Err(NodeError::Canceled),
                        };
                        reply.send_with_transport(member_id, term, res_for_prop, &self.transport);
                    }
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
                } else if let Some((reply, _)) = self.pending_proposals.remove(&entry.index) {
                    // Standard Raft write path: move `result` directly with ZERO clone!
                    reply.send_with_transport(member_id, term, result, &self.transport);
                }
            }

            if self.node.watch_hub.unsynced_count() > 0 && (max_applied_rev > 0 || saw_compact) {
                self.node.watch_hub.notify_revision_advanced(
                    max_applied_rev.max(self.node.mvcc.current_revision()),
                );
            }
        }

        // Notify read waiters of updated `applied_index` & prune applied CURP revision deltas.
        while self
            .unapplied_rev_deltas
            .front()
            .is_some_and(|&(idx, _)| idx <= self.applied_index)
        {
            self.unapplied_rev_deltas.pop_front();
        }
        if *self.applied_tx.borrow() < self.applied_index {
            let _ = self.applied_tx.send(self.applied_index);
        }
    }

    fn maybe_start_queued_defrag_snap(&mut self) {
        if !self.pending_defrag_snaps.is_empty()
            && !self.snapshot_in_progress
            && !self.stream_restore_in_progress
        {
            let waiters = std::mem::take(&mut self.pending_defrag_snaps);
            self.take_local_snapshot(true, waiters);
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
        let cc = self.core.cluster_config_at(snap_idx);
        let snap_meta = SnapshotEnvelopeMeta {
            committed_curp: curp_ids,
            cluster_config: Some(cc),
            hard_state: None,
            cluster_id: Some(self.node.cfg.cluster_id),
        };
        let mvcc = Arc::clone(&self.node.mvcc);
        // Pin exact MVCC point-in-time SYNCHRONOUSLY at `snap_idx` BEFORE subsequent entries apply!
        let pit = mvcc.begin_snapshot(false, false);
        let snap_dir = self.node.cfg.data_dir.join("snap");
        let done_tx = self.stream_send_done_tx.clone();

        self.rt_handle.spawn(async move {
            let tmp_path = snap_dir.join(format!(".send-{peer_id}-{snapshot_id}.tmp"));
            let path_for_write = tmp_path.clone();

            // 1. Stream RCS3 header + pinned MVCS portable payload into staging file (O(64 KiB) RAM).
            let write_res: std::io::Result<u64> = tokio::task::spawn_blocking(move || {
                let _ = fs::create_dir_all(&snap_dir);
                let mut f = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&path_for_write)?;
                {
                    let mut bw = BufWriter::with_capacity(64 * 1024, &mut f);
                    write_snapshot_envelope_v3_header(&snap_meta, &mut bw)?;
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

            // 2. Stream 128 KiB chunks asynchronously (zero blocking syscalls on kvox-raft!)
            // with progress-based adaptive timeout & single-chunk retransmission.
            use tokio::io::{AsyncReadExt, AsyncSeekExt};
            let mut file = match tokio::fs::File::open(&tmp_path).await {
                Ok(f) => f,
                Err(_) => {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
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
            const MAX_CHUNK_RETRIES: u32 = 6;
            let mut chunk_retries = 0u32;

            'send_loop: loop {
                if file.seek(SeekFrom::Start(offset)).await.is_err() {
                    break;
                }
                let want = ((total_len.saturating_sub(offset)) as usize).min(buf.len());
                if want > 0 && file.read_exact(&mut buf[..want]).await.is_err() {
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

                // Wait for ack OR progress keepalive (on final restore, follower emits a
                // keepalive every 2s so multi-GB disk syncs never hit a fixed 30s ceiling!).
                loop {
                    match tokio::time::timeout(Duration::from_secs(5), ack_rx.recv()).await {
                        Ok(Some(ack)) => {
                            if ack.term > term {
                                final_res.term = ack.term;
                                break 'send_loop;
                            }
                            if ack.done {
                                final_res.term = ack.term;
                                final_res.success = ack.accepted;
                                final_res.match_index = ack.match_index;
                                final_res.echo_send_ms = ack.echo_send_ms;
                                break 'send_loop;
                            }
                            if ack.accepted {
                                chunk_retries = 0;
                                if done {
                                    // Follower is still restoring/syncing final snapshot:
                                    // keep waiting with reset progress timer!
                                    continue;
                                }
                                offset = ack.next_offset;
                                break;
                            } else {
                                // Follower requested re-sync from `ack.next_offset`.
                                chunk_retries = chunk_retries.saturating_add(1);
                                if chunk_retries > MAX_CHUNK_RETRIES {
                                    break 'send_loop;
                                }
                                offset = ack.next_offset.min(total_len);
                                break;
                            }
                        }
                        Ok(None) => break 'send_loop,
                        Err(_) => {
                            // Timeout on this single chunk: retransmit ONLY this chunk up to MAX_CHUNK_RETRIES!
                            chunk_retries = chunk_retries.saturating_add(1);
                            if chunk_retries > MAX_CHUNK_RETRIES {
                                break 'send_loop;
                            }
                            break;
                        }
                    }
                }
            }

            drop(file);
            let _ = tokio::fs::remove_file(&tmp_path).await;
            let _ = done_tx.send(final_res).await;
        });
    }

    /// Computes the exact speculative 1-RTT result on the single-threaded RaftDriver
    /// BEFORE `cmd` can be applied to `MvccStore` (eliminating any post-apply read race).
    fn compute_curp_spec_result(
        &self,
        cmd: &StateMachineCommand,
        rev: i64,
        spec_exact: bool,
    ) -> Option<CommandResult> {
        if !spec_exact {
            return None;
        }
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
            StateMachineCommand::DeleteRange(d) if !d.prev_kv => {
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
            StateMachineCommand::Txn(t) => {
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

    /// Enters fail-closed isolation on any fatal WAL or snapshot persistence failure:
    /// immediately revokes leadership/readiness, fails all in-flight RPCs, and broadcasts
    /// the fatal signal so the process exits cleanly instead of creating silent WAL holes.
    fn enter_fatal_persist_failure(&mut self, reason: &str) {
        if self.node.persist_poisoned.swap(true, Ordering::AcqRel) {
            return;
        }
        tracing::error!(
            node_id = self.node.cfg.node_id,
            reason,
            "FATAL: storage persistence failed; isolating node fail-closed"
        );
        self.node.draining.store(true, Ordering::Release);
        self.node.shared.is_leader.store(false, Ordering::Release);
        self.node.shared.term_ready.store(false, Ordering::Release);
        self.node
            .shared
            .lease_valid_until_ms
            .store(0, Ordering::Release);
        self.node.shared.leader_id.store(0, Ordering::Release);
        self.node.metrics.is_ready.store(0, Ordering::Release);
        self.node.metrics.raft_is_leader.store(0, Ordering::Release);
        self.applied_tx.send_modify(|_| {});

        let self_id = self.node.cfg.node_id;
        let term = self.core.term();
        let make_err = || {
            NodeError::Storage(kvox_storage::StorageError::Io(std::io::Error::other(
                format!("fatal persistence failure: {reason}"),
            )))
        };
        for r in self.staged_proposals.drain(..) {
            r.reply
                .send_with_transport(self_id, term, Err(make_err()), &self.transport);
        }
        for (_, (reply, _)) in self.pending_proposals.drain() {
            reply.send_with_transport(self_id, term, Err(make_err()), &self.transport);
        }
        self.fail_all_forwarded_writes(term);
        for (_, waiter) in self.pending_conf_changes.drain() {
            match waiter {
                PendingConfReply::Add { reply, .. } => {
                    let _ = reply.send(Err(make_err()));
                }
                PendingConfReply::List { reply } => {
                    let _ = reply.send(Err(make_err()));
                }
                PendingConfReply::Internal => {}
            }
        }
        if let Some((_, _, tx)) = self.pending_move_leader.take() {
            let _ = tx.send(Err(make_err()));
        }
        self.fail_all_read_batches();
        for (_, (tx, _)) in self.pending_curp_fast.drain() {
            let _ = tx.send(Err(make_err()));
        }
        for (_, waiters) in self.pending_curp_sync.drain() {
            for w in waiters {
                let _ = w.send(Err(make_err()));
            }
        }
        let _ = self.fatal_tx.send(Some(reason.to_string()));
    }

    fn submit_persist_batch(&mut self, batch: PersistBatch) {
        if self.node.is_poisoned() {
            return;
        }
        let batch_snap = batch.snapshot;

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

        // Submit WAL records first (non-blocking channel send -> preserves strict FIFO WAL order),
        // then offload any legacy snapshot save onto `spawn_blocking` so `kvox-raft` NEVER blocks on disk I/O!
        let wal_ack_rx = if records.is_empty() {
            None
        } else {
            self.wal_submit_ts
                .push_back((batch.batch_id, Instant::now()));
            match self.wal.submit(records) {
                Ok(rx) => Some(rx),
                Err(e) => {
                    self.enter_fatal_persist_failure(&format!("failed to submit WAL batch: {e}"));
                    return;
                }
            }
        };

        if let Some((snap_idx, snap_term, snap_data)) = batch_snap {
            let snap_store = self.snap_store.clone();
            let (comb_tx, comb_rx) = crossbeam_channel::bounded::<kvox_storage::Result<()>>(1);
            tokio::task::spawn_blocking(move || {
                let snap_res = snap_store
                    .save(&Snapshot::full(snap_idx, snap_term, snap_data))
                    .map(|_| ());
                let wal_res = match wal_ack_rx {
                    Some(rx) => rx.recv().unwrap_or_else(|_| {
                        Err(kvox_storage::StorageError::Io(std::io::Error::other(
                            "WAL ack channel dropped during combined snapshot persist",
                        )))
                    }),
                    None => Ok(()),
                };
                let _ = comb_tx.send(snap_res.and(wal_res));
            });
            if self
                .persist_wait_tx
                .send((batch.batch_id, comb_rx))
                .is_err()
            {
                self.enter_fatal_persist_failure("failed to enqueue snapshot persist ack");
            }
            return;
        }

        if let Some(ack_rx) = wal_ack_rx {
            if self.persist_wait_tx.send((batch.batch_id, ack_rx)).is_err() {
                self.enter_fatal_persist_failure("failed to enqueue WAL persist ack");
            }
        } else {
            let (tx, rx) = crossbeam_channel::bounded(1);
            let _ = tx.send(Ok(()));
            if self.persist_wait_tx.send((batch.batch_id, rx)).is_err() {
                self.enter_fatal_persist_failure("failed to enqueue empty persist ack");
            }
        }
    }

    fn sync_shared_state(&self) {
        #[inline]
        fn store_bool_if_changed(dst: &AtomicBool, val: bool) -> bool {
            let prev = dst.load(Ordering::Relaxed);
            if prev != val {
                dst.store(val, Ordering::Release);
            }
            prev
        }
        #[inline]
        fn store_u64_if_changed(dst: &AtomicU64, val: u64) -> u64 {
            let prev = dst.load(Ordering::Relaxed);
            if prev != val {
                dst.store(val, Ordering::Release);
            }
            prev
        }
        #[inline]
        fn store_usize_if_changed(dst: &AtomicUsize, val: usize) {
            if dst.load(Ordering::Relaxed) != val {
                dst.store(val, Ordering::Release);
            }
        }
        #[inline]
        fn store_i64_if_changed(dst: &AtomicI64, val: i64) {
            if dst.load(Ordering::Relaxed) != val {
                dst.store(val, Ordering::Relaxed);
            }
        }

        let is_leader = self.core.role() == Role::Leader;
        let term_ready = self.core.is_leader_term_ready();
        let term = self.core.term();
        let commit = self.core.commit_index();
        let now_ms = self.node.clock.now_ms();
        let lease_until = if self.core.has_valid_lease(now_ms) {
            self.core.lease_valid_until_ms()
        } else {
            0
        };

        // Dirty-check SharedRaftState fields so steady-state read paths never suffer
        // unnecessary cross-core cache-line invalidations when leadership/indexes haven't changed.
        let prev_is_leader = store_bool_if_changed(&self.node.shared.is_leader, is_leader);
        let _ = store_bool_if_changed(&self.node.shared.term_ready, term_ready);
        let cur_leader_id = self.core.leader_id().unwrap_or(0);
        let is_voting_follower =
            self.core.role() == Role::Follower && !self.core.is_learner() && cur_leader_id != 0;
        let follower_read_ready = is_voting_follower
            && self
                .transport
                .peer_supports_follower_read_index(cur_leader_id);
        let peer_forward_ready =
            is_voting_follower && self.transport.peer_supports_peer_forward(cur_leader_id);
        let _ = store_bool_if_changed(&self.node.shared.follower_read_ready, follower_read_ready);
        let _ = store_bool_if_changed(&self.node.shared.peer_forward_ready, peer_forward_ready);
        let prev_leader_id = store_u64_if_changed(&self.node.shared.leader_id, cur_leader_id);
        if prev_leader_id != cur_leader_id && cur_leader_id != 0 {
            self.node
                .metrics
                .raft_leader_changes_total
                .fetch_add(1, Ordering::Relaxed);
        }
        let prev_term = store_u64_if_changed(&self.node.shared.term, term);
        let _ = store_u64_if_changed(&self.node.shared.commit_index, commit);
        let _ = store_u64_if_changed(&self.node.shared.applied_index, self.applied_index);
        let _ = store_u64_if_changed(&self.node.shared.lease_valid_until_ms, lease_until);
        store_usize_if_changed(
            &self.node.shared.spec_pool_active,
            self.core.spec_pool_len(),
        );
        let _ = store_u64_if_changed(
            &self.node.shared.max_curp_log_index,
            self.core.max_curp_log_index(),
        );
        if (prev_is_leader && !is_leader) || prev_term != term || prev_leader_id != cur_leader_id {
            // Wake any reader awaiting `applied_index >= required_index` so it immediately handles transitions.
            self.applied_tx.send_modify(|_| {});
        }

        // Mirror gauges into Prometheus metrics (dirty-checked to keep cache lines clean).
        let _ = store_u64_if_changed(
            &self.node.metrics.is_ready,
            u64::from(!self.node.is_draining() && self.core.leader_id().is_some()),
        );
        let _ = store_u64_if_changed(
            &self.node.metrics.lease_read_degraded,
            u64::from(self.core.is_lease_degraded(now_ms)),
        );
        let _ = store_u64_if_changed(
            &self.node.metrics.lease_read_degradations_total,
            self.core.lease_degradations_total(),
        );
        let _ = store_u64_if_changed(&self.node.metrics.raft_term, term);
        let _ = store_u64_if_changed(&self.node.metrics.raft_commit_index, commit);
        let _ = store_u64_if_changed(&self.node.metrics.raft_applied_index, self.applied_index);
        let _ = store_u64_if_changed(&self.node.metrics.raft_is_leader, is_leader as u64);
        let _ = store_u64_if_changed(
            &self.node.metrics.raft_has_leader,
            u64::from(cur_leader_id != 0),
        );
        let _ = store_u64_if_changed(
            &self.node.metrics.raft_proposals_pending,
            (self.staged_proposals.len() + self.pending_proposals.len()) as u64,
        );
        store_i64_if_changed(
            &self.node.metrics.mvcc_revision,
            self.node.mvcc.current_revision(),
        );
        store_i64_if_changed(
            &self.node.metrics.mvcc_db_size_bytes,
            self.node.mvcc.approx_db_size(),
        );
        store_i64_if_changed(
            &self.node.metrics.mvcc_db_size_in_use_bytes,
            self.node.mvcc.db_size_in_use(),
        );
        store_i64_if_changed(
            &self.node.metrics.mvcc_hot_ram_bytes,
            self.node.mvcc.hot_ram_bytes() as i64,
        );
        store_i64_if_changed(
            &self.node.metrics.mvcc_cold_disk_bytes,
            self.node.mvcc.cold_disk_bytes() as i64,
        );
        let _ = store_u64_if_changed(
            &self.node.metrics.mvcc_nospace_alarm,
            self.node.mvcc.has_nospace_alarm() as u64,
        );
        let _ = store_u64_if_changed(
            &self.node.metrics.watch_active_watchers,
            self.node.watch_hub.active_count(),
        );
        let _ = store_u64_if_changed(
            &self.node.metrics.watch_unsynced_watchers,
            self.node.watch_hub.unsynced_count(),
        );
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
        notifies: Vec<oneshot::Sender<NodeResult<()>>>,
    ) {
        self.snapshot_in_progress = true;
        let snap_idx = self.applied_index;
        let snap_term = self.core.term_at(snap_idx).unwrap_or(self.core.term());
        let curp_ids = self.core.collect_curp_ids_for_snapshot(snap_idx, snap_term);
        let snap_cluster_cfg = self.core.cluster_config_at(snap_idx);
        let snap_meta = SnapshotEnvelopeMeta {
            committed_curp: curp_ids,
            cluster_config: Some(snap_cluster_cfg),
            hard_state: Some(self.core.hard_state()),
            cluster_id: Some(self.node.cfg.cluster_id),
        };
        let is_full = force_full
            || self.last_full_snap_index == 0
            || self.deltas_since_full >= 16
            || self.node.mvcc.should_take_full_snapshot();
        let base_idx = self.last_full_snap_index;
        let byte_pressure = (self.node.cfg.snapshot_bytes > 0
            && self.core.log_total_bytes() as u64 >= self.node.cfg.snapshot_bytes)
            || self.node.mvcc.is_soft_memory_pressure();
        // Keep gentle pacing (default 24 MiB/s + IoPacer) for normal periodic entry-threshold
        // snapshots so F_FULLFSYNC p999 stays low, but prioritize byte-threshold / memory-pressure
        // compaction snapshots so WAL/RaftLog reclamation never starves under multi-MiB floods.
        let rate = if byte_pressure {
            self.node
                .cfg
                .snapshot_rate_bytes_per_sec
                .max(128 * 1024 * 1024)
        } else {
            self.node.cfg.snapshot_rate_bytes_per_sec
        };
        let mvcc = Arc::clone(&self.node.mvcc);
        // Pin exact MVCC point-in-time SYNCHRONOUSLY at `snap_idx` BEFORE subsequent entries apply!
        let pit = mvcc.begin_snapshot(is_full, !is_full);
        let store = self.snap_store.clone();
        let pacer = (!byte_pressure).then(|| Arc::clone(&self.pacer));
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
                    pacer.as_deref(),
                    |w| {
                        write_snapshot_envelope_v3_header(&snap_meta, w)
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
                        let _ = done_tx.blocking_send(SnapDoneMsg {
                            snap_idx,
                            is_full: true,
                            succeeded: false,
                            error_msg: Some(e.to_string()),
                            referenced_segs: FxHashSet::default(),
                            notifies,
                        });
                        return;
                    }
                };
                // NOTE: `wal.purge_before(snap_idx)` runs ONLY AFTER `snap_done_rx` executes
                // `core.compact_log_only(snap_idx)` (prevents dangling WAL pread references!).
                let _ = done_tx.blocking_send(SnapDoneMsg {
                    snap_idx,
                    is_full: true,
                    succeeded: true,
                    error_msg: None,
                    referenced_segs,
                    notifies,
                });
                return;
            }

            let captured = match mvcc.snapshot_local_delta_pinned(pit) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(snap_idx, error = %e, "background local delta snapshot capture failed");
                    let _ = done_tx.blocking_send(SnapDoneMsg {
                        snap_idx,
                        is_full: false,
                        succeeded: false,
                        error_msg: Some(e.to_string()),
                        referenced_segs: FxHashSet::default(),
                        notifies,
                    });
                    return;
                }
            };
            let enveloped = encode_snapshot_envelope_v3(&snap_meta, &captured.data);
            let snap = Snapshot::delta(snap_idx, snap_term, base_idx, enveloped);
            if let Err(e) = store.save_paced(&snap, rate, pacer.as_deref()) {
                tracing::warn!(snap_idx, error = %e, "background paced delta snapshot save failed");
                let _ = done_tx.blocking_send(SnapDoneMsg {
                    snap_idx,
                    is_full: false,
                    succeeded: false,
                    error_msg: Some(e.to_string()),
                    referenced_segs: FxHashSet::default(),
                    notifies,
                });
                return;
            }
            let _ = done_tx.blocking_send(SnapDoneMsg {
                snap_idx,
                is_full: false,
                succeeded: true,
                error_msg: None,
                referenced_segs: captured.referenced_cold_segs,
                notifies,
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

#[cfg(test)]
mod tests {
    use super::*;
    use kvox_mvcc::PutCmd;
    use tempfile::tempdir;

    #[test]
    fn test_p0_default_server_config_disables_lease_read() {
        let cfg = ServerConfig::default();
        assert!(
            !cfg.lease_read_enabled,
            "ServerConfig::default().lease_read_enabled must be false (opt-in)"
        );
    }

    #[tokio::test]
    async fn test_p0_single_node_lease_read_requires_term_ready_and_readindex_default() {
        let dir = tempdir().expect("tempdir");
        let cfg = ServerConfig {
            node_id: 1,
            data_dir: dir.path().to_path_buf(),
            listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
            listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
            peers: vec![PeerSpec {
                id: 1,
                name: "kvox-1".into(),
                peer_addr: "127.0.0.1:0".parse().expect("addr"),
                client_addr: "127.0.0.1:0".parse().expect("addr"),
            }],
            wal_sync_mode: kvox_storage::SyncMode::Fsync,
            lease_read_enabled: true,
            ..Default::default()
        };

        let (sd_tx, sd_rx) = watch::channel(false);
        let node = KvoxNode::start(cfg, sd_rx).expect("start node");

        // Wait for single-node election + term_ready.
        for _ in 0..100 {
            if node.is_leader() && node.shared.term_ready.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(node.is_leader());
        assert!(node.shared.term_ready.load(Ordering::Acquire));

        // Simulate single-node before term_start_index commits: inline LeaseRead MUST refuse!
        node.shared.term_ready.store(false, Ordering::Release);
        assert!(
            node.try_inline_fast_get(b"k1", false).is_none(),
            "single-node LeaseRead must NOT serve inline reads when term_ready == false"
        );
        node.shared.term_ready.store(true, Ordering::Release);
        assert!(
            node.try_inline_fast_get(b"k1", false).is_some(),
            "single-node LeaseRead may serve once term_ready == true"
        );

        let _ = sd_tx.send(true);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_p0_wal_persist_failure_poisons_node_fail_closed() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().expect("tempdir");
        let cfg = ServerConfig {
            node_id: 1,
            data_dir: dir.path().to_path_buf(),
            listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
            listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
            peers: vec![PeerSpec {
                id: 1,
                name: "kvox-1".into(),
                peer_addr: "127.0.0.1:0".parse().expect("addr"),
                client_addr: "127.0.0.1:0".parse().expect("addr"),
            }],
            wal_sync_mode: kvox_storage::SyncMode::Fsync,
            wal_segment_size: 512, // tiny segment so next write rotates!
            ..Default::default()
        };

        let (sd_tx, sd_rx) = watch::channel(false);
        let node = KvoxNode::start(cfg, sd_rx).expect("start node");
        for _ in 0..100 {
            if node.is_leader() && node.shared.term_ready.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(node.is_leader());

        // Make WAL directory read-only so WAL rotation fails with real EACCES!
        let wal_dir = dir.path().join("wal");
        fs::set_permissions(&wal_dir, fs::Permissions::from_mode(0o555)).expect("chmod 0555");

        let mut saw_err = false;
        for i in 0..10 {
            let res = node
                .propose(StateMachineCommand::Put(PutCmd {
                    key: Bytes::from(format!("k{i}")),
                    value: Bytes::from(vec![b'z'; 400]),
                    lease: 0,
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                }))
                .await;
            if res.is_err() {
                saw_err = true;
                break;
            }
        }

        // Restore perms so TempDir cleanup succeeds!
        let _ = fs::set_permissions(&wal_dir, fs::Permissions::from_mode(0o755));

        assert!(saw_err, "WAL failure must fail client proposal");
        // Node must be poisoned, unready, no longer leader, and fatal_rx populated!
        for _ in 0..50 {
            if node.is_poisoned() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            node.is_poisoned(),
            "node must poison fail-closed on WAL error"
        );
        assert!(!node.is_leader(), "poisoned node must revoke leadership");
        assert!(!node.is_ready(), "poisoned node must mark /readyz false");
        assert!(
            node.subscribe_fatal().borrow().is_some(),
            "fatal watch channel must report persistence failure reason"
        );

        let _ = sd_tx.send(true);
    }

    #[tokio::test]
    async fn test_p0_cluster_id_persisted_across_wal_and_snapshot_restart() {
        let dir = tempdir().expect("tempdir");
        let persisted_cid = 0xDEAD_BEEF_1234_5678u64;
        {
            let cfg = ServerConfig {
                node_id: 1,
                cluster_id: persisted_cid,
                data_dir: dir.path().to_path_buf(),
                listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
                listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
                peers: vec![PeerSpec {
                    id: 1,
                    name: "kvox-1".into(),
                    peer_addr: "127.0.0.1:0".parse().expect("addr"),
                    client_addr: "127.0.0.1:0".parse().expect("addr"),
                }],
                wal_sync_mode: kvox_storage::SyncMode::Fsync,
                snapshot_entries: 2,
                ..Default::default()
            };
            let (sd_tx, sd_rx) = watch::channel(false);
            let node = KvoxNode::start(cfg, sd_rx).expect("start node");
            for _ in 0..100 {
                if node.is_leader() && node.shared.term_ready.load(Ordering::Acquire) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            for i in 0..5u32 {
                node.propose(StateMachineCommand::Put(PutCmd {
                    key: Bytes::from(format!("cid-k{i}")),
                    value: Bytes::from_static(b"v"),
                    lease: 0,
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                }))
                .await
                .expect("put");
            }
            // Wait for background snapshot to complete.
            for _ in 0..100 {
                if node.metrics.snapshots_full_total.load(Ordering::Relaxed) >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _ = sd_tx.send(true);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Restart with a DIFFERENT configured cluster_id -> durable persisted_cid MUST win!
        let cfg2 = ServerConfig {
            node_id: 1,
            cluster_id: 999_999,
            data_dir: dir.path().to_path_buf(),
            listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
            listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
            peers: vec![PeerSpec {
                id: 1,
                name: "kvox-1".into(),
                peer_addr: "127.0.0.1:0".parse().expect("addr"),
                client_addr: "127.0.0.1:0".parse().expect("addr"),
            }],
            wal_sync_mode: kvox_storage::SyncMode::Fsync,
            ..Default::default()
        };
        let (sd_tx2, sd_rx2) = watch::channel(false);
        let node2 = KvoxNode::start(cfg2, sd_rx2).expect("restart node");
        assert_eq!(
            node2.cfg.cluster_id, persisted_cid,
            "persisted ClusterID from WAL/snapshot must survive restarts!"
        );
        let _ = sd_tx2.send(true);
    }

    #[tokio::test]
    async fn test_p0_defragment_disarms_only_own_member_alarm() {
        let dir = tempdir().expect("tempdir");
        let cfg = ServerConfig {
            node_id: 1,
            data_dir: dir.path().to_path_buf(),
            listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
            listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
            peers: vec![PeerSpec {
                id: 1,
                name: "kvox-1".into(),
                peer_addr: "127.0.0.1:0".parse().expect("addr"),
                client_addr: "127.0.0.1:0".parse().expect("addr"),
            }],
            wal_sync_mode: kvox_storage::SyncMode::Fsync,
            disk_min_free_bytes: 1024, // plenty of free space so defrag auto-disarms node 1
            ..Default::default()
        };
        let (sd_tx, sd_rx) = watch::channel(false);
        let node = KvoxNode::start(cfg, sd_rx).expect("start node");
        for _ in 0..100 {
            if node.is_leader() && node.shared.term_ready.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(node.is_leader());

        // Activate NoSpace alarms on BOTH node 1 (self) AND node 2 (another member).
        node.propose(StateMachineCommand::Alarm {
            action: AlarmAction::Activate,
            member_id: 1,
            alarm: AlarmType::NoSpace,
        })
        .await
        .expect("alarm 1");
        node.propose(StateMachineCommand::Alarm {
            action: AlarmAction::Activate,
            member_id: 2,
            alarm: AlarmType::NoSpace,
        })
        .await
        .expect("alarm 2");
        assert!(node.mvcc.has_alarm_for_member(1, AlarmType::NoSpace));
        assert!(node.mvcc.has_alarm_for_member(2, AlarmType::NoSpace));

        // Defragment on node 1 MUST disarm ONLY node 1's alarm, NEVER node 2's!
        node.defragment().await.expect("defragment");
        assert!(
            !node.mvcc.has_alarm_for_member(1, AlarmType::NoSpace),
            "defragment should auto-disarm own member_id=1 alarm"
        );
        assert!(
            node.mvcc.has_alarm_for_member(2, AlarmType::NoSpace),
            "defragment MUST NOT clear another member's (member_id=2) alarm with member_id=0!"
        );

        let _ = sd_tx.send(true);
    }

    #[tokio::test]
    async fn test_p0_curp_disabled_by_default_and_wait_synced_never_hangs() {
        assert!(
            !ServerConfig::default().enable_curp,
            "CURP must be disabled by default (opt-in --enable-curp)"
        );

        let dir = tempdir().expect("tempdir");
        let cfg = ServerConfig {
            node_id: 1,
            data_dir: dir.path().to_path_buf(),
            listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
            listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
            peers: vec![PeerSpec {
                id: 1,
                name: "kvox-1".into(),
                peer_addr: "127.0.0.1:0".parse().expect("addr"),
                client_addr: "127.0.0.1:0".parse().expect("addr"),
            }],
            wal_sync_mode: kvox_storage::SyncMode::Fsync,
            enable_curp: true,
            ..Default::default()
        };
        let (sd_tx, sd_rx) = watch::channel(false);
        let node = KvoxNode::start(cfg, sd_rx).expect("start node");
        for _ in 0..100 {
            if node.is_leader() && node.shared.term_ready.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(node.is_leader());

        // WaitSynced for an unknown ProposeId MUST return immediately (not hang forever!).
        let unknown = ProposeId {
            client_id: 999,
            seq_num: 42,
        };
        let res = tokio::time::timeout(Duration::from_secs(2), node.curp_wait_synced(unknown))
            .await
            .expect("WaitSynced for unknown ProposeId must not hang!");
        assert!(res.is_err());

        let _ = sd_tx.send(true);
    }

    #[tokio::test]
    async fn test_p1_lease_id_positive_63bit_for_fnv_node_id_and_no_collision_on_restart() {
        let dir = tempdir().expect("tempdir");
        // FNV-like node_id with bit 23 set (`(id as i64) << 40` would overflow negative!).
        let fnv_node_id: u64 = 0x9e37_79b9_7f80_0001;
        let make_cfg = || ServerConfig {
            node_id: fnv_node_id,
            data_dir: dir.path().to_path_buf(),
            listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
            listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
            peers: vec![PeerSpec {
                id: fnv_node_id,
                name: "kvox-fnv".into(),
                peer_addr: "127.0.0.1:0".parse().expect("addr"),
                client_addr: "127.0.0.1:0".parse().expect("addr"),
            }],
            wal_sync_mode: kvox_storage::SyncMode::Fsync,
            ..Default::default()
        };

        let first_id = {
            let (sd_tx, sd_rx) = watch::channel(false);
            let node = KvoxNode::start(make_cfg(), sd_rx).expect("start node 1");
            for _ in 0..100 {
                if node.is_leader() && node.shared.term_ready.load(Ordering::Acquire) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(node.is_leader());
            let id = node.alloc_lease_id();
            assert!(
                id > 0,
                "allocated lease ID must be positive 63-bit, got {id}"
            );
            node.propose(StateMachineCommand::LeaseGrant { id, ttl: 60 })
                .await
                .expect("grant lease");
            let _ = sd_tx.send(true);
            tokio::time::sleep(Duration::from_millis(50)).await;
            id
        };

        // Restart node on same data_dir: next allocated lease ID must NOT collide with persisted lease!
        let (sd_tx, sd_rx) = watch::channel(false);
        let node2 = KvoxNode::start(make_cfg(), sd_rx).expect("start node 2");
        for _ in 0..100 {
            if node2.is_leader() && node2.shared.term_ready.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(node2.is_leader());
        let second_id = node2.alloc_lease_id();
        assert!(
            second_id > 0,
            "restarted lease ID must be positive, got {second_id}"
        );
        assert_ne!(
            second_id, first_id,
            "restarted node must not collide with persisted lease ID {first_id}"
        );
        let _ = sd_tx.send(true);
    }

    #[tokio::test]
    async fn test_r16_concurrent_disjoint_curp_speculative_revisions_match_mvcc() {
        let dir = tempdir().expect("tempdir");
        let cfg = ServerConfig {
            node_id: 1,
            data_dir: dir.path().to_path_buf(),
            listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
            listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
            peers: vec![PeerSpec {
                id: 1,
                name: "kvox-curp".into(),
                peer_addr: "127.0.0.1:0".parse().expect("addr"),
                client_addr: "127.0.0.1:0".parse().expect("addr"),
            }],
            wal_sync_mode: kvox_storage::SyncMode::Fsync,
            enable_curp: true,
            ..Default::default()
        };
        let (sd_tx, sd_rx) = watch::channel(false);
        let node = KvoxNode::start(cfg, sd_rx).expect("start node");
        for _ in 0..100 {
            if node.is_leader() && node.shared.term_ready.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(node.is_leader());

        // Launch 8 concurrent disjoint CURP fast-path Puts in parallel!
        let mut futs = Vec::with_capacity(8);
        for i in 1..=8u64 {
            let n = Arc::clone(&node);
            futs.push(tokio::spawn(async move {
                let key = Bytes::from(format!("curp/disjoint/{i:02}"));
                let val = Bytes::from(format!("val-{i:02}"));
                let cmd = StateMachineCommand::Put(kvox_mvcc::PutCmd {
                    key: key.clone(),
                    value: val,
                    lease: 0,
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                });
                let pid = ProposeId {
                    client_id: 777,
                    seq_num: i,
                };
                let reply = n.curp_propose(pid, cmd).await.expect("curp propose");
                (key, reply)
            }));
        }

        let mut results = Vec::with_capacity(8);
        for h in futs {
            results.push(h.await.expect("join"));
        }

        let mut seen_revs = std::collections::HashSet::new();
        for (key, reply) in &results {
            assert!(
                reply.fast_ok && !reply.conflict,
                "disjoint concurrent CURP write must hit fast path: fast_ok={} conflict={}",
                reply.fast_ok,
                reply.conflict
            );
            let spec_rev = match reply.spec_result.as_ref() {
                Some(CommandResult::Put(po)) => po.revision,
                other => panic!("expected exact speculative PutOutput, got {other:?}"),
            };
            assert!(
                seen_revs.insert(spec_rev),
                "speculative revision {spec_rev} must be unique across concurrent CURP writes"
            );
            // Verify committed MVCC state matches the exact speculative revision!
            let range_out = node
                .linearizable_read_with(|| {
                    node.mvcc
                        .range(&kvox_mvcc::RangeCmd {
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
                        })
                        .map_err(NodeError::Mvcc)
                })
                .await
                .expect("linearizable read");
            assert_eq!(range_out.kvs.len(), 1);
            assert_eq!(
                range_out.kvs[0].mod_revision, spec_rev,
                "committed MVCC mod_revision MUST equal CURP speculative revision!"
            );
        }
        let _ = sd_tx.send(true);
    }
}
