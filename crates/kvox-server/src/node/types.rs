use super::*;

/// Bridges `kvox_storage::WalEntryReader` (positional `pread`) to `kvox_consensus::LogPayloadReader`,
/// stripping the 1B/17B `encode_wal_entry` prefix so `RaftLog` can evict cold persisted payloads.
pub(super) struct WalLogPayloadReader {
    pub(super) inner: WalEntryReader,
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
pub(super) const MAX_LEADER_INFLIGHT_READ_ROUNDS: usize = 1;
/// Followers keep 1 in-flight `ReadIndexReq` to coalesce all local follower reads into O(1)
/// cross-node RPCs per RTT.
pub(super) const MAX_FOLLOWER_INFLIGHT_READ_ROUNDS: usize = 1;

pub(super) const FWD_STATUS_OK: u8 = 0;
pub(super) const FWD_STATUS_NOT_LEADER: u8 = 1;
pub(super) const FWD_STATUS_NO_SPACE: u8 = 2;
pub(super) const FWD_STATUS_RETRYABLE: u8 = 3;
pub(super) const FWD_STATUS_LEASE_NOT_FOUND: u8 = 4;
pub(super) const FWD_STATUS_KEY_NOT_FOUND: u8 = 5;
pub(super) const FWD_STATUS_CODEC: u8 = 6;
pub(super) const FWD_STATUS_COMPACTED: u8 = 7;
pub(super) const FWD_STATUS_FUTURE_REV: u8 = 8;
pub(super) const FWD_STATUS_CANCELED: u8 = 9;
pub(super) const FWD_STATUS_EMPTY_KEY: u8 = 10;
pub(super) const FWD_STATUS_VALUE_PROVIDED: u8 = 11;
pub(super) const FWD_STATUS_LEASE_PROVIDED: u8 = 12;
pub(super) const FWD_STATUS_TOO_MANY_OPS: u8 = 13;
pub(super) const FWD_STATUS_DUP_KEY_IN_TXN: u8 = 14;
pub(super) const FWD_STATUS_INVALID_SORT: u8 = 15;
pub(super) const FWD_STATUS_RESPONSE_TOO_LARGE: u8 = 16;

pub(super) fn encode_forward_resp_fields(res: &NodeResult<CommandResult>) -> (u8, Bytes) {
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

pub(super) fn decode_forward_resp(status: u8, payload: Bytes) -> NodeResult<CommandResult> {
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
    pub(super) fn send_with_transport(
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

pub(super) struct ProposalReq {
    pub(super) cmd: StateMachineCommand,
    pub(super) pre_encoded: Option<Bytes>,
    pub(super) propose_id: Option<ProposeId>,
    pub(super) reply: DirectProposalReply,
}

pub(super) struct ForwardWriteReq {
    pub(super) cmd: StateMachineCommand,
    pub(super) auth_rev: u64,
    pub(super) stream_id: u32,
    pub(super) tx: mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
}

pub(super) struct PendingForwardedWrite {
    pub(super) stream_id: u32,
    pub(super) tx: mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
    pub(super) term: u64,
    pub(super) sent_at: Instant,
}

/// Per-generation completion slot shared by all concurrent readers coalesced into ONE
/// unbroadcast Raft §6.4 `ReadIndex` quorum heartbeat round.
///
/// Zero thundering herd: resolving generation `K` ONLY wakes tasks waiting on generation `K`
/// (never waking generation `K + 1` waiters), with zero `RwLock` or per-read allocations!
pub struct ReadBatchSlot {
    /// 0 = pending, 1 = quorum confirmed, 2 = failed (step-down / LeaderNotReady / shutdown)
    pub(super) state: AtomicU8,
    pub(super) term: AtomicU64,
    pub(super) read_index: AtomicU64,
    pub(super) notify: tokio::sync::Notify,
}

impl ReadBatchSlot {
    #[inline]
    pub(super) fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
            term: AtomicU64::new(0),
            read_index: AtomicU64::new(0),
            notify: tokio::sync::Notify::new(),
        }
    }

    #[inline]
    pub(super) fn complete_ok(&self, term: u64, read_index: LogIndex) {
        self.term.store(term, Ordering::Relaxed);
        self.read_index.store(read_index, Ordering::Relaxed);
        self.state.store(1, Ordering::Release);
        self.notify.notify_waiters();
    }

    #[inline]
    pub(super) fn fail(&self) {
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

pub(super) struct ReadHubInner {
    /// Current UNBROADCAST slot that newly arriving reads enroll into.
    /// Strict Raft §6.4 Invariant: NO heartbeat for `staged_slot` has been broadcast yet;
    /// `RaftDriver` MUST seal & replace `staged_slot` BEFORE recording `commit_index`
    /// and broadcasting the quorum heartbeat for the sealed slot.
    pub(super) staged_slot: Option<Arc<ReadBatchSlot>>,
    pub(super) staged_count: usize,
    pub(super) staged_enrolls: usize,
    pub(super) notified: bool,
}

/// Zero-thundering-herd Batched `ReadIndex` coalescer (strictly Raft §6.4 compliant).
///
/// Coalesces all concurrent reads arriving BEFORE the next quorum heartbeat hits the wire into
/// a single shared `Arc<ReadBatchSlot>` (one allocation per entire batch of 64–128 reads),
/// guaranteeing a read arriving AFTER a heartbeat was sent ALWAYS waits for a brand-new round.
pub struct ReadIndexHub {
    pub(super) inner: parking_lot::Mutex<ReadHubInner>,
    pub(super) staged_count_atomic: AtomicUsize,
    pub(super) staged_enrolls_atomic: AtomicUsize,
    pub(super) driver_notify: tokio::sync::Notify,
}

impl ReadIndexHub {
    pub(super) fn new() -> Self {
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
    pub(super) fn seal_staged(&self) -> Option<(Arc<ReadBatchSlot>, usize)> {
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

    pub(super) fn fail_staged(&self) {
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
pub(super) enum CurpReq {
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

pub(super) enum ClusterOpReq {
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

pub(super) enum PendingConfReply {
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
