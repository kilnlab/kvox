use bytes::Bytes;
use smallvec::SmallVec;
use thiserror::Error;

pub type NodeId = u64;
pub type Term = u64;
pub type LogIndex = u64;

/// Unique client proposal identifier used by CURP fast path & recovery deduplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProposeId {
    pub client_id: u64,
    pub seq_num: u64,
}

/// Key span used for CURP commutativity conflict detection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum KeySpan {
    Single(Bytes),
    Range { start: Bytes, end: Option<Bytes> },
    All,
}

impl KeySpan {
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Range {
                start,
                end: Some(e),
            } => start >= e,
            _ => false,
        }
    }

    pub fn contains(&self, k: &[u8]) -> bool {
        match self {
            Self::All => true,
            Self::Single(s) => s.as_ref() == k,
            Self::Range { start, end } => {
                if k < start.as_ref() {
                    return false;
                }
                match end {
                    Some(e) => k < e.as_ref(),
                    None => true,
                }
            }
        }
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        match (self, other) {
            (Self::All, _) | (_, Self::All) => true,
            (Self::Single(a), Self::Single(b)) => a == b,
            (Self::Single(k), r) | (r, Self::Single(k)) => r.contains(k),
            (Self::Range { start: s1, end: e1 }, Self::Range { start: s2, end: e2 }) => {
                let s1_lt_e2 = e2.as_ref().is_none_or(|e| s1 < e);
                let s2_lt_e1 = e1.as_ref().is_none_or(|e| s2 < e);
                s1_lt_e2 && s2_lt_e1
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    PreCandidate,
    Candidate,
    Leader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HardState {
    pub term: Term,
    pub voted_for: Option<NodeId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub index: LogIndex,
    pub term: Term,
    pub propose_id: Option<ProposeId>,
    pub data: Bytes,
}

/// Entry held in a replica's CURP speculative pool prior to Raft `after_sync` commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecEntry {
    pub id: ProposeId,
    pub term: Term,
    pub data: Bytes,
    pub spans: SmallVec<[KeySpan; 2]>,
}

#[derive(Debug, Clone)]
pub struct RaftConfig {
    pub node_id: NodeId,
    pub peers: Vec<NodeId>,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub max_inflight_msgs: usize,
    pub max_append_bytes: usize,
    pub max_clock_drift_pct: u64,
    pub lease_safety_margin_ms: u64,
    pub lease_read_enabled: bool,
    pub rng_seed: u64,
}

impl RaftConfig {
    pub fn new(node_id: NodeId, peers: Vec<NodeId>) -> Self {
        Self {
            node_id,
            peers,
            election_timeout_min_ms: 300,
            election_timeout_max_ms: 600,
            heartbeat_interval_ms: 50,
            max_inflight_msgs: 256,
            max_append_bytes: 8 * 1024 * 1024,
            max_clock_drift_pct: 5,
            lease_safety_margin_ms: 30,
            lease_read_enabled: true,
            rng_seed: node_id.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A,
        }
    }

    /// Computes conservative leader lease duration accounting for bounded monotonic clock drift.
    pub fn safe_lease_ms(&self) -> u64 {
        let adjusted =
            self.election_timeout_min_ms.saturating_mul(100) / (100 + self.max_clock_drift_pct);
        adjusted.saturating_sub(self.lease_safety_margin_ms)
    }

    #[inline]
    pub fn quorum(&self) -> usize {
        self.peers.len() / 2 + 1
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RaftMessage {
    PreVoteReq {
        term: Term,
        candidate_id: NodeId,
        last_log_index: LogIndex,
        last_log_term: Term,
    },
    PreVoteResp {
        term: Term,
        from: NodeId,
        vote_granted: bool,
    },
    RequestVoteReq {
        term: Term,
        candidate_id: NodeId,
        last_log_index: LogIndex,
        last_log_term: Term,
    },
    RequestVoteResp {
        term: Term,
        from: NodeId,
        vote_granted: bool,
        spec_pool: Vec<SpecEntry>,
    },
    AppendEntriesReq {
        term: Term,
        leader_id: NodeId,
        prev_log_index: LogIndex,
        prev_log_term: Term,
        entries: Vec<LogEntry>,
        leader_commit: LogIndex,
        send_ms: u64,
        read_round: u64,
    },
    AppendEntriesResp {
        term: Term,
        from: NodeId,
        success: bool,
        match_index: LogIndex,
        conflict_term: Term,
        conflict_index: LogIndex,
        echo_send_ms: u64,
        echo_read_round: u64,
    },
    InstallSnapshotReq {
        term: Term,
        leader_id: NodeId,
        last_included_index: LogIndex,
        last_included_term: Term,
        data: Bytes,
        send_ms: u64,
    },
    InstallSnapshotResp {
        term: Term,
        from: NodeId,
        success: bool,
        match_index: LogIndex,
        echo_send_ms: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundMessage {
    pub to: NodeId,
    pub msg: RaftMessage,
}

#[derive(Debug, Clone)]
pub struct PersistBatch {
    pub batch_id: u64,
    pub hard_state: Option<HardState>,
    pub truncate_to: Option<LogIndex>,
    pub entries: Vec<LogEntry>,
    pub curp_inserts: Vec<SpecEntry>,
    pub curp_removes: Vec<ProposeId>,
    pub snapshot: Option<(LogIndex, Term, Bytes)>,
}

impl PersistBatch {
    pub fn is_empty(&self) -> bool {
        self.hard_state.is_none()
            && self.truncate_to.is_none()
            && self.entries.is_empty()
            && self.curp_inserts.is_empty()
            && self.curp_removes.is_empty()
            && self.snapshot.is_none()
    }
}

/// Released once a replica has durably persisted a conflict-free CURP command locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurpFastAck {
    pub id: ProposeId,
    pub term: Term,
    pub is_leader: bool,
    pub log_index: Option<LogIndex>,
}

/// Immediate outcome of `RaftCore::propose_curp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CurpProposeOutcome {
    /// Accepted into speculative pool; `CurpFastAck` will be emitted in `Ready` once
    /// local WAL persistence completes. On leader, `log_index` is the assigned Raft index.
    FastPending {
        term: Term,
        is_leader: bool,
        log_index: Option<LogIndex>,
    },
    /// Key conflict detected in `spec_pool`; on leader it was still appended to Raft
    /// at `log_index` for slow-path `WaitSynced`.
    Conflict {
        term: Term,
        is_leader: bool,
        log_index: Option<LogIndex>,
    },
    /// Already committed earlier (idempotent retry).
    AlreadyCommitted { term: Term },
}

/// Result of requesting a linearizable read barrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinearizableReadDecision {
    /// Leader lease is valid: serve immediately in 0 RTT once `applied_index >= read_index`.
    LeaseImmediate { read_index: LogIndex },
    /// Lease unavailable or disabled: wait for Batched ReadIndex confirmation `read_id`.
    ReadIndexPending { read_id: u64 },
}

/// Output produced by driving [`crate::raft::RaftCore`].
#[derive(Debug, Default)]
pub struct Ready {
    pub persist: Option<PersistBatch>,
    pub messages: Vec<OutboundMessage>,
    pub committed_entries: Vec<LogEntry>,
    pub installed_snapshot: Option<(LogIndex, Term, Bytes)>,
    pub ready_reads: Vec<(u64, LogIndex)>,
    pub curp_fast_acks: Vec<CurpFastAck>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    #[error("not leader (known leader: {leader_id:?})")]
    NotLeader { leader_id: Option<NodeId> },

    #[error("leader not ready in current term")]
    LeaderNotReady,

    #[error("wire codec error: {0}")]
    Wire(String),
}

const SNAP_ENV_MAGIC: [u8; 4] = *b"RCSN";

/// Wraps application snapshot bytes with the consensus-layer CURP dedup IDs committed
/// in `snapshot_term` so snapshot compaction/restarts never resurrect already-committed
/// CURP commands.
pub fn encode_snapshot_envelope(committed_curp: &[ProposeId], app_data: &Bytes) -> Bytes {
    use bytes::{BufMut, BytesMut};
    let mut buf = BytesMut::with_capacity(8 + committed_curp.len() * 16 + app_data.len());
    buf.put_slice(&SNAP_ENV_MAGIC);
    buf.put_u32_le(committed_curp.len() as u32);
    for pid in committed_curp {
        buf.put_u64_le(pid.client_id);
        buf.put_u64_le(pid.seq_num);
    }
    buf.put_slice(app_data);
    buf.freeze()
}

/// Decodes a snapshot envelope back into `(committed_curp_ids, app_data)`.
/// Tolerates raw un-enveloped bytes gracefully for backwards compatibility.
pub fn decode_snapshot_envelope(raw: &Bytes) -> (Vec<ProposeId>, Bytes) {
    if raw.len() < 8 || raw[0..4] != SNAP_ENV_MAGIC {
        return (Vec::new(), raw.clone());
    }
    let count = u32::from_le_bytes(raw[4..8].try_into().unwrap_or([0; 4])) as usize;
    let header_end = 8 + count * 16;
    if header_end > raw.len() {
        return (Vec::new(), raw.clone());
    }
    let mut ids = Vec::with_capacity(count);
    let mut pos = 8usize;
    for _ in 0..count {
        let client_id = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap_or([0; 8]));
        let seq_num = u64::from_le_bytes(raw[pos + 8..pos + 16].try_into().unwrap_or([0; 8]));
        pos += 16;
        ids.push(ProposeId { client_id, seq_num });
    }
    (ids, raw.slice(header_end..))
}
