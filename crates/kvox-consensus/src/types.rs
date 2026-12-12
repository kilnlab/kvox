use std::collections::BTreeMap;
use std::io::{Read, Write};

use bytes::{BufMut, Bytes, BytesMut};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum EntryType {
    #[default]
    Normal = 0,
    ConfChange = 1,
}

impl EntryType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::ConfChange,
            _ => Self::Normal,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub index: LogIndex,
    pub term: Term,
    pub entry_type: EntryType,
    pub propose_id: Option<ProposeId>,
    pub data: Bytes,
}

/// Metadata for a single cluster member (voting or non-voting learner).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberInfo {
    pub id: NodeId,
    pub name: String,
    pub peer_urls: Vec<String>,
    pub client_urls: Vec<String>,
    pub is_learner: bool,
}

/// Authoritative Raft cluster membership configuration persisted in WAL & snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClusterConfig {
    pub members: BTreeMap<NodeId, MemberInfo>,
    pub next_member_id: NodeId,
}

impl ClusterConfig {
    pub fn from_voters(voters: &[NodeId]) -> Self {
        let mut members = BTreeMap::new();
        let mut max_id = 0u64;
        for &id in voters {
            if id > max_id {
                max_id = id;
            }
            members.insert(
                id,
                MemberInfo {
                    id,
                    name: format!("kvox-{id}"),
                    peer_urls: Vec::new(),
                    client_urls: Vec::new(),
                    is_learner: false,
                },
            );
        }
        Self {
            members,
            next_member_id: max_id.saturating_add(1).max(1),
        }
    }

    pub fn from_members(list: Vec<MemberInfo>) -> Self {
        let mut members = BTreeMap::new();
        let mut max_id = 0u64;
        for m in list {
            if m.id > max_id {
                max_id = m.id;
            }
            members.insert(m.id, m);
        }
        Self {
            members,
            next_member_id: max_id.saturating_add(1).max(1),
        }
    }

    #[inline]
    pub fn voters(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.members
            .values()
            .filter(|m| !m.is_learner)
            .map(|m| m.id)
    }

    #[inline]
    pub fn learners(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.members.values().filter(|m| m.is_learner).map(|m| m.id)
    }

    #[inline]
    pub fn voter_count(&self) -> usize {
        self.members.values().filter(|m| !m.is_learner).count()
    }

    #[inline]
    pub fn learner_count(&self) -> usize {
        self.members.values().filter(|m| m.is_learner).count()
    }

    #[inline]
    pub fn quorum(&self) -> usize {
        self.voter_count() / 2 + 1
    }

    #[inline]
    pub fn is_voter(&self, id: NodeId) -> bool {
        self.members.get(&id).is_some_and(|m| !m.is_learner)
    }

    #[inline]
    pub fn is_learner(&self, id: NodeId) -> bool {
        self.members.get(&id).is_some_and(|m| m.is_learner)
    }

    #[inline]
    pub fn contains(&self, id: NodeId) -> bool {
        self.members.contains_key(&id)
    }

    pub fn all_peer_ids(&self) -> Vec<NodeId> {
        self.members.keys().copied().collect()
    }

    pub fn alloc_next_member_id(&self) -> NodeId {
        let max_existing = self.members.keys().copied().max().unwrap_or(0);
        self.next_member_id
            .max(max_existing.saturating_add(1))
            .max(1)
    }

    pub fn has_peer_url_conflict(
        &self,
        urls: &[String],
        ignore_id: Option<NodeId>,
    ) -> Option<String> {
        for m in self.members.values() {
            if Some(m.id) == ignore_id {
                continue;
            }
            for existing in &m.peer_urls {
                let norm_e = normalize_peer_url(existing);
                for cand in urls {
                    if normalize_peer_url(cand) == norm_e {
                        return Some(cand.clone());
                    }
                }
            }
        }
        None
    }

    pub fn apply_conf_change(&mut self, cc: &ConfChange) {
        match cc {
            ConfChange::AddNode {
                id,
                name,
                peer_urls,
                client_urls,
                is_learner,
            } => {
                self.members.insert(
                    *id,
                    MemberInfo {
                        id: *id,
                        name: name.clone(),
                        peer_urls: peer_urls.clone(),
                        client_urls: client_urls.clone(),
                        is_learner: *is_learner,
                    },
                );
                if *id >= self.next_member_id {
                    self.next_member_id = id.saturating_add(1);
                }
            }
            ConfChange::RemoveNode { id } => {
                self.members.remove(id);
                if *id >= self.next_member_id {
                    self.next_member_id = id.saturating_add(1);
                }
            }
            ConfChange::PromoteLearner { id } => {
                if let Some(m) = self.members.get_mut(id) {
                    m.is_learner = false;
                }
            }
            ConfChange::UpdatePeer { id, peer_urls } => {
                if let Some(m) = self.members.get_mut(id) {
                    m.peer_urls = peer_urls.clone();
                }
            }
            ConfChange::UpdateMemberAttrs {
                id,
                name,
                client_urls,
            } => {
                if let Some(m) = self.members.get_mut(id) {
                    if !name.is_empty() {
                        m.name = name.clone();
                    }
                    if !client_urls.is_empty() {
                        m.client_urls = client_urls.clone();
                    }
                }
            }
        }
    }

    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(128);
        buf.put_u32_le(1); // format version
        buf.put_u64_le(self.next_member_id);
        buf.put_u32_le(self.members.len() as u32);
        for m in self.members.values() {
            buf.put_u64_le(m.id);
            buf.put_u8(u8::from(m.is_learner));
            put_str(&mut buf, &m.name);
            put_str_vec(&mut buf, &m.peer_urls);
            put_str_vec(&mut buf, &m.client_urls);
        }
        buf.freeze()
    }

    pub fn decode(raw: &[u8]) -> Result<Self, ConsensusError> {
        let mut pos = 0usize;
        let ver = read_u32_slice(raw, &mut pos)?;
        if ver != 1 {
            return Err(ConsensusError::Wire(format!(
                "unsupported cluster config version {ver}"
            )));
        }
        let next_member_id = read_u64_slice(raw, &mut pos)?;
        let count = read_u32_slice(raw, &mut pos)? as usize;
        // Minimum serialized MemberInfo size: id(8) + is_learner(1) + name_len(4) +
        // peer_urls_cnt(4) + client_urls_cnt(4) = 21 bytes.
        if count > raw.len().saturating_sub(pos) / 21 {
            return Err(ConsensusError::Wire(format!(
                "cluster config member count {count} exceeds remaining buffer"
            )));
        }
        let mut members = BTreeMap::new();
        for _ in 0..count {
            let id = read_u64_slice(raw, &mut pos)?;
            let is_learner = read_u8_slice(raw, &mut pos)? != 0;
            let name = read_str_slice(raw, &mut pos)?;
            let peer_urls = read_str_vec_slice(raw, &mut pos)?;
            let client_urls = read_str_vec_slice(raw, &mut pos)?;
            members.insert(
                id,
                MemberInfo {
                    id,
                    name,
                    peer_urls,
                    client_urls,
                    is_learner,
                },
            );
        }
        Ok(Self {
            members,
            next_member_id,
        })
    }
}

fn normalize_peer_url(u: &str) -> String {
    let trimmed = u.trim().trim_end_matches('/');
    trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

/// Safe single-step Raft membership change entry payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfChange {
    AddNode {
        id: NodeId,
        name: String,
        peer_urls: Vec<String>,
        client_urls: Vec<String>,
        is_learner: bool,
    },
    RemoveNode {
        id: NodeId,
    },
    PromoteLearner {
        id: NodeId,
    },
    UpdatePeer {
        id: NodeId,
        peer_urls: Vec<String>,
    },
    UpdateMemberAttrs {
        id: NodeId,
        name: String,
        client_urls: Vec<String>,
    },
}

impl ConfChange {
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(64);
        match self {
            Self::AddNode {
                id,
                name,
                peer_urls,
                client_urls,
                is_learner,
            } => {
                buf.put_u8(1);
                buf.put_u64_le(*id);
                buf.put_u8(u8::from(*is_learner));
                put_str(&mut buf, name);
                put_str_vec(&mut buf, peer_urls);
                put_str_vec(&mut buf, client_urls);
            }
            Self::RemoveNode { id } => {
                buf.put_u8(2);
                buf.put_u64_le(*id);
            }
            Self::PromoteLearner { id } => {
                buf.put_u8(3);
                buf.put_u64_le(*id);
            }
            Self::UpdatePeer { id, peer_urls } => {
                buf.put_u8(4);
                buf.put_u64_le(*id);
                put_str_vec(&mut buf, peer_urls);
            }
            Self::UpdateMemberAttrs {
                id,
                name,
                client_urls,
            } => {
                buf.put_u8(5);
                buf.put_u64_le(*id);
                put_str(&mut buf, name);
                put_str_vec(&mut buf, client_urls);
            }
        }
        buf.freeze()
    }

    pub fn decode(raw: &[u8]) -> Result<Self, ConsensusError> {
        let mut pos = 0usize;
        let tag = read_u8_slice(raw, &mut pos)?;
        match tag {
            1 => {
                let id = read_u64_slice(raw, &mut pos)?;
                let is_learner = read_u8_slice(raw, &mut pos)? != 0;
                let name = read_str_slice(raw, &mut pos)?;
                let peer_urls = read_str_vec_slice(raw, &mut pos)?;
                let client_urls = read_str_vec_slice(raw, &mut pos)?;
                Ok(Self::AddNode {
                    id,
                    name,
                    peer_urls,
                    client_urls,
                    is_learner,
                })
            }
            2 => Ok(Self::RemoveNode {
                id: read_u64_slice(raw, &mut pos)?,
            }),
            3 => Ok(Self::PromoteLearner {
                id: read_u64_slice(raw, &mut pos)?,
            }),
            4 => {
                let id = read_u64_slice(raw, &mut pos)?;
                let peer_urls = read_str_vec_slice(raw, &mut pos)?;
                Ok(Self::UpdatePeer { id, peer_urls })
            }
            5 => {
                let id = read_u64_slice(raw, &mut pos)?;
                let name = read_str_slice(raw, &mut pos)?;
                let client_urls = read_str_vec_slice(raw, &mut pos)?;
                Ok(Self::UpdateMemberAttrs {
                    id,
                    name,
                    client_urls,
                })
            }
            other => Err(ConsensusError::Wire(format!(
                "unknown conf change tag {other}"
            ))),
        }
    }
}

fn put_str(dst: &mut BytesMut, s: &str) {
    dst.put_u32_le(s.len() as u32);
    dst.put_slice(s.as_bytes());
}

fn put_str_vec(dst: &mut BytesMut, v: &[String]) {
    dst.put_u32_le(v.len() as u32);
    for s in v {
        put_str(dst, s);
    }
}

fn read_u8_slice(raw: &[u8], pos: &mut usize) -> Result<u8, ConsensusError> {
    if *pos >= raw.len() {
        return Err(ConsensusError::Wire("eof u8".into()));
    }
    let v = raw[*pos];
    *pos += 1;
    Ok(v)
}

fn read_u32_slice(raw: &[u8], pos: &mut usize) -> Result<u32, ConsensusError> {
    if *pos + 4 > raw.len() {
        return Err(ConsensusError::Wire("eof u32".into()));
    }
    let v = u32::from_le_bytes(raw[*pos..*pos + 4].try_into().unwrap_or([0; 4]));
    *pos += 4;
    Ok(v)
}

fn read_u64_slice(raw: &[u8], pos: &mut usize) -> Result<u64, ConsensusError> {
    if *pos + 8 > raw.len() {
        return Err(ConsensusError::Wire("eof u64".into()));
    }
    let v = u64::from_le_bytes(raw[*pos..*pos + 8].try_into().unwrap_or([0; 8]));
    *pos += 8;
    Ok(v)
}

fn read_str_slice(raw: &[u8], pos: &mut usize) -> Result<String, ConsensusError> {
    let len = read_u32_slice(raw, pos)? as usize;
    if pos.checked_add(len).is_none_or(|end| end > raw.len()) {
        return Err(ConsensusError::Wire("eof str".into()));
    }
    let s = String::from_utf8(raw[*pos..*pos + len].to_vec())
        .map_err(|e| ConsensusError::Wire(format!("invalid utf8: {e}")))?;
    *pos += len;
    Ok(s)
}

fn read_str_vec_slice(raw: &[u8], pos: &mut usize) -> Result<Vec<String>, ConsensusError> {
    let n = read_u32_slice(raw, pos)? as usize;
    let max_possible = raw.len().saturating_sub(*pos) / 4;
    if n > max_possible {
        return Err(ConsensusError::Wire(format!(
            "str vec count {n} exceeds remaining buffer"
        )));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(read_str_slice(raw, pos)?);
    }
    Ok(out)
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
    pub initial_cluster: Option<ClusterConfig>,
    pub start_as_learner: bool,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub max_inflight_msgs: usize,
    pub max_append_bytes: usize,
    pub max_clock_drift_pct: u64,
    pub lease_safety_margin_ms: u64,
    pub lease_read_enabled: bool,
    pub strict_reconfig_check: bool,
    pub rng_seed: u64,
}

impl RaftConfig {
    pub fn new(node_id: NodeId, peers: Vec<NodeId>) -> Self {
        Self {
            node_id,
            peers,
            initial_cluster: None,
            start_as_learner: false,
            election_timeout_min_ms: 300,
            election_timeout_max_ms: 600,
            heartbeat_interval_ms: 50,
            max_inflight_msgs: 256,
            max_append_bytes: 8 * 1024 * 1024,
            max_clock_drift_pct: 5,
            lease_safety_margin_ms: 30,
            lease_read_enabled: false,
            strict_reconfig_check: true,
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
        is_leader_transfer: bool,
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
        /// Follower's local monotonic clock (ms) when handling `AppendEntriesReq`
        /// (0 if sent by a legacy v0.5.0 peer). Used for zero-config adaptive
        /// `LeaseRead` inter-node clock drift detection.
        peer_clock_ms: u64,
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
    TimeoutNow {
        term: Term,
        leader_id: NodeId,
    },
    MemberAttrsAnnounce {
        from: NodeId,
        name: String,
        client_urls: Vec<String>,
    },
    /// Chunked streaming snapshot transfer (v0.6.0+, fixed ~128 KiB chunks, O(1) RAM).
    InstallSnapshotChunkReq {
        term: Term,
        leader_id: NodeId,
        snapshot_id: u64,
        last_included_index: LogIndex,
        last_included_term: Term,
        offset: u64,
        data: Bytes,
        done: bool,
        send_ms: u64,
    },
    /// Chunk-level ack for streaming `InstallSnapshotChunkReq`.
    InstallSnapshotChunkResp {
        term: Term,
        from: NodeId,
        snapshot_id: u64,
        accepted: bool,
        next_offset: u64,
        done: bool,
        match_index: LogIndex,
        echo_send_ms: u64,
    },
    /// Follower-to-leader internal alarm report over authenticated peer transport
    /// (avoids needing client RBAC tokens or Client CA to activate/disarm own NOSPACE alarm).
    AlarmReport {
        from: NodeId,
        activate: bool,
        alarm: u8,
    },
    /// Raft §6.4 Follower-to-Leader linearizable ReadIndex request (v0.6.0 R16+).
    ReadIndexReq {
        term: Term,
        from: NodeId,
        req_id: u64,
    },
    /// Raft §6.4 Leader-to-Follower linearizable ReadIndex response carrying quorum-confirmed
    /// `read_index` (Follower MUST wait until `applied_index >= read_index` before serving).
    ReadIndexResp {
        term: Term,
        from: NodeId,
        req_id: u64,
        ok: bool,
        read_index: LogIndex,
    },
    /// Zero-copy Follower-to-Leader binary proposal forward over persistent `KVPX` peer socket.
    /// `auth_rev` carries the Follower's local `MvccStore::auth_revision()` at RBAC validation
    /// time (`0` when Auth/RBAC is disabled); Leader rejects with retryable fallback if Auth is
    /// enabled and `auth_rev` differs or an Auth mutation is in flight.
    ForwardProposeReq {
        from: NodeId,
        req_id: u64,
        data: Bytes,
        auth_rev: u64,
    },
    /// Leader-to-Follower binary proposal result response (`status == 0` => encoded `CommandResult`).
    ForwardProposeResp {
        from: NodeId,
        req_id: u64,
        term: Term,
        status: u8,
        payload: Bytes,
    },
}

impl RaftMessage {
    /// Returns the claimed sender `NodeId` carried in this wire message.
    #[inline]
    pub fn sender_id(&self) -> NodeId {
        match self {
            Self::PreVoteReq { candidate_id, .. } | Self::RequestVoteReq { candidate_id, .. } => {
                *candidate_id
            }
            Self::AppendEntriesReq { leader_id, .. }
            | Self::InstallSnapshotReq { leader_id, .. }
            | Self::TimeoutNow { leader_id, .. }
            | Self::InstallSnapshotChunkReq { leader_id, .. } => *leader_id,
            Self::PreVoteResp { from, .. }
            | Self::RequestVoteResp { from, .. }
            | Self::AppendEntriesResp { from, .. }
            | Self::InstallSnapshotResp { from, .. }
            | Self::MemberAttrsAnnounce { from, .. }
            | Self::InstallSnapshotChunkResp { from, .. }
            | Self::AlarmReport { from, .. }
            | Self::ReadIndexReq { from, .. }
            | Self::ReadIndexResp { from, .. }
            | Self::ForwardProposeReq { from, .. }
            | Self::ForwardProposeResp { from, .. } => *from,
        }
    }

    /// Returns `true` for consensus control messages that MUST NEVER be evicted by bulk
    /// replication (`AppendEntries` with entries / snapshot chunks) in outbound peer queues.
    #[inline]
    pub fn is_control_priority(&self) -> bool {
        match self {
            Self::AppendEntriesReq { entries, .. } => entries.is_empty(),
            Self::InstallSnapshotReq { .. }
            | Self::InstallSnapshotChunkReq { .. }
            | Self::ForwardProposeReq { .. } => false,
            Self::ForwardProposeResp { payload, .. } => payload.len() <= 4096,
            Self::PreVoteReq { .. }
            | Self::PreVoteResp { .. }
            | Self::RequestVoteReq { .. }
            | Self::RequestVoteResp { .. }
            | Self::AppendEntriesResp { .. }
            | Self::InstallSnapshotResp { .. }
            | Self::TimeoutNow { .. }
            | Self::MemberAttrsAnnounce { .. }
            | Self::InstallSnapshotChunkResp { .. }
            | Self::AlarmReport { .. }
            | Self::ReadIndexReq { .. }
            | Self::ReadIndexResp { .. } => true,
        }
    }
}

/// Decision returned by `RaftCore::validate_snapshot_chunk_term` for streaming snapshot receivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkInstallAction {
    RejectStaleTerm(Term),
    AlreadyCommitted(LogIndex),
    Accept,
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
    pub cluster_config: Option<(LogIndex, Bytes)>,
}

impl PersistBatch {
    pub fn is_empty(&self) -> bool {
        self.hard_state.is_none()
            && self.truncate_to.is_none()
            && self.entries.is_empty()
            && self.curp_inserts.is_empty()
            && self.curp_removes.is_empty()
            && self.snapshot.is_none()
            && self.cluster_config.is_none()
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
    pub failed_reads: Vec<u64>,
    pub curp_fast_acks: Vec<CurpFastAck>,
    pub conf_changed: Option<ClusterConfig>,
    pub attr_announces: Vec<(NodeId, String, Vec<String>)>,
    pub alarm_reports: Vec<(NodeId, bool, u8)>,
    pub forwarded_proposes: Vec<(NodeId, u64, Bytes, u64)>,
    pub forwarded_responses: Vec<(NodeId, u64, Term, u8, Bytes)>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    #[error("not leader (known leader: {leader_id:?})")]
    NotLeader { leader_id: Option<NodeId> },

    #[error("leader not ready in current term")]
    LeaderNotReady,

    #[error("wire codec error: {0}")]
    Wire(String),

    #[error("membership change already in progress")]
    ConfChangeInProgress,

    #[error("member ID {0} already exists")]
    MemberAlreadyExists(NodeId),

    #[error("peer URL '{0}' already exists")]
    PeerUrlAlreadyExists(String),

    #[error("member {0} not found")]
    MemberNotFound(NodeId),

    #[error("member {0} is not a learner")]
    MemberNotLearner(NodeId),

    #[error(
        "learner {id} not ready for promotion (match={match_index}, leader_commit={leader_commit})"
    )]
    LearnerNotReady {
        id: NodeId,
        match_index: LogIndex,
        leader_commit: LogIndex,
    },

    #[error("too many learner members in cluster")]
    TooManyLearners,

    #[error("cannot remove last voting member")]
    CannotRemoveLastVoter,

    #[error("bad leader transferee {0}")]
    BadLeaderTransferee(NodeId),

    #[error("rpc not supported for learner")]
    NotSupportedForLearner,

    #[error("leadership transfer in progress")]
    TransferInProgress,

    #[error("unhealthy cluster: reconfiguration would lose active quorum")]
    UnhealthyCluster,
}

const SNAP_ENV_MAGIC: [u8; 4] = *b"RCSN";
const SNAP_ENV_V2_MAGIC: [u8; 4] = *b"RCS2";
const SNAP_ENV_V3_MAGIC: [u8; 4] = *b"RCS3";
const MAX_SNAP_CURP_IDS: usize = 1_048_576;
const MAX_SNAP_CC_BYTES: usize = 16 * 1024 * 1024;

/// Consensus-layer metadata carried in a v3 (`RCS3`) snapshot envelope.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotEnvelopeMeta {
    pub committed_curp: Vec<ProposeId>,
    pub cluster_config: Option<ClusterConfig>,
    pub hard_state: Option<HardState>,
    pub cluster_id: Option<u64>,
}

/// Encodes a v3 (`RCS3`) snapshot envelope containing CURP dedup IDs, `ClusterConfig`,
/// durable `HardState`, and `cluster_id`.
pub fn encode_snapshot_envelope_v3(meta: &SnapshotEnvelopeMeta, app_data: &Bytes) -> Bytes {
    let cc_bytes = meta
        .cluster_config
        .as_ref()
        .map(ClusterConfig::encode)
        .unwrap_or_default();
    let mut flags = 0u8;
    if meta.hard_state.is_some() {
        flags |= 1;
    }
    if meta.cluster_id.is_some() {
        flags |= 2;
    }
    let extra =
        usize::from(meta.hard_state.is_some()) * 17 + usize::from(meta.cluster_id.is_some()) * 8;
    let mut buf = BytesMut::with_capacity(
        13 + extra + meta.committed_curp.len() * 16 + cc_bytes.len() + app_data.len(),
    );
    buf.put_slice(&SNAP_ENV_V3_MAGIC);
    buf.put_u8(flags);
    if let Some(hs) = meta.hard_state {
        buf.put_u64_le(hs.term);
        match hs.voted_for {
            Some(v) => {
                buf.put_u8(1);
                buf.put_u64_le(v);
            }
            None => {
                buf.put_u8(0);
                buf.put_u64_le(0);
            }
        }
    }
    if let Some(cid) = meta.cluster_id {
        buf.put_u64_le(cid);
    }
    buf.put_u32_le(meta.committed_curp.len() as u32);
    for pid in &meta.committed_curp {
        buf.put_u64_le(pid.client_id);
        buf.put_u64_le(pid.seq_num);
    }
    buf.put_u32_le(cc_bytes.len() as u32);
    buf.put_slice(&cc_bytes);
    buf.put_slice(app_data);
    buf.freeze()
}

/// Decodes a v3 (`RCS3`), v2 (`RCS2`), v1 (`RCSN`), or raw snapshot envelope.
pub fn decode_snapshot_envelope_v3(raw: &Bytes) -> (SnapshotEnvelopeMeta, Bytes) {
    if raw.len() >= 13 && raw[0..4] == SNAP_ENV_V3_MAGIC {
        let flags = raw[4];
        let mut pos = 5usize;
        let hard_state = if (flags & 1) != 0 {
            if pos + 17 > raw.len() {
                return (SnapshotEnvelopeMeta::default(), raw.clone());
            }
            let term = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap_or([0; 8]));
            let has_vote = raw[pos + 8] != 0;
            let v = u64::from_le_bytes(raw[pos + 9..pos + 17].try_into().unwrap_or([0; 8]));
            pos += 17;
            Some(HardState {
                term,
                voted_for: if has_vote { Some(v) } else { None },
            })
        } else {
            None
        };
        let cluster_id = if (flags & 2) != 0 {
            if pos + 8 > raw.len() {
                return (SnapshotEnvelopeMeta::default(), raw.clone());
            }
            let cid = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap_or([0; 8]));
            pos += 8;
            Some(cid)
        } else {
            None
        };
        if pos + 4 > raw.len() {
            return (SnapshotEnvelopeMeta::default(), raw.clone());
        }
        let count = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap_or([0; 4])) as usize;
        pos += 4;
        if count > MAX_SNAP_CURP_IDS {
            return (SnapshotEnvelopeMeta::default(), raw.clone());
        }
        let curp_end = match count.checked_mul(16).and_then(|n| pos.checked_add(n)) {
            Some(e) if e + 4 <= raw.len() => e,
            _ => return (SnapshotEnvelopeMeta::default(), raw.clone()),
        };
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            let client_id = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap_or([0; 8]));
            let seq_num = u64::from_le_bytes(raw[pos + 8..pos + 16].try_into().unwrap_or([0; 8]));
            pos += 16;
            ids.push(ProposeId { client_id, seq_num });
        }
        let cc_len =
            u32::from_le_bytes(raw[curp_end..curp_end + 4].try_into().unwrap_or([0; 4])) as usize;
        let cc_start = curp_end + 4;
        let cc_end = match cc_start.checked_add(cc_len) {
            Some(e) if e <= raw.len() => e,
            _ => return (SnapshotEnvelopeMeta::default(), raw.clone()),
        };
        let cc = if cc_len > 0 {
            ClusterConfig::decode(&raw[cc_start..cc_end]).ok()
        } else {
            None
        };
        return (
            SnapshotEnvelopeMeta {
                committed_curp: ids,
                cluster_config: cc,
                hard_state,
                cluster_id,
            },
            raw.slice(cc_end..),
        );
    }
    let (ids, cc, app) = decode_snapshot_envelope_v2_inner(raw);
    (
        SnapshotEnvelopeMeta {
            committed_curp: ids,
            cluster_config: cc,
            hard_state: None,
            cluster_id: None,
        },
        app,
    )
}

/// Writes ONLY the `RCS3` v3 envelope header directly to a streaming writer `w`.
pub fn write_snapshot_envelope_v3_header<W: Write>(
    meta: &SnapshotEnvelopeMeta,
    w: &mut W,
) -> std::io::Result<()> {
    let cc_bytes = meta
        .cluster_config
        .as_ref()
        .map(ClusterConfig::encode)
        .unwrap_or_default();
    let mut flags = 0u8;
    if meta.hard_state.is_some() {
        flags |= 1;
    }
    if meta.cluster_id.is_some() {
        flags |= 2;
    }
    w.write_all(&SNAP_ENV_V3_MAGIC)?;
    w.write_all(&[flags])?;
    if let Some(hs) = meta.hard_state {
        w.write_all(&hs.term.to_le_bytes())?;
        match hs.voted_for {
            Some(v) => {
                w.write_all(&[1u8])?;
                w.write_all(&v.to_le_bytes())?;
            }
            None => {
                w.write_all(&[0u8])?;
                w.write_all(&0u64.to_le_bytes())?;
            }
        }
    }
    if let Some(cid) = meta.cluster_id {
        w.write_all(&cid.to_le_bytes())?;
    }
    w.write_all(&(meta.committed_curp.len() as u32).to_le_bytes())?;
    for pid in &meta.committed_curp {
        w.write_all(&pid.client_id.to_le_bytes())?;
        w.write_all(&pid.seq_num.to_le_bytes())?;
    }
    w.write_all(&(cc_bytes.len() as u32).to_le_bytes())?;
    w.write_all(&cc_bytes)?;
    Ok(())
}

/// Reads an optional `RCS3`, `RCS2`, `RCSN`, or raw header from a streaming reader `r`.
pub fn read_snapshot_envelope_v3_header<R: Read>(
    r: &mut R,
) -> std::io::Result<(SnapshotEnvelopeMeta, Vec<u8>)> {
    let mut magic = [0u8; 4];
    r.read_exact(&mut magic)?;
    if magic == SNAP_ENV_V3_MAGIC {
        let mut flag_b = [0u8; 1];
        r.read_exact(&mut flag_b)?;
        let flags = flag_b[0];
        let hard_state = if (flags & 1) != 0 {
            let mut hs_buf = [0u8; 17];
            r.read_exact(&mut hs_buf)?;
            let term = u64::from_le_bytes(hs_buf[0..8].try_into().unwrap_or([0; 8]));
            let has_vote = hs_buf[8] != 0;
            let v = u64::from_le_bytes(hs_buf[9..17].try_into().unwrap_or([0; 8]));
            Some(HardState {
                term,
                voted_for: if has_vote { Some(v) } else { None },
            })
        } else {
            None
        };
        let cluster_id = if (flags & 2) != 0 {
            let mut cid_buf = [0u8; 8];
            r.read_exact(&mut cid_buf)?;
            Some(u64::from_le_bytes(cid_buf))
        } else {
            None
        };
        let mut u32b = [0u8; 4];
        r.read_exact(&mut u32b)?;
        let count = u32::from_le_bytes(u32b) as usize;
        if count > MAX_SNAP_CURP_IDS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("snapshot CURP ID count {count} exceeds limit"),
            ));
        }
        let mut ids = Vec::with_capacity(count.min(4096));
        let mut pair = [0u8; 16];
        for _ in 0..count {
            r.read_exact(&mut pair)?;
            let client_id = u64::from_le_bytes(pair[0..8].try_into().unwrap_or([0; 8]));
            let seq_num = u64::from_le_bytes(pair[8..16].try_into().unwrap_or([0; 8]));
            ids.push(ProposeId { client_id, seq_num });
        }
        r.read_exact(&mut u32b)?;
        let cc_len = u32::from_le_bytes(u32b) as usize;
        if cc_len > MAX_SNAP_CC_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("snapshot cluster config length {cc_len} exceeds limit"),
            ));
        }
        let cc = if cc_len > 0 {
            let mut cc_buf = vec![0u8; cc_len];
            r.read_exact(&mut cc_buf)?;
            ClusterConfig::decode(&cc_buf).ok()
        } else {
            None
        };
        return Ok((
            SnapshotEnvelopeMeta {
                committed_curp: ids,
                cluster_config: cc,
                hard_state,
                cluster_id,
            },
            Vec::new(),
        ));
    }
    if magic == SNAP_ENV_V2_MAGIC {
        let mut u32b = [0u8; 4];
        r.read_exact(&mut u32b)?;
        let count = u32::from_le_bytes(u32b) as usize;
        if count > MAX_SNAP_CURP_IDS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("snapshot CURP ID count {count} exceeds limit"),
            ));
        }
        let mut ids = Vec::with_capacity(count.min(4096));
        let mut pair = [0u8; 16];
        for _ in 0..count {
            r.read_exact(&mut pair)?;
            let client_id = u64::from_le_bytes(pair[0..8].try_into().unwrap_or([0; 8]));
            let seq_num = u64::from_le_bytes(pair[8..16].try_into().unwrap_or([0; 8]));
            ids.push(ProposeId { client_id, seq_num });
        }
        r.read_exact(&mut u32b)?;
        let cc_len = u32::from_le_bytes(u32b) as usize;
        if cc_len > MAX_SNAP_CC_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("snapshot cluster config length {cc_len} exceeds limit"),
            ));
        }
        let cc = if cc_len > 0 {
            let mut cc_buf = vec![0u8; cc_len];
            r.read_exact(&mut cc_buf)?;
            ClusterConfig::decode(&cc_buf).ok()
        } else {
            None
        };
        Ok((
            SnapshotEnvelopeMeta {
                committed_curp: ids,
                cluster_config: cc,
                hard_state: None,
                cluster_id: None,
            },
            Vec::new(),
        ))
    } else if magic == SNAP_ENV_MAGIC {
        let mut u32b = [0u8; 4];
        r.read_exact(&mut u32b)?;
        let count = u32::from_le_bytes(u32b) as usize;
        if count > MAX_SNAP_CURP_IDS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("snapshot CURP ID count {count} exceeds limit"),
            ));
        }
        let mut ids = Vec::with_capacity(count.min(4096));
        let mut pair = [0u8; 16];
        for _ in 0..count {
            r.read_exact(&mut pair)?;
            let client_id = u64::from_le_bytes(pair[0..8].try_into().unwrap_or([0; 8]));
            let seq_num = u64::from_le_bytes(pair[8..16].try_into().unwrap_or([0; 8]));
            ids.push(ProposeId { client_id, seq_num });
        }
        Ok((
            SnapshotEnvelopeMeta {
                committed_curp: ids,
                cluster_config: None,
                hard_state: None,
                cluster_id: None,
            },
            Vec::new(),
        ))
    } else {
        Ok((SnapshotEnvelopeMeta::default(), magic.to_vec()))
    }
}

/// Wraps application snapshot bytes with the consensus-layer CURP dedup IDs committed
/// in `snapshot_term` so snapshot compaction/restarts never resurrect already-committed
/// CURP commands.
pub fn encode_snapshot_envelope(committed_curp: &[ProposeId], app_data: &Bytes) -> Bytes {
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

/// Wraps application snapshot bytes with BOTH CURP dedup IDs and authoritative `ClusterConfig`
/// (`RCS2` v2 envelope), enabling empty learner nodes to adopt cluster membership atomically
/// upon receiving `InstallSnapshot`.
pub fn encode_snapshot_envelope_v2(
    committed_curp: &[ProposeId],
    cluster_config: Option<&ClusterConfig>,
    app_data: &Bytes,
) -> Bytes {
    let cc_bytes = cluster_config
        .map(ClusterConfig::encode)
        .unwrap_or_default();
    let mut buf =
        BytesMut::with_capacity(12 + committed_curp.len() * 16 + cc_bytes.len() + app_data.len());
    buf.put_slice(&SNAP_ENV_V2_MAGIC);
    buf.put_u32_le(committed_curp.len() as u32);
    for pid in committed_curp {
        buf.put_u64_le(pid.client_id);
        buf.put_u64_le(pid.seq_num);
    }
    buf.put_u32_le(cc_bytes.len() as u32);
    buf.put_slice(&cc_bytes);
    buf.put_slice(app_data);
    buf.freeze()
}

/// Decodes a v3 (`RCS3`), v2 (`RCS2`), v1 (`RCSN`), or raw snapshot envelope into
/// `(committed_curp_ids, optional_cluster_config, app_data)`.
pub fn decode_snapshot_envelope_v2(raw: &Bytes) -> (Vec<ProposeId>, Option<ClusterConfig>, Bytes) {
    if raw.len() >= 13 && raw[0..4] == SNAP_ENV_V3_MAGIC {
        let (meta, app) = decode_snapshot_envelope_v3(raw);
        return (meta.committed_curp, meta.cluster_config, app);
    }
    decode_snapshot_envelope_v2_inner(raw)
}

fn decode_snapshot_envelope_v2_inner(
    raw: &Bytes,
) -> (Vec<ProposeId>, Option<ClusterConfig>, Bytes) {
    if raw.len() >= 12 && raw[0..4] == SNAP_ENV_V2_MAGIC {
        let count = u32::from_le_bytes(raw[4..8].try_into().unwrap_or([0; 4])) as usize;
        if count > MAX_SNAP_CURP_IDS {
            return (Vec::new(), None, raw.clone());
        }
        let curp_end = match count.checked_mul(16).and_then(|n| 8usize.checked_add(n)) {
            Some(e) if e + 4 <= raw.len() => e,
            _ => return (Vec::new(), None, raw.clone()),
        };
        let mut ids = Vec::with_capacity(count);
        let mut pos = 8usize;
        for _ in 0..count {
            let client_id = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap_or([0; 8]));
            let seq_num = u64::from_le_bytes(raw[pos + 8..pos + 16].try_into().unwrap_or([0; 8]));
            pos += 16;
            ids.push(ProposeId { client_id, seq_num });
        }
        let cc_len =
            u32::from_le_bytes(raw[curp_end..curp_end + 4].try_into().unwrap_or([0; 4])) as usize;
        let cc_start = curp_end + 4;
        let cc_end = match cc_start.checked_add(cc_len) {
            Some(e) if e <= raw.len() => e,
            _ => return (Vec::new(), None, raw.clone()),
        };
        let cc = if cc_len > 0 {
            ClusterConfig::decode(&raw[cc_start..cc_end]).ok()
        } else {
            None
        };
        return (ids, cc, raw.slice(cc_end..));
    }
    let (ids, app) = decode_snapshot_envelope(raw);
    (ids, None, app)
}

/// Writes ONLY the `RCS2` v2 envelope header (`magic + curp_ids + cluster_config`) directly
/// to a streaming writer `w` so the MVCC payload can be streamed right after with zero copying.
pub fn write_snapshot_envelope_v2_header<W: Write>(
    committed_curp: &[ProposeId],
    cluster_config: Option<&ClusterConfig>,
    w: &mut W,
) -> std::io::Result<()> {
    let cc_bytes = cluster_config
        .map(ClusterConfig::encode)
        .unwrap_or_default();
    w.write_all(&SNAP_ENV_V2_MAGIC)?;
    w.write_all(&(committed_curp.len() as u32).to_le_bytes())?;
    for pid in committed_curp {
        w.write_all(&pid.client_id.to_le_bytes())?;
        w.write_all(&pid.seq_num.to_le_bytes())?;
    }
    w.write_all(&(cc_bytes.len() as u32).to_le_bytes())?;
    w.write_all(&cc_bytes)?;
    Ok(())
}

/// Reads an optional `RCS3`, `RCS2`, or `RCSN` envelope header from a streaming reader `r`, returning
/// `(committed_curp_ids, optional_cluster_config, prefix_bytes_for_app)`.
/// If the stream had a raw un-enveloped payload, `prefix_bytes_for_app` contains the 4 peeked
/// magic bytes so the caller chains `Cursor::new(prefix_bytes_for_app).chain(r)`!
pub fn read_snapshot_envelope_v2_header<R: Read>(
    r: &mut R,
) -> std::io::Result<(Vec<ProposeId>, Option<ClusterConfig>, Vec<u8>)> {
    let (meta, prefix) = read_snapshot_envelope_v3_header(r)?;
    Ok((meta.committed_curp, meta.cluster_config, prefix))
}

/// Decodes a snapshot envelope back into `(committed_curp_ids, app_data)`.
/// Tolerates v3 (`RCS3`), v2 (`RCS2`), v1 (`RCSN`), and raw un-enveloped bytes gracefully.
pub fn decode_snapshot_envelope(raw: &Bytes) -> (Vec<ProposeId>, Bytes) {
    if raw.len() >= 13 && raw[0..4] == SNAP_ENV_V3_MAGIC {
        let (meta, app) = decode_snapshot_envelope_v3(raw);
        return (meta.committed_curp, app);
    }
    if raw.len() >= 12 && raw[0..4] == SNAP_ENV_V2_MAGIC {
        let (ids, _cc, app) = decode_snapshot_envelope_v2_inner(raw);
        return (ids, app);
    }
    if raw.len() < 8 || raw[0..4] != SNAP_ENV_MAGIC {
        return (Vec::new(), raw.clone());
    }
    let count = u32::from_le_bytes(raw[4..8].try_into().unwrap_or([0; 4])) as usize;
    if count > MAX_SNAP_CURP_IDS {
        return (Vec::new(), raw.clone());
    }
    let Some(header_end) = count.checked_mul(16).and_then(|n| 8usize.checked_add(n)) else {
        return (Vec::new(), raw.clone());
    };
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
