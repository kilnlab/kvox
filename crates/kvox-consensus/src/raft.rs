use std::collections::VecDeque;
use std::sync::Arc;

use bytes::Bytes;
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::curp::SpecPool;
use crate::log::RaftLog;
use crate::traits::LogPayloadReader;
use crate::types::{
    decode_snapshot_envelope_v2, encode_snapshot_envelope_v2, ChunkInstallAction, ClusterConfig,
    ConfChange, ConsensusError, CurpFastAck, CurpProposeOutcome, EntryType, HardState, KeySpan,
    LinearizableReadDecision, LogEntry, LogIndex, NodeId, OutboundMessage, PersistBatch, ProposeId,
    RaftConfig, RaftMessage, Ready, Role, SpecEntry, Term,
};

#[derive(Debug, Clone)]
struct PeerProgress {
    match_index: LogIndex,
    next_index: LogIndex,
    inflight: VecDeque<LogIndex>,
    last_sent_commit: LogIndex,
    last_ack_send_ms: u64,
    last_read_round: u64,
    last_active_ms: u64,
    snapshot_inflight: bool,
    // Adaptive LeaseRead inter-node clock health calibration state.
    clock_anchor_leader_ms: u64,
    clock_anchor_peer_ms: u64,
    clock_anchor_rtt_ms: u64,
    last_sample_leader_ms: u64,
    last_sample_peer_ms: u64,
    last_sample_rtt_ms: u64,
    last_peer_clock_ms: u64,
    clock_healthy: bool,
    clock_calibrated: bool,
    clean_heartbeat_streak: u32,
    high_rtt_streak: u32,
}

impl PeerProgress {
    fn new(
        match_index: LogIndex,
        next_index: LogIndex,
        last_ack_send_ms: u64,
        last_active_ms: u64,
        is_self: bool,
    ) -> Self {
        Self {
            match_index,
            next_index,
            inflight: VecDeque::new(),
            last_sent_commit: 0,
            last_ack_send_ms,
            last_read_round: 0,
            last_active_ms,
            snapshot_inflight: false,
            clock_anchor_leader_ms: 0,
            clock_anchor_peer_ms: 0,
            clock_anchor_rtt_ms: 0,
            last_sample_leader_ms: 0,
            last_sample_peer_ms: 0,
            last_sample_rtt_ms: 0,
            last_peer_clock_ms: 0,
            clock_healthy: is_self,
            clock_calibrated: is_self,
            clean_heartbeat_streak: if is_self { 3 } else { 0 },
            high_rtt_streak: 0,
        }
    }

    fn reset_clock_health(&mut self) {
        self.clock_anchor_leader_ms = 0;
        self.clock_anchor_peer_ms = 0;
        self.clock_anchor_rtt_ms = 0;
        self.last_sample_leader_ms = 0;
        self.last_sample_peer_ms = 0;
        self.last_sample_rtt_ms = 0;
        self.clock_healthy = false;
        self.clock_calibrated = false;
        self.clean_heartbeat_streak = 0;
        self.high_rtt_streak = 0;
    }
}

#[derive(Debug)]
struct PendingRead {
    read_id: u64,
    read_index: LogIndex,
    required_round: u64,
}

#[derive(Debug)]
struct PendingPersistEntry {
    batch_id: u64,
    persisted_log_index: LogIndex,
    deferred_messages: Vec<OutboundMessage>,
    deferred_curp_acks: Vec<CurpFastAck>,
}

/// Pure sans-IO deterministic Pipelined Raft + LeaseRead + CURP consensus core.
pub struct RaftCore {
    cfg: RaftConfig,
    cluster_config: ClusterConfig,
    conf_applied_index: LogIndex,
    pending_conf_index: LogIndex,

    role: Role,
    current_term: Term,
    voted_for: Option<NodeId>,
    leader_id: Option<NodeId>,

    log: RaftLog,
    commit_index: LogIndex,
    committed_term: Term,
    committed_curp_in_term: Vec<ProposeId>,
    last_delivered_commit: LogIndex,
    /// Highest log index known to be durably persisted to local WAL.
    persisted_index: LogIndex,
    /// Highest leader commit index observed on a follower (bounded by `persisted_index`).
    follower_leader_commit: LogIndex,
    /// First log index written by this leader in `current_term` (Raft §8 barrier).
    term_start_index: LogIndex,

    /// Latest local snapshot available to send via `InstallSnapshotReq`.
    latest_snapshot: Option<(LogIndex, Term, Bytes)>,

    // Election & timer state (monotonic ms from injected Clock)
    rng: SmallRng,
    election_deadline_ms: u64,
    last_leader_contact_ms: u64,
    next_heartbeat_ms: u64,
    next_check_quorum_ms: u64,
    last_tick_ms: u64,
    pre_votes_granted: FxHashSet<NodeId>,
    votes_granted: FxHashSet<NodeId>,
    recovered_spec_entries: Vec<SpecEntry>,

    // Leader replication & transfer state
    progress: FxHashMap<NodeId, PeerProgress>,
    lease_valid_until_ms: u64,
    /// When `now_ms < lease_degraded_until_ms`, `LeaseRead` is automatically degraded to
    /// Batched `ReadIndex` due to detected clock drift, clock jump, or heartbeat RTT jitter.
    lease_degraded_until_ms: u64,
    /// Total number of adaptive `LeaseRead -> ReadIndex` clock-health degradations observed.
    lease_degradations_total: u64,
    /// Disabled for the remainder of `current_term` once `TimeoutNow` is sent to guarantee
    /// zero stale LeaseReads even if `TimeoutNow` is arbitrarily delayed on the network.
    term_lease_disabled: bool,
    lead_transferee: Option<NodeId>,
    transfer_started_ms: u64,
    next_read_id: u64,
    current_read_round: u64,
    pending_reads: VecDeque<PendingRead>,

    // CURP speculative pool
    spec_pool: SpecPool,
    /// Highest Raft log index appended that is NOT tracked in `spec_pool` (normal Raft
    /// proposals, conflicting CURP entries, or conf changes). When `applied_index >=
    /// last_non_curp_index`, every unapplied entry is in `spec_pool`, allowing exact
    /// speculative evaluation for conflict-free `DeleteRange` and `Txn` fast-path commands.
    last_non_curp_index: LogIndex,
    /// Highest Raft log index appended by THIS leader for a CURP proposal in the current term.
    /// Linearizable reads (both `LeaseRead` and Batched `ReadIndex`) must wait for
    /// `commit_index.max(max_curp_log_index)` to apply so a 1-RTT CURP fast-path write is
    /// strictly visible to every subsequent linearizable read (Read-Your-Writes linearizability).
    max_curp_log_index: LogIndex,

    // Staging buffers for Ready
    next_batch_id: u64,
    dirty_hard_state: bool,
    dirty_cluster_config: Option<(LogIndex, ClusterConfig)>,
    pending_truncate_to: Option<LogIndex>,
    pending_entries: Vec<LogEntry>,
    pending_curp_inserts: Vec<SpecEntry>,
    pending_curp_removes: Vec<ProposeId>,
    pending_snapshot_persist: Option<(LogIndex, Term, Bytes)>,
    pending_deferred_msgs: Vec<OutboundMessage>,
    pending_deferred_curp_acks: Vec<CurpFastAck>,

    /// Batches already emitted to storage awaiting `on_persisted(batch_id)`.
    inflight_persists: VecDeque<PendingPersistEntry>,

    out_messages: Vec<OutboundMessage>,
    out_installed_snapshot: Option<(LogIndex, Term, Bytes)>,
    out_ready_reads: Vec<(u64, LogIndex)>,
    out_curp_fast_acks: Vec<CurpFastAck>,
    out_conf_changed: Option<ClusterConfig>,
    out_attr_announces: Vec<(NodeId, String, Vec<String>)>,
}

impl RaftCore {
    /// Creates a new `RaftCore`, optionally recovering prior WAL/Snapshot state.
    pub fn new(
        cfg: RaftConfig,
        now_ms: u64,
        hard_state: Option<HardState>,
        snapshot: Option<(LogIndex, Term, Bytes)>,
        entries: Vec<LogEntry>,
        recovered_curp: Vec<SpecEntry>,
    ) -> Self {
        Self::new_with_cluster(
            cfg,
            now_ms,
            hard_state,
            snapshot,
            entries,
            recovered_curp,
            None,
        )
    }

    /// Creates a new `RaftCore`, optionally recovering prior WAL/Snapshot state and a
    /// persisted committed `ClusterConfig` from WAL.
    pub fn new_with_cluster(
        mut cfg: RaftConfig,
        now_ms: u64,
        hard_state: Option<HardState>,
        snapshot: Option<(LogIndex, Term, Bytes)>,
        entries: Vec<LogEntry>,
        recovered_curp: Vec<SpecEntry>,
        recovered_cluster: Option<(LogIndex, ClusterConfig)>,
    ) -> Self {
        let mut rng = SmallRng::seed_from_u64(cfg.rng_seed);
        let timeout = Self::random_timeout(&cfg, &mut rng);

        let (snap_idx, snap_term) = snapshot
            .as_ref()
            .map_or((0, 0), |(idx, term, _)| (*idx, *term));
        let log = RaftLog::new(snap_idx, snap_term, entries);
        let persisted_index = log.last_index();

        let hs = hard_state.unwrap_or_default();
        let mut spec_pool = SpecPool::new();
        let mut committed_curp_in_term = Vec::new();
        let mut snap_cluster: Option<(LogIndex, ClusterConfig)> = None;
        if let Some((_, _, ref snap_blob)) = snapshot {
            let (snap_pids, snap_cc, _) = decode_snapshot_envelope_v2(snap_blob);
            for pid in snap_pids {
                spec_pool.mark_committed(pid);
                committed_curp_in_term.push(pid);
            }
            if let Some(cc) = snap_cc {
                snap_cluster = Some((snap_idx, cc));
            }
        }
        for s in recovered_curp {
            if s.term >= snap_term && !spec_pool.is_committed(&s.id) {
                spec_pool.insert(s);
            }
        }

        let (cluster_config, conf_applied_index) = match (snap_cluster, recovered_cluster) {
            (Some((si, scc)), Some((wi, wcc))) => {
                if wi >= si {
                    (wcc, wi)
                } else {
                    (scc, si)
                }
            }
            (Some((si, scc)), None) => (scc, si),
            (None, Some((wi, wcc))) => (wcc, wi),
            (None, None) => {
                let mut cc = cfg
                    .initial_cluster
                    .clone()
                    .unwrap_or_else(|| ClusterConfig::from_voters(&cfg.peers));
                if cfg.start_as_learner {
                    cc.members
                        .entry(cfg.node_id)
                        .and_modify(|m| m.is_learner = true)
                        .or_insert_with(|| crate::types::MemberInfo {
                            id: cfg.node_id,
                            name: format!("kvox-{}", cfg.node_id),
                            peer_urls: Vec::new(),
                            client_urls: Vec::new(),
                            is_learner: true,
                        });
                    if cfg.node_id >= cc.next_member_id {
                        cc.next_member_id = cfg.node_id.saturating_add(1);
                    }
                }
                (cc, 0)
            }
        };
        cfg.peers = cluster_config.all_peer_ids();

        let mut core = Self {
            cfg,
            cluster_config,
            conf_applied_index,
            pending_conf_index: 0,
            role: Role::Follower,
            current_term: hs.term,
            voted_for: hs.voted_for,
            leader_id: None,
            log,
            commit_index: snap_idx,
            committed_term: snap_term,
            committed_curp_in_term,
            last_delivered_commit: snap_idx,
            persisted_index,
            follower_leader_commit: snap_idx,
            term_start_index: 0,
            latest_snapshot: snapshot,
            rng,
            election_deadline_ms: now_ms + timeout,
            last_leader_contact_ms: 0,
            next_heartbeat_ms: 0,
            next_check_quorum_ms: 0,
            last_tick_ms: now_ms,
            pre_votes_granted: FxHashSet::default(),
            votes_granted: FxHashSet::default(),
            recovered_spec_entries: Vec::new(),
            progress: FxHashMap::default(),
            lease_valid_until_ms: 0,
            lease_degraded_until_ms: 0,
            lease_degradations_total: 0,
            term_lease_disabled: false,
            lead_transferee: None,
            transfer_started_ms: 0,
            next_read_id: 1,
            current_read_round: 0,
            pending_reads: VecDeque::new(),
            spec_pool,
            last_non_curp_index: persisted_index,
            max_curp_log_index: 0,
            next_batch_id: 1,
            dirty_hard_state: false,
            dirty_cluster_config: None,
            pending_truncate_to: None,
            pending_entries: Vec::new(),
            pending_curp_inserts: Vec::new(),
            pending_curp_removes: Vec::new(),
            pending_snapshot_persist: None,
            pending_deferred_msgs: Vec::new(),
            pending_deferred_curp_acks: Vec::new(),
            inflight_persists: VecDeque::new(),
            out_messages: Vec::new(),
            out_installed_snapshot: None,
            out_ready_reads: Vec::new(),
            out_curp_fast_acks: Vec::new(),
            out_conf_changed: None,
            out_attr_announces: Vec::new(),
        };

        // Single-voter cluster can elect itself cleanly on first tick.
        if core.cluster_config.voter_count() == 1 && core.cluster_config.is_voter(core.cfg.node_id)
        {
            core.election_deadline_ms = now_ms;
        }
        core
    }

    // ---- Observability accessors ----

    #[inline]
    pub fn node_id(&self) -> NodeId {
        self.cfg.node_id
    }

    #[inline]
    pub fn role(&self) -> Role {
        self.role
    }

    #[inline]
    pub fn is_leader(&self) -> bool {
        self.role == Role::Leader
    }

    #[inline]
    pub fn term(&self) -> Term {
        self.current_term
    }

    #[inline]
    pub fn leader_id(&self) -> Option<NodeId> {
        self.leader_id
    }

    #[inline]
    pub fn commit_index(&self) -> LogIndex {
        self.commit_index
    }

    #[inline]
    pub fn last_log_index(&self) -> LogIndex {
        self.log.last_index()
    }

    #[inline]
    pub fn last_log_term(&self) -> Term {
        self.log.last_term()
    }

    #[inline]
    pub fn persisted_index(&self) -> LogIndex {
        self.persisted_index
    }

    #[inline]
    pub fn snapshot_index(&self) -> LogIndex {
        self.log.snapshot_index()
    }

    #[inline]
    pub fn lease_valid_until_ms(&self) -> u64 {
        self.lease_valid_until_ms
    }

    #[inline]
    pub fn is_lease_degraded(&self, now_ms: u64) -> bool {
        now_ms < self.lease_degraded_until_ms
    }

    #[inline]
    pub fn lease_degradations_total(&self) -> u64 {
        self.lease_degradations_total
    }

    /// Reports an externally detected OS clock anomaly (e.g. wall-clock jump vs monotonic clock),
    /// immediately degrading `LeaseRead` to Batched `ReadIndex` until clocks stabilize.
    pub fn report_clock_anomaly(&mut self, now_ms: u64) {
        self.degrade_lease(now_ms, true);
    }

    #[inline]
    pub fn has_valid_lease(&self, now_ms: u64) -> bool {
        self.role == Role::Leader
            && self.cfg.lease_read_enabled
            && !self.term_lease_disabled
            && self.lead_transferee.is_none()
            && self.commit_index >= self.term_start_index
            && self.term_start_index > 0
            && (self.cluster_config.voter_count() == 1
                || (now_ms >= self.lease_degraded_until_ms && now_ms < self.lease_valid_until_ms))
    }

    /// Selects the healthiest, most up-to-date voting follower for graceful automatic
    /// leadership transfer (e.g. on `SIGTERM` rolling hot upgrade).
    pub fn best_transfer_target(&self, now_ms: u64) -> Option<NodeId> {
        if self.role != Role::Leader {
            return None;
        }
        let max_stale_ms = self.cfg.election_timeout_min_ms;
        self.cluster_config
            .voters()
            .filter(|&id| id != self.cfg.node_id)
            .filter_map(|id| {
                let p = self.progress.get(&id)?;
                if p.snapshot_inflight {
                    return None;
                }
                let age = now_ms.saturating_sub(p.last_active_ms);
                if age > max_stale_ms {
                    return None;
                }
                Some((id, p.match_index, age))
            })
            .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.2.cmp(&a.2)))
            .map(|(id, _, _)| id)
    }

    /// Attaches an on-demand WAL entry reader so persisted, applied log payloads can be
    /// evicted from RAM and hydrated transparently via lock-free positional `pread`.
    pub fn set_log_payload_reader(&mut self, reader: Arc<dyn LogPayloadReader>) {
        self.log.set_payload_reader(reader);
    }

    /// Total logical bytes across entries retained in `RaftLog` since `snapshot_index`
    /// (used for dual `entries >= snapshot_entries || bytes >= snapshot_bytes` triggers).
    #[inline]
    pub fn log_total_bytes(&self) -> usize {
        self.log.total_bytes()
    }

    /// Actual RAM bytes currently pinned by resident payloads in `RaftLog`.
    #[inline]
    pub fn log_in_memory_bytes(&self) -> usize {
        self.log.in_memory_bytes()
    }

    /// Evicts in-memory payloads of entries `<= persisted_index.min(applied_index)` when
    /// resident `RaftLog` memory exceeds `max_hot_bytes`.
    pub fn evict_cold_log_payloads(
        &mut self,
        applied_index: LogIndex,
        max_hot_bytes: usize,
    ) -> usize {
        let safe_max = self
            .persisted_index
            .min(applied_index)
            .min(self.commit_index);
        self.log.evict_persisted_payloads(safe_max, max_hot_bytes)
    }

    #[inline]
    pub fn cluster_config(&self) -> &ClusterConfig {
        &self.cluster_config
    }

    #[inline]
    pub fn is_learner(&self) -> bool {
        self.cluster_config.is_learner(self.cfg.node_id)
    }

    #[inline]
    pub fn is_voter(&self) -> bool {
        self.cluster_config.is_voter(self.cfg.node_id)
    }

    #[inline]
    pub fn voter_quorum(&self) -> usize {
        self.cluster_config.quorum()
    }

    #[inline]
    pub fn term_at(&self, index: LogIndex) -> Option<Term> {
        self.log.term_at(index)
    }

    #[inline]
    pub fn snapshot_term(&self) -> Term {
        self.log.snapshot_term()
    }

    #[inline]
    pub fn lead_transferee(&self) -> Option<NodeId> {
        self.lead_transferee
    }

    pub fn peer_match_index(&self, id: NodeId) -> Option<LogIndex> {
        self.progress.get(&id).map(|p| p.match_index)
    }

    pub fn has_inflight_snapshots(&self) -> bool {
        self.progress.values().any(|p| p.snapshot_inflight)
    }

    /// Checks whether a learner member has caught up sufficiently to be promoted safely to voter.
    pub fn check_learner_ready(&self, id: NodeId) -> Result<(), ConsensusError> {
        if self.role != Role::Leader {
            return Err(ConsensusError::NotLeader {
                leader_id: self.leader_id,
            });
        }
        if !self.cluster_config.contains(id) {
            return Err(ConsensusError::MemberNotFound(id));
        }
        if !self.cluster_config.is_learner(id) {
            return Err(ConsensusError::MemberNotLearner(id));
        }
        let match_index = self.progress.get(&id).map_or(0, |p| p.match_index);
        let leader_commit = self.commit_index;
        let ready = if leader_commit == 0 {
            true
        } else {
            match_index > 0
                && match_index >= self.log.snapshot_index()
                && (match_index.saturating_mul(10) >= leader_commit.saturating_mul(9)
                    || leader_commit.saturating_sub(match_index) <= 100)
        };
        if !ready {
            return Err(ConsensusError::LearnerNotReady {
                id,
                match_index,
                leader_commit,
            });
        }
        Ok(())
    }

    /// Queues a peer announcement of this member's human-readable `name` and `client_urls`
    /// to the current leader so newly joined learners publish their metadata cleanly.
    pub fn announce_attrs_to_leader(&mut self, name: String, client_urls: Vec<String>) {
        if self.role == Role::Leader {
            return;
        }
        if let Some(lid) = self.leader_id {
            if lid != self.cfg.node_id {
                self.out_messages.push(OutboundMessage {
                    to: lid,
                    msg: RaftMessage::MemberAttrsAnnounce {
                        from: self.cfg.node_id,
                        name,
                        client_urls,
                    },
                });
            }
        }
    }

    #[inline]
    pub fn spec_pool_len(&self) -> usize {
        self.spec_pool.len()
    }

    #[inline]
    pub fn last_non_curp_index(&self) -> LogIndex {
        self.last_non_curp_index
    }

    #[inline]
    pub fn max_curp_log_index(&self) -> LogIndex {
        self.max_curp_log_index
    }

    pub fn committed_curp_snapshot_ids(&self) -> Vec<ProposeId> {
        self.committed_curp_in_term.clone()
    }

    /// Checks whether a read on `spans` conflicts with any uncommitted CURP fast-path entry.
    #[inline]
    pub fn spec_pool_conflicts(&self, spans: &[KeySpan]) -> bool {
        self.spec_pool.conflicts_with(spans, None)
    }

    /// Checks whether a `ProposeId` has already committed via Raft.
    #[inline]
    pub fn is_propose_committed(&self, id: &ProposeId) -> bool {
        self.spec_pool.is_committed(id)
    }

    pub fn log_entry_at(&self, index: LogIndex) -> Option<LogEntry> {
        self.log.entry_at(index)
    }

    pub fn config(&self) -> &RaftConfig {
        &self.cfg
    }

    pub fn debug_progress(&self) -> Vec<(NodeId, LogIndex, LogIndex, usize, bool)> {
        let mut out: Vec<_> = self
            .progress
            .iter()
            .map(|(&id, p)| {
                (
                    id,
                    p.match_index,
                    p.next_index,
                    p.inflight.len(),
                    p.snapshot_inflight,
                )
            })
            .collect();
        out.sort_by_key(|x| x.0);
        out
    }

    // ---- Core driving methods ----

    /// Advances timers (elections, heartbeats, CheckQuorum, leadership transfer).
    pub fn tick(&mut self, now_ms: u64) {
        // Monotonic clock stall / jump detector: if local tick jumps abnormally forward
        // (e.g. VM pause / process freeze) OR backwards (non-monotonic clock skew), revoke
        // leader lease immediately and re-anchor timers so reads fall back to quorum ReadIndex
        // and elections/heartbeats can never deadlock.
        if self.last_tick_ms > 0 {
            if now_ms < self.last_tick_ms {
                self.degrade_lease(now_ms, true);
                self.next_heartbeat_ms = now_ms;
                self.next_check_quorum_ms = now_ms.saturating_add(self.cfg.election_timeout_min_ms);
                self.last_leader_contact_ms = self.last_leader_contact_ms.min(now_ms);
                self.transfer_started_ms = self.transfer_started_ms.min(now_ms);
                self.reset_election_deadline(now_ms);
                for p in self.progress.values_mut() {
                    p.last_active_ms = p.last_active_ms.min(now_ms);
                    p.last_ack_send_ms = p.last_ack_send_ms.min(now_ms);
                }
            } else if now_ms.saturating_sub(self.last_tick_ms)
                > self.cfg.heartbeat_interval_ms.saturating_mul(3)
            {
                self.degrade_lease(now_ms, true);
            }
        }
        self.last_tick_ms = now_ms;

        match self.role {
            Role::Leader => {
                if let Some(target) = self.lead_transferee {
                    if now_ms.saturating_sub(self.transfer_started_ms)
                        > self.cfg.election_timeout_max_ms
                    {
                        self.lead_transferee = None;
                    } else if now_ms >= self.next_heartbeat_ms {
                        // Retry TimeoutNow if transferee is already caught up (guards against packet drop).
                        if self
                            .progress
                            .get(&target)
                            .is_some_and(|p| p.match_index >= self.log.last_index())
                        {
                            self.out_messages.push(OutboundMessage {
                                to: target,
                                msg: RaftMessage::TimeoutNow {
                                    term: self.current_term,
                                    leader_id: self.cfg.node_id,
                                },
                            });
                        }
                    }
                }
                if self.cluster_config.voter_count() > 1 && now_ms >= self.next_check_quorum_ms {
                    self.next_check_quorum_ms = now_ms + self.cfg.election_timeout_min_ms;
                    if !self.check_quorum(now_ms) {
                        self.become_follower(self.current_term, None, now_ms);
                        return;
                    }
                }
                if now_ms >= self.next_heartbeat_ms {
                    self.next_heartbeat_ms = now_ms + self.cfg.heartbeat_interval_ms;
                    self.broadcast_append(now_ms, true);
                }
            }
            Role::Follower | Role::PreCandidate | Role::Candidate => {
                // Learners and removed members NEVER start elections!
                if !self.cluster_config.is_voter(self.cfg.node_id) {
                    return;
                }
                if now_ms >= self.election_deadline_ms {
                    if self.cluster_config.voter_count() == 1 {
                        self.start_election_inner(now_ms, false);
                    } else {
                        self.start_pre_vote(now_ms);
                    }
                }
            }
        }
    }

    /// Proposes a normal Raft write batch on the leader. Returns assigned log indices.
    pub fn propose_batch(
        &mut self,
        payloads: Vec<(Option<ProposeId>, Bytes)>,
        now_ms: u64,
    ) -> Result<Vec<LogIndex>, ConsensusError> {
        if self.role != Role::Leader {
            return Err(ConsensusError::NotLeader {
                leader_id: self.leader_id,
            });
        }
        if self.lead_transferee.is_some() {
            return Err(ConsensusError::TransferInProgress);
        }
        let mut indices = Vec::with_capacity(payloads.len());
        for (propose_id, data) in payloads {
            let idx = self.log.last_index() + 1;
            let entry = LogEntry {
                index: idx,
                term: self.current_term,
                entry_type: EntryType::Normal,
                propose_id,
                data,
            };
            self.log.append(entry.clone());
            self.pending_entries.push(entry);
            self.last_non_curp_index = idx;
            indices.push(idx);
        }
        // Immediately pipeline AppendEntries to followers IN PARALLEL with local WAL sync!
        self.broadcast_append(now_ms, false);
        Ok(indices)
    }

    /// Proposes a safe single-step Raft membership change (Raft Dissertation §4.1).
    ///
    /// Enforces that at most ONE uncommitted membership change is ever in flight
    /// (`commit_index >= pending_conf_index`) and that the leader has committed an entry
    /// in its current term (`commit_index >= term_start_index`).
    pub fn propose_conf_change(
        &mut self,
        cc: ConfChange,
        now_ms: u64,
    ) -> Result<LogIndex, ConsensusError> {
        if self.role != Role::Leader {
            return Err(ConsensusError::NotLeader {
                leader_id: self.leader_id,
            });
        }
        if self.lead_transferee.is_some() {
            return Err(ConsensusError::TransferInProgress);
        }
        if self.term_start_index == 0 || self.commit_index < self.term_start_index {
            return Err(ConsensusError::LeaderNotReady);
        }
        if self.pending_conf_index > self.commit_index {
            return Err(ConsensusError::ConfChangeInProgress);
        }

        match &cc {
            ConfChange::AddNode {
                id,
                peer_urls,
                is_learner,
                ..
            } => {
                if self.cluster_config.contains(*id) {
                    return Err(ConsensusError::MemberAlreadyExists(*id));
                }
                if let Some(dup) = self.cluster_config.has_peer_url_conflict(peer_urls, None) {
                    return Err(ConsensusError::PeerUrlAlreadyExists(dup));
                }
                if *is_learner
                    && self.cluster_config.learner_count()
                        >= self.cluster_config.voter_count().max(1)
                {
                    return Err(ConsensusError::TooManyLearners);
                }
            }
            ConfChange::RemoveNode { id } => {
                if !self.cluster_config.contains(*id) {
                    return Err(ConsensusError::MemberNotFound(*id));
                }
                if self.cluster_config.is_voter(*id) && self.cluster_config.voter_count() <= 1 {
                    return Err(ConsensusError::CannotRemoveLastVoter);
                }
            }
            ConfChange::PromoteLearner { id } => {
                self.check_learner_ready(*id)?;
            }
            ConfChange::UpdatePeer { id, peer_urls } => {
                if !self.cluster_config.contains(*id) {
                    return Err(ConsensusError::MemberNotFound(*id));
                }
                if let Some(dup) = self
                    .cluster_config
                    .has_peer_url_conflict(peer_urls, Some(*id))
                {
                    return Err(ConsensusError::PeerUrlAlreadyExists(dup));
                }
            }
            ConfChange::UpdateMemberAttrs { id, .. } => {
                if !self.cluster_config.contains(*id) {
                    return Err(ConsensusError::MemberNotFound(*id));
                }
            }
        }

        let idx = self.log.last_index() + 1;
        let entry = LogEntry {
            index: idx,
            term: self.current_term,
            entry_type: EntryType::ConfChange,
            propose_id: None,
            data: cc.encode(),
        };
        self.log.append(entry.clone());
        self.pending_entries.push(entry);
        self.pending_conf_index = idx;
        self.last_non_curp_index = idx;
        self.broadcast_append(now_ms, false);
        Ok(idx)
    }

    /// Initiates smooth Raft leadership transfer (`Maintenance.MoveLeader`, Raft §3.10).
    ///
    /// Immediately revokes and disables `LeaseRead` for the remainder of `current_term`
    /// before transmitting `TimeoutNow`, guaranteeing zero stale reads even under arbitrary
    /// network packet delays.
    pub fn transfer_leadership(
        &mut self,
        target_id: NodeId,
        now_ms: u64,
    ) -> Result<(), ConsensusError> {
        if self.role != Role::Leader {
            return Err(ConsensusError::NotLeader {
                leader_id: self.leader_id,
            });
        }
        if target_id == self.cfg.node_id {
            return Ok(());
        }
        if !self.cluster_config.is_voter(target_id) {
            return Err(ConsensusError::BadLeaderTransferee(target_id));
        }

        self.lead_transferee = Some(target_id);
        self.transfer_started_ms = now_ms;
        // Safety invariant: revoke LeaseRead immediately and disable for rest of this term
        // so a delayed TimeoutNow can never overlap with a renewed lease in `current_term`.
        self.lease_valid_until_ms = 0;
        self.term_lease_disabled = true;

        let caught_up = self
            .progress
            .get(&target_id)
            .is_some_and(|p| p.match_index >= self.log.last_index());
        if caught_up {
            self.out_messages.push(OutboundMessage {
                to: target_id,
                msg: RaftMessage::TimeoutNow {
                    term: self.current_term,
                    leader_id: self.cfg.node_id,
                },
            });
        } else {
            self.send_append_to(target_id, now_ms, false);
        }
        Ok(())
    }

    /// Handles a CURP 1-RTT Fast Path proposal on ANY replica (Leader or Witness).
    pub fn propose_curp(
        &mut self,
        id: ProposeId,
        data: Bytes,
        spans: smallvec::SmallVec<[KeySpan; 2]>,
        now_ms: u64,
    ) -> CurpProposeOutcome {
        if self.spec_pool.is_committed(&id) {
            return CurpProposeOutcome::AlreadyCommitted {
                term: self.current_term,
            };
        }

        // Non-voting learners or leaders mid-transfer cannot act as CURP fast witnesses.
        if !self.cluster_config.is_voter(self.cfg.node_id) || self.lead_transferee.is_some() {
            return CurpProposeOutcome::Conflict {
                term: self.current_term,
                is_leader: self.role == Role::Leader,
                log_index: None,
            };
        }

        let is_leader = self.role == Role::Leader;
        let has_conflict = self.spec_pool.conflicts_with(&spans, Some(id));

        if has_conflict {
            let log_index = if is_leader {
                // Still submit to Raft slow path so client can WaitSynced!
                let idx = self.log.last_index() + 1;
                let entry = LogEntry {
                    index: idx,
                    term: self.current_term,
                    entry_type: EntryType::Normal,
                    propose_id: Some(id),
                    data,
                };
                self.log.append(entry.clone());
                self.pending_entries.push(entry);
                self.last_non_curp_index = idx;
                self.max_curp_log_index = self.max_curp_log_index.max(idx);
                self.broadcast_append(now_ms, false);
                Some(idx)
            } else {
                None
            };
            return CurpProposeOutcome::Conflict {
                term: self.current_term,
                is_leader,
                log_index,
            };
        }

        // Conflict-free! Insert into speculative pool.
        let spec = SpecEntry {
            id,
            term: self.current_term,
            data: data.clone(),
            spans,
        };
        let already_in_pool = self.spec_pool.contains(&id);
        if !already_in_pool {
            self.spec_pool.insert(spec.clone());
        }

        if is_leader {
            let idx = self.log.last_index() + 1;
            let entry = LogEntry {
                index: idx,
                term: self.current_term,
                entry_type: EntryType::Normal,
                propose_id: Some(id),
                data,
            };
            self.log.append(entry.clone());
            self.pending_entries.push(entry);
            self.max_curp_log_index = self.max_curp_log_index.max(idx);
            self.pending_curp_inserts.push(spec);
            // Deferred until Leader's OWN local WAL fsync completes (1 RTT total!).
            self.pending_deferred_curp_acks.push(CurpFastAck {
                id,
                term: self.current_term,
                is_leader: true,
                log_index: Some(idx),
            });
            // Kick off async Raft `after_sync` replication in background!
            self.broadcast_append(now_ms, false);
            CurpProposeOutcome::FastPending {
                term: self.current_term,
                is_leader: true,
                log_index: Some(idx),
            }
        } else {
            // Witness: persist SpecEntry to local WAL, then emit FastAck.
            if !already_in_pool {
                self.pending_curp_inserts.push(spec);
            }
            self.pending_deferred_curp_acks.push(CurpFastAck {
                id,
                term: self.current_term,
                is_leader: false,
                log_index: None,
            });
            CurpProposeOutcome::FastPending {
                term: self.current_term,
                is_leader: false,
                log_index: None,
            }
        }
    }

    /// Requests a linearizable read barrier on the leader.
    ///
    /// Uses 0-RTT LeaseRead when the monotonic drift-guarded lease is valid,
    /// seamlessly falling back to Batched ReadIndex otherwise.
    pub fn request_linearizable_read(
        &mut self,
        now_ms: u64,
    ) -> Result<LinearizableReadDecision, ConsensusError> {
        if self.role != Role::Leader {
            return Err(ConsensusError::NotLeader {
                leader_id: self.leader_id,
            });
        }
        if self.term_start_index == 0 || self.commit_index < self.term_start_index {
            return Err(ConsensusError::LeaderNotReady);
        }
        let read_index = self.commit_index.max(self.max_curp_log_index);
        if self.has_valid_lease(now_ms) {
            return Ok(LinearizableReadDecision::LeaseImmediate { read_index });
        }

        // Batched ReadIndex fallback: coalesce concurrent reads into a single quorum round.
        let read_id = self.next_read_id;
        self.next_read_id += 1;

        let need_new_round = self
            .pending_reads
            .back()
            .is_none_or(|r| r.read_index < read_index);
        if need_new_round {
            self.current_read_round += 1;
            self.broadcast_append(now_ms, true);
        }
        let required_round = self.current_read_round;
        self.pending_reads.push_back(PendingRead {
            read_id,
            read_index,
            required_round,
        });
        Ok(LinearizableReadDecision::ReadIndexPending { read_id })
    }

    /// Processes an incoming peer consensus message.
    pub fn step(&mut self, msg: RaftMessage, now_ms: u64) {
        match msg {
            RaftMessage::PreVoteReq {
                term,
                candidate_id,
                last_log_index,
                last_log_term,
            } => {
                self.handle_pre_vote_req(term, candidate_id, last_log_index, last_log_term, now_ms)
            }
            RaftMessage::PreVoteResp {
                term,
                from,
                vote_granted,
            } => self.handle_pre_vote_resp(term, from, vote_granted, now_ms),
            RaftMessage::RequestVoteReq {
                term,
                candidate_id,
                last_log_index,
                last_log_term,
                is_leader_transfer,
            } => self.handle_request_vote_req(
                term,
                candidate_id,
                last_log_index,
                last_log_term,
                is_leader_transfer,
                now_ms,
            ),
            RaftMessage::RequestVoteResp {
                term,
                from,
                vote_granted,
                spec_pool,
            } => self.handle_request_vote_resp(term, from, vote_granted, spec_pool, now_ms),
            RaftMessage::AppendEntriesReq {
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
                send_ms,
                read_round,
            } => self.handle_append_entries_req(
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
                send_ms,
                read_round,
                now_ms,
            ),
            RaftMessage::AppendEntriesResp {
                term,
                from,
                success,
                match_index,
                conflict_term,
                conflict_index,
                echo_send_ms,
                echo_read_round,
                peer_clock_ms,
            } => self.handle_append_entries_resp(
                term,
                from,
                success,
                match_index,
                conflict_term,
                conflict_index,
                echo_send_ms,
                echo_read_round,
                peer_clock_ms,
                now_ms,
            ),
            RaftMessage::InstallSnapshotReq {
                term,
                leader_id,
                last_included_index,
                last_included_term,
                data,
                send_ms,
            } => self.handle_install_snapshot_req(
                term,
                leader_id,
                last_included_index,
                last_included_term,
                data,
                send_ms,
                now_ms,
            ),
            RaftMessage::InstallSnapshotResp {
                term,
                from,
                success,
                match_index,
                echo_send_ms,
            } => self.handle_install_snapshot_resp(
                term,
                from,
                success,
                match_index,
                echo_send_ms,
                now_ms,
            ),
            RaftMessage::TimeoutNow { term, leader_id } => {
                self.handle_timeout_now(term, leader_id, now_ms);
            }
            RaftMessage::MemberAttrsAnnounce {
                from,
                name,
                client_urls,
            } => {
                if self.role == Role::Leader && self.cluster_config.contains(from) {
                    self.out_attr_announces.push((from, name, client_urls));
                }
            }
            RaftMessage::InstallSnapshotChunkReq {
                term,
                leader_id,
                snapshot_id,
                last_included_index,
                send_ms,
                ..
            } => {
                match self.validate_snapshot_chunk_term(
                    term,
                    leader_id,
                    last_included_index,
                    now_ms,
                ) {
                    ChunkInstallAction::RejectStaleTerm(cur_term) => {
                        self.out_messages.push(OutboundMessage {
                            to: leader_id,
                            msg: RaftMessage::InstallSnapshotChunkResp {
                                term: cur_term,
                                from: self.cfg.node_id,
                                snapshot_id,
                                accepted: false,
                                next_offset: 0,
                                done: true,
                                match_index: 0,
                                echo_send_ms: send_ms,
                            },
                        });
                    }
                    ChunkInstallAction::AlreadyCommitted(cidx) => {
                        self.out_messages.push(OutboundMessage {
                            to: leader_id,
                            msg: RaftMessage::InstallSnapshotChunkResp {
                                term: self.current_term,
                                from: self.cfg.node_id,
                                snapshot_id,
                                accepted: true,
                                next_offset: 0,
                                done: true,
                                match_index: cidx,
                                echo_send_ms: send_ms,
                            },
                        });
                    }
                    ChunkInstallAction::Accept => {}
                }
            }
            RaftMessage::InstallSnapshotChunkResp {
                term,
                from,
                accepted,
                done,
                match_index,
                echo_send_ms,
                ..
            } => {
                if done {
                    self.handle_install_snapshot_resp(
                        term,
                        from,
                        accepted,
                        match_index,
                        echo_send_ms,
                        now_ms,
                    );
                } else if term > self.current_term {
                    self.become_follower(term, None, now_ms);
                }
            }
        }
    }

    /// Notifies `RaftCore` that the WAL/Snapshot `PersistBatch` with `batch_id` is now durable.
    pub fn on_persisted(&mut self, batch_id: u64, now_ms: u64) {
        while let Some(front) = self.inflight_persists.front() {
            if front.batch_id > batch_id {
                break;
            }
            if let Some(done) = self.inflight_persists.pop_front() {
                if done.persisted_log_index > self.persisted_index {
                    self.persisted_index = done.persisted_log_index.min(self.log.last_index());
                }
                self.out_messages.extend(done.deferred_messages);
                self.out_curp_fast_acks.extend(done.deferred_curp_acks);
            }
        }

        if self.role == Role::Leader {
            let my_id = self.cfg.node_id;
            if let Some(p) = self.progress.get_mut(&my_id) {
                p.match_index = p.match_index.max(self.persisted_index);
                p.next_index = p.match_index + 1;
                p.last_active_ms = now_ms;
                p.last_ack_send_ms = now_ms;
            }
            let old_commit = self.commit_index;
            self.maybe_advance_commit_index(now_ms);
            self.recompute_lease(now_ms);
            self.resolve_pending_reads();
            if self.commit_index > old_commit && self.role == Role::Leader {
                self.notify_commit_to_idle_peers(now_ms);
            }
        } else {
            self.advance_follower_commit(now_ms);
        }
    }

    /// Compacts the in-memory Raft log up through `last_index` without retaining the raw
    /// snapshot blob in RAM (production nodes persist snapshots to `SnapshotStore` on disk
    /// and load them lazily if a lagging follower needs `InstallSnapshotReq`).
    pub fn compact_log_only(&mut self, last_index: LogIndex) {
        if last_index <= self.log.snapshot_index() || last_index > self.commit_index {
            return;
        }
        self.log.compact_to(last_index);
        self.latest_snapshot = None;
    }

    /// Provides a lazily-loaded snapshot blob from disk so `RaftCore` can transmit
    /// `InstallSnapshotReq` to lagging peers.
    pub fn set_snapshot_blob(&mut self, last_index: LogIndex, last_term: Term, enveloped: Bytes) {
        self.latest_snapshot = Some((last_index, last_term, enveloped));
    }

    /// Drops any in-memory cached snapshot blob after persistence to keep RAM minimal.
    pub fn clear_cached_snapshot(&mut self) {
        self.latest_snapshot = None;
    }

    /// Returns peer IDs that need a snapshot (`next_index <= snapshot_index`) when
    /// `latest_snapshot` is not currently resident in RAM.
    pub fn peers_needing_snapshot(&self) -> Vec<NodeId> {
        if self.role != Role::Leader || self.latest_snapshot.is_some() {
            return Vec::new();
        }
        let snap_idx = self.log.snapshot_index();
        if snap_idx == 0 {
            return Vec::new();
        }
        self.progress
            .iter()
            .filter_map(|(&id, p)| {
                if id != self.cfg.node_id && p.next_index <= snap_idx && !p.snapshot_inflight {
                    Some(id)
                } else {
                    None
                }
            })
            .collect()
    }

    /// Immediately dispatches `InstallSnapshotReq` to any lagging peers once `latest_snapshot`
    /// has been lazily populated via [`Self::set_snapshot_blob`].
    pub fn send_pending_snapshots(&mut self, now_ms: u64) {
        if self.role != Role::Leader || self.latest_snapshot.is_none() {
            return;
        }
        let snap_idx = self.log.snapshot_index();
        let targets: Vec<NodeId> = self
            .progress
            .iter()
            .filter_map(|(&id, p)| {
                if id != self.cfg.node_id && p.next_index <= snap_idx && !p.snapshot_inflight {
                    Some(id)
                } else {
                    None
                }
            })
            .collect();
        for peer in targets {
            self.send_append_to(peer, now_ms, false);
        }
    }

    /// Marks whether a streaming snapshot transfer is currently active for `peer`.
    pub fn mark_snapshot_inflight(&mut self, peer: NodeId, inflight: bool) {
        if let Some(p) = self.progress.get_mut(&peer) {
            p.snapshot_inflight = inflight;
        }
    }

    /// Collects all CURP `ProposeId`s committed in `last_term` up through `last_index`
    /// using zero-I/O metadata lookups (safe even when cold WAL payloads were evicted).
    pub fn collect_curp_ids_for_snapshot(
        &self,
        last_index: LogIndex,
        last_term: Term,
    ) -> Vec<ProposeId> {
        let mut curp_ids = self.committed_curp_in_term.clone();
        let end = last_index.min(self.log.last_index());
        for idx in self.log.first_index()..=end {
            if let Some((eterm, _etype, Some(pid))) = self.log.entry_meta_at(idx) {
                if eterm == last_term && !curp_ids.contains(&pid) {
                    curp_ids.push(pid);
                }
            }
        }
        curp_ids
    }

    /// Validates term and leader contact for an incoming streaming `InstallSnapshotChunkReq`.
    pub fn validate_snapshot_chunk_term(
        &mut self,
        term: Term,
        leader_id: NodeId,
        last_included_index: LogIndex,
        now_ms: u64,
    ) -> ChunkInstallAction {
        if term < self.current_term {
            return ChunkInstallAction::RejectStaleTerm(self.current_term);
        }
        if term > self.current_term || self.role != Role::Follower {
            self.become_follower(term, Some(leader_id), now_ms);
        } else {
            self.leader_id = Some(leader_id);
            self.reset_election_deadline(now_ms);
        }
        self.last_leader_contact_ms = now_ms;
        if last_included_index <= self.commit_index {
            return ChunkInstallAction::AlreadyCommitted(self.commit_index);
        }
        ChunkInstallAction::Accept
    }

    /// Finalizes a follower's streaming chunked snapshot install after `kvox-server` has
    /// streamed & restored MVCC state and durably committed a local V3 snapshot to disk.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_streamed_snapshot_install(
        &mut self,
        term: Term,
        leader_id: NodeId,
        snapshot_id: u64,
        last_included_index: LogIndex,
        last_included_term: Term,
        snap_pids: Vec<ProposeId>,
        snap_cc: Option<ClusterConfig>,
        send_ms: u64,
        now_ms: u64,
    ) {
        if term < self.current_term {
            return;
        }
        if term > self.current_term || self.role != Role::Follower {
            self.become_follower(term, Some(leader_id), now_ms);
        } else {
            self.leader_id = Some(leader_id);
            self.reset_election_deadline(now_ms);
        }
        self.last_leader_contact_ms = now_ms;

        if last_included_index > self.commit_index {
            if last_included_term > self.committed_term {
                self.committed_term = last_included_term;
                self.committed_curp_in_term.clear();
                let stale = self.spec_pool.evict_older_than_term(self.committed_term);
                self.pending_curp_removes.extend(stale);
            }
            for pid in snap_pids {
                self.spec_pool.mark_committed(pid);
                if last_included_term == self.committed_term
                    && !self.committed_curp_in_term.contains(&pid)
                {
                    self.committed_curp_in_term.push(pid);
                }
                self.pending_curp_removes.push(pid);
            }
            if let Some(cc) = snap_cc {
                self.cluster_config = cc.clone();
                self.conf_applied_index = last_included_index;
                self.cfg.peers = self.cluster_config.all_peer_ids();
                self.dirty_cluster_config = Some((last_included_index, cc.clone()));
                self.out_conf_changed = Some(cc);
            }
            self.log
                .install_snapshot(last_included_index, last_included_term);
            self.commit_index = last_included_index;
            self.last_delivered_commit = last_included_index;
            self.follower_leader_commit = self.follower_leader_commit.max(last_included_index);
            self.persisted_index = self.persisted_index.max(last_included_index);
            self.pending_entries
                .retain(|e| e.index > last_included_index);
            self.latest_snapshot = None;
        }

        let resp = OutboundMessage {
            to: leader_id,
            msg: RaftMessage::InstallSnapshotChunkResp {
                term: self.current_term,
                from: self.cfg.node_id,
                snapshot_id,
                accepted: true,
                next_offset: 0,
                done: true,
                match_index: self.commit_index,
                echo_send_ms: send_ms,
            },
        };
        if self.dirty_hard_state
            || self.dirty_cluster_config.is_some()
            || !self.pending_curp_removes.is_empty()
        {
            self.pending_deferred_msgs.push(resp);
        } else {
            self.out_messages.push(resp);
        }
    }

    /// Notifies leader `RaftCore` that a streaming snapshot transfer finished for `from`.
    pub fn handle_streamed_snapshot_complete(
        &mut self,
        from: NodeId,
        term: Term,
        success: bool,
        match_index: LogIndex,
        echo_send_ms: u64,
        now_ms: u64,
    ) {
        self.handle_install_snapshot_resp(term, from, success, match_index, echo_send_ms, now_ms);
    }

    /// Records a newly created local MVCC snapshot so the Raft log prefix can be compacted
    /// and lagging followers can be caught up via `InstallSnapshotReq`.
    /// Returns the consensus-enveloped snapshot bytes (`RCS2`, including `ClusterConfig`)
    /// to persist to disk.
    pub fn install_local_snapshot(
        &mut self,
        last_index: LogIndex,
        app_data: Bytes,
    ) -> Option<Bytes> {
        if last_index <= self.log.snapshot_index() || last_index > self.commit_index {
            return None;
        }
        let last_term = self.log.term_at(last_index)?;
        let curp_ids = self.collect_curp_ids_for_snapshot(last_index, last_term);
        let enveloped =
            encode_snapshot_envelope_v2(&curp_ids, Some(&self.cluster_config), &app_data);
        self.log.compact_to(last_index);
        self.latest_snapshot = Some((last_index, last_term, enveloped.clone()));
        Some(enveloped)
    }

    /// Extracts all pending persistence batches, outbound messages, committed entries,
    /// ready ReadIndex handles, CURP fast acks, and applied cluster config changes.
    pub fn take_ready(&mut self) -> Ready {
        let mut persist = None;
        let has_persist = self.dirty_hard_state
            || self.dirty_cluster_config.is_some()
            || self.pending_truncate_to.is_some()
            || !self.pending_entries.is_empty()
            || !self.pending_curp_inserts.is_empty()
            || !self.pending_curp_removes.is_empty()
            || self.pending_snapshot_persist.is_some();

        if has_persist {
            let batch_id = self.next_batch_id;
            self.next_batch_id += 1;
            let batch = PersistBatch {
                batch_id,
                hard_state: if self.dirty_hard_state {
                    self.dirty_hard_state = false;
                    Some(HardState {
                        term: self.current_term,
                        voted_for: self.voted_for,
                    })
                } else {
                    None
                },
                truncate_to: self.pending_truncate_to.take(),
                entries: std::mem::take(&mut self.pending_entries),
                curp_inserts: std::mem::take(&mut self.pending_curp_inserts),
                curp_removes: std::mem::take(&mut self.pending_curp_removes),
                snapshot: self.pending_snapshot_persist.take(),
                cluster_config: self
                    .dirty_cluster_config
                    .take()
                    .map(|(idx, cc)| (idx, cc.encode())),
            };
            let persisted_log_index = self.log.last_index();
            self.inflight_persists.push_back(PendingPersistEntry {
                batch_id,
                persisted_log_index,
                deferred_messages: std::mem::take(&mut self.pending_deferred_msgs),
                deferred_curp_acks: std::mem::take(&mut self.pending_deferred_curp_acks),
            });
            persist = Some(batch);
        } else {
            // No persistence needed (e.g. duplicate CURP ack or empty heartbeat) -> release now.
            self.out_messages.append(&mut self.pending_deferred_msgs);
            self.out_curp_fast_acks
                .append(&mut self.pending_deferred_curp_acks);
        }

        let committed_entries = if self.commit_index > self.last_delivered_commit {
            let from = self.last_delivered_commit + 1;
            let to = self.commit_index;
            let ents = self.log.range_inclusive(from, to);
            for e in &ents {
                if e.term > self.committed_term {
                    self.committed_term = e.term;
                    self.committed_curp_in_term.clear();
                    let stale = self.spec_pool.evict_older_than_term(self.committed_term);
                    self.pending_curp_removes.extend(stale);
                }
                if let Some(pid) = e.propose_id {
                    self.spec_pool.mark_committed(pid);
                    if e.term == self.committed_term {
                        self.committed_curp_in_term.push(pid);
                    }
                    self.pending_curp_removes.push(pid);
                }
            }
            self.last_delivered_commit = to;
            ents
        } else {
            Vec::new()
        };

        Ready {
            persist,
            messages: std::mem::take(&mut self.out_messages),
            committed_entries,
            installed_snapshot: self.out_installed_snapshot.take(),
            ready_reads: std::mem::take(&mut self.out_ready_reads),
            curp_fast_acks: std::mem::take(&mut self.out_curp_fast_acks),
            conf_changed: self.out_conf_changed.take(),
            attr_announces: std::mem::take(&mut self.out_attr_announces),
        }
    }

    // ---- Internal state transitions ----

    fn random_timeout(cfg: &RaftConfig, rng: &mut SmallRng) -> u64 {
        let min = cfg.election_timeout_min_ms;
        let max = cfg.election_timeout_max_ms.max(min + 1);
        rng.gen_range(min..max)
    }

    fn reset_election_deadline(&mut self, now_ms: u64) {
        let timeout = Self::random_timeout(&self.cfg, &mut self.rng);
        self.election_deadline_ms = now_ms + timeout;
    }

    fn within_leader_lease(&self, now_ms: u64) -> bool {
        self.leader_id.is_some()
            && self.last_leader_contact_ms > 0
            && now_ms < self.last_leader_contact_ms + self.cfg.election_timeout_min_ms
    }

    fn become_follower(&mut self, term: Term, leader_id: Option<NodeId>, now_ms: u64) {
        let term_changed = term > self.current_term;
        if term_changed {
            self.current_term = term;
            self.voted_for = None;
            self.dirty_hard_state = true;
            self.term_lease_disabled = false;
        }
        self.role = Role::Follower;
        self.leader_id = leader_id;
        self.lease_valid_until_ms = 0;
        self.lead_transferee = None;
        self.term_start_index = 0;
        self.max_curp_log_index = 0;
        self.pre_votes_granted.clear();
        self.votes_granted.clear();
        self.recovered_spec_entries.clear();
        self.pending_reads.clear();
        self.reset_election_deadline(now_ms);
    }

    fn start_pre_vote(&mut self, now_ms: u64) {
        if !self.cluster_config.is_voter(self.cfg.node_id) {
            return;
        }
        self.role = Role::PreCandidate;
        self.leader_id = None;
        self.pre_votes_granted.clear();
        self.pre_votes_granted.insert(self.cfg.node_id);
        self.reset_election_deadline(now_ms);

        let next_term = self.current_term + 1;
        let last_log_index = self.log.last_index();
        let last_log_term = self.log.last_term();

        let voters: Vec<NodeId> = self
            .cluster_config
            .voters()
            .filter(|&p| p != self.cfg.node_id)
            .collect();
        for peer in voters {
            self.out_messages.push(OutboundMessage {
                to: peer,
                msg: RaftMessage::PreVoteReq {
                    term: next_term,
                    candidate_id: self.cfg.node_id,
                    last_log_index,
                    last_log_term,
                },
            });
        }
    }

    fn start_election_inner(&mut self, now_ms: u64, is_leader_transfer: bool) {
        if !self.cluster_config.is_voter(self.cfg.node_id) {
            return;
        }
        self.role = Role::Candidate;
        self.current_term += 1;
        self.voted_for = Some(self.cfg.node_id);
        self.dirty_hard_state = true;
        self.term_lease_disabled = false;
        self.lead_transferee = None;
        self.leader_id = None;
        self.max_curp_log_index = 0;
        self.votes_granted.clear();
        self.votes_granted.insert(self.cfg.node_id);
        self.recovered_spec_entries = self.spec_pool.snapshot();
        self.reset_election_deadline(now_ms);

        if self.votes_granted.len() >= self.voter_quorum() {
            self.become_leader(now_ms);
            return;
        }

        let term = self.current_term;
        let last_log_index = self.log.last_index();
        let last_log_term = self.log.last_term();
        let voters: Vec<NodeId> = self
            .cluster_config
            .voters()
            .filter(|&p| p != self.cfg.node_id)
            .collect();
        for peer in voters {
            // Defer RequestVoteReq until HardState (term + self-vote) is durable!
            self.pending_deferred_msgs.push(OutboundMessage {
                to: peer,
                msg: RaftMessage::RequestVoteReq {
                    term,
                    candidate_id: self.cfg.node_id,
                    last_log_index,
                    last_log_term,
                    is_leader_transfer,
                },
            });
        }
    }

    fn become_leader(&mut self, now_ms: u64) {
        self.role = Role::Leader;
        self.leader_id = Some(self.cfg.node_id);
        self.lease_valid_until_ms = 0;
        self.term_lease_disabled = false;
        self.lead_transferee = None;
        self.max_curp_log_index = 0;
        self.next_heartbeat_ms = now_ms + self.cfg.heartbeat_interval_ms;
        self.next_check_quorum_ms = now_ms + self.cfg.election_timeout_min_ms;

        // Scan uncommitted log suffix for any in-flight ConfChange entry (single-step §4.1 guard!).
        self.pending_conf_index = 0;
        for idx in (self.commit_index + 1)..=self.log.last_index() {
            if let Some((_, EntryType::ConfChange, _)) = self.log.entry_meta_at(idx) {
                self.pending_conf_index = idx;
            }
        }

        // Recover any uncommitted CURP fast-path commands collected from vote quorum.
        // Deduplicate by ProposeId (highest term wins) and exclude already-logged/committed IDs.
        let mut logged_ids: FxHashSet<ProposeId> = FxHashSet::default();
        for idx in self.log.first_index()..=self.log.last_index() {
            if let Some((_, _, Some(pid))) = self.log.entry_meta_at(idx) {
                logged_ids.insert(pid);
            }
        }
        let mut by_id: FxHashMap<ProposeId, SpecEntry> = FxHashMap::default();
        for s in self.recovered_spec_entries.drain(..) {
            // CURP Term-Barrier + Exact Dedup Invariant:
            // Never resurrect commands from terms strictly below `committed_term`,
            // nor commands already committed or already present in the leader's Raft log.
            if s.term < self.committed_term
                || self.spec_pool.is_committed(&s.id)
                || logged_ids.contains(&s.id)
            {
                continue;
            }
            by_id
                .entry(s.id)
                .and_modify(|cur| {
                    if s.term > cur.term {
                        *cur = s.clone();
                    }
                })
                .or_insert(s);
        }
        let mut to_recover: Vec<SpecEntry> = by_id.into_values().collect();
        to_recover.sort_by_key(|s| s.id);

        let first_idx = self.log.last_index() + 1;
        self.term_start_index = first_idx;

        if to_recover.is_empty() {
            // Standard Raft §8 no-op entry to commit prior-term entries and enable LeaseRead.
            let noop = LogEntry {
                index: first_idx,
                term: self.current_term,
                entry_type: EntryType::Normal,
                propose_id: None,
                data: Bytes::new(),
            };
            self.log.append(noop.clone());
            self.pending_entries.push(noop);
        } else {
            for s in to_recover {
                let idx = self.log.last_index() + 1;
                let entry = LogEntry {
                    index: idx,
                    term: self.current_term,
                    entry_type: EntryType::Normal,
                    propose_id: Some(s.id),
                    data: s.data,
                };
                self.log.append(entry.clone());
                self.pending_entries.push(entry);
            }
        }

        let next_idx = self.log.last_index() + 1;
        self.progress.clear();
        for peer in self.cluster_config.all_peer_ids() {
            let is_self = peer == self.cfg.node_id;
            self.progress.insert(
                peer,
                PeerProgress::new(
                    if is_self { self.persisted_index } else { 0 },
                    if is_self { next_idx } else { first_idx },
                    if is_self { now_ms } else { 0 },
                    now_ms,
                    is_self,
                ),
            );
        }

        self.broadcast_append(now_ms, true);
    }

    fn handle_timeout_now(&mut self, term: Term, leader_id: NodeId, now_ms: u64) {
        if term < self.current_term || !self.cluster_config.is_voter(self.cfg.node_id) {
            return;
        }
        if term > self.current_term {
            self.become_follower(term, Some(leader_id), now_ms);
        }
        self.start_election_inner(now_ms, true);
    }

    fn handle_pre_vote_req(
        &mut self,
        term: Term,
        candidate_id: NodeId,
        last_log_index: LogIndex,
        last_log_term: Term,
        now_ms: u64,
    ) {
        // Raft §4.1 liveness: a lagging learner whose own `PromoteLearner` entry has already
        // committed on the majority (before it receives `leader_commit`) MUST be able to grant
        // PreVote/RequestVote so the remaining voters can elect a leader and deliver the commit.
        // Safety is strictly preserved because candidates only tally votes from `is_voter(from)`
        // and every node persists at most one `voted_for` per term.
        let granted = !self.within_leader_lease(now_ms)
            && term > self.current_term
            && self.log.is_up_to_date(last_log_index, last_log_term);
        self.out_messages.push(OutboundMessage {
            to: candidate_id,
            msg: RaftMessage::PreVoteResp {
                term: self.current_term,
                from: self.cfg.node_id,
                vote_granted: granted,
            },
        });
    }

    fn handle_pre_vote_resp(&mut self, term: Term, from: NodeId, vote_granted: bool, now_ms: u64) {
        if term > self.current_term {
            self.become_follower(term, None, now_ms);
            return;
        }
        if self.role != Role::PreCandidate {
            return;
        }
        if vote_granted && self.cluster_config.is_voter(from) {
            self.pre_votes_granted.insert(from);
            if self.pre_votes_granted.len() >= self.voter_quorum() {
                self.start_election_inner(now_ms, false);
            }
        }
    }

    fn handle_request_vote_req(
        &mut self,
        term: Term,
        candidate_id: NodeId,
        last_log_index: LogIndex,
        last_log_term: Term,
        is_leader_transfer: bool,
        now_ms: u64,
    ) {
        // LeaseRead & disruptive-server safety guard: ignore RequestVote while a valid
        // leader has contacted us within election_timeout_min_ms, EXCEPT for an explicit
        // leader transfer (`is_leader_transfer`, where the old leader already revoked its
        // own lease for the remainder of the term before sending `TimeoutNow`).
        // Note: like `handle_pre_vote_req`, we intentionally do NOT reject solely because our
        // lagging local `cluster_config` still shows us as a learner; candidates strictly filter
        // vote tallies by `cluster_config.is_voter(from)` and we persist at most one vote/term.
        if !is_leader_transfer
            && self.within_leader_lease(now_ms)
            && self.leader_id != Some(candidate_id)
        {
            self.out_messages.push(OutboundMessage {
                to: candidate_id,
                msg: RaftMessage::RequestVoteResp {
                    term: self.current_term,
                    from: self.cfg.node_id,
                    vote_granted: false,
                    spec_pool: Vec::new(),
                },
            });
            return;
        }

        if term > self.current_term {
            self.become_follower(term, None, now_ms);
        }

        let can_vote = term == self.current_term
            && (self.voted_for.is_none() || self.voted_for == Some(candidate_id))
            && self.log.is_up_to_date(last_log_index, last_log_term);

        if can_vote {
            let changed = self.voted_for != Some(candidate_id);
            self.voted_for = Some(candidate_id);
            if changed {
                self.dirty_hard_state = true;
            }
            self.reset_election_deadline(now_ms);
            let resp = OutboundMessage {
                to: candidate_id,
                msg: RaftMessage::RequestVoteResp {
                    term: self.current_term,
                    from: self.cfg.node_id,
                    vote_granted: true,
                    spec_pool: self.spec_pool.snapshot(),
                },
            };
            if self.dirty_hard_state {
                self.pending_deferred_msgs.push(resp);
            } else {
                self.out_messages.push(resp);
            }
        } else {
            self.out_messages.push(OutboundMessage {
                to: candidate_id,
                msg: RaftMessage::RequestVoteResp {
                    term: self.current_term,
                    from: self.cfg.node_id,
                    vote_granted: false,
                    spec_pool: Vec::new(),
                },
            });
        }
    }

    fn handle_request_vote_resp(
        &mut self,
        term: Term,
        from: NodeId,
        vote_granted: bool,
        spec_pool: Vec<SpecEntry>,
        now_ms: u64,
    ) {
        if term > self.current_term {
            self.become_follower(term, None, now_ms);
            return;
        }
        if self.role != Role::Candidate || term != self.current_term {
            return;
        }
        if vote_granted && self.cluster_config.is_voter(from) {
            self.votes_granted.insert(from);
            self.recovered_spec_entries.extend(spec_pool);
            if self.votes_granted.len() >= self.voter_quorum() {
                self.become_leader(now_ms);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_append_entries_req(
        &mut self,
        term: Term,
        leader_id: NodeId,
        prev_log_index: LogIndex,
        prev_log_term: Term,
        entries: Vec<LogEntry>,
        leader_commit: LogIndex,
        send_ms: u64,
        read_round: u64,
        now_ms: u64,
    ) {
        if term < self.current_term {
            self.out_messages.push(OutboundMessage {
                to: leader_id,
                msg: RaftMessage::AppendEntriesResp {
                    term: self.current_term,
                    from: self.cfg.node_id,
                    success: false,
                    match_index: 0,
                    conflict_term: 0,
                    conflict_index: 0,
                    echo_send_ms: send_ms,
                    echo_read_round: read_round,
                    peer_clock_ms: now_ms,
                },
            });
            return;
        }

        if term > self.current_term || self.role != Role::Follower {
            self.become_follower(term, Some(leader_id), now_ms);
        } else {
            self.leader_id = Some(leader_id);
            self.reset_election_deadline(now_ms);
        }
        self.last_leader_contact_ms = now_ms;

        // Handle pipelined AppendEntries whose prev_log_index falls behind our snapshot.
        let snap_idx = self.log.snapshot_index();
        let (eff_prev_idx, eff_prev_term, slice_start) = if prev_log_index < snap_idx {
            let skip = (snap_idx - prev_log_index) as usize;
            if skip > entries.len() {
                // Entire batch is already inside our committed snapshot.
                // Persistence Safety Invariant: NEVER advertise a `match_index` beyond
                // `self.persisted_index`, otherwise a crash/ENOSPC before WAL fsync would
                // leave the leader thinking unpersisted tail entries are durable on this peer!
                let resp = OutboundMessage {
                    to: leader_id,
                    msg: RaftMessage::AppendEntriesResp {
                        term: self.current_term,
                        from: self.cfg.node_id,
                        success: true,
                        match_index: self.log.last_index().min(self.persisted_index),
                        conflict_term: 0,
                        conflict_index: 0,
                        echo_send_ms: send_ms,
                        echo_read_round: read_round,
                        peer_clock_ms: now_ms,
                    },
                };
                self.emit_or_defer_msg(resp);
                return;
            }
            (snap_idx, self.log.snapshot_term(), skip)
        } else {
            (prev_log_index, prev_log_term, 0)
        };

        // Log matching check at eff_prev_idx.
        match self.log.term_at(eff_prev_idx) {
            None => {
                let conflict_index = self.log.last_index() + 1;
                let resp = OutboundMessage {
                    to: leader_id,
                    msg: RaftMessage::AppendEntriesResp {
                        term: self.current_term,
                        from: self.cfg.node_id,
                        success: false,
                        match_index: 0,
                        conflict_term: 0,
                        conflict_index,
                        echo_send_ms: send_ms,
                        echo_read_round: read_round,
                        peer_clock_ms: now_ms,
                    },
                };
                self.emit_or_defer_msg(resp);
                return;
            }
            Some(local_term) if local_term != eff_prev_term => {
                let conflict_index = self.log.first_index_of_term(local_term);
                let resp = OutboundMessage {
                    to: leader_id,
                    msg: RaftMessage::AppendEntriesResp {
                        term: self.current_term,
                        from: self.cfg.node_id,
                        success: false,
                        match_index: 0,
                        conflict_term: local_term,
                        conflict_index,
                        echo_send_ms: send_ms,
                        echo_read_round: read_round,
                        peer_clock_ms: now_ms,
                    },
                };
                self.emit_or_defer_msg(resp);
                return;
            }
            Some(_) => {}
        }

        // Reconcile entries (truncate on first term conflict, append new suffix).
        let mut mutated_log = false;
        let last_new_index = entries
            .last()
            .map_or(eff_prev_idx, |e| e.index)
            .max(eff_prev_idx);

        for entry in entries.into_iter().skip(slice_start) {
            if let Some(existing_term) = self.log.term_at(entry.index) {
                if existing_term != entry.term {
                    let keep = entry.index - 1;
                    self.log.truncate_after(keep);
                    self.persisted_index = self.persisted_index.min(keep);
                    self.follower_leader_commit = self.follower_leader_commit.min(keep);
                    self.pending_entries.retain(|e| e.index <= keep);
                    self.pending_truncate_to =
                        Some(self.pending_truncate_to.map_or(keep, |prev| prev.min(keep)));
                    self.log.append(entry.clone());
                    self.pending_entries.push(entry);
                    mutated_log = true;
                }
            } else {
                self.log.append(entry.clone());
                self.pending_entries.push(entry);
                mutated_log = true;
            }
        }

        if leader_commit > self.follower_leader_commit {
            let bounded = leader_commit.min(last_new_index).min(self.log.last_index());
            if bounded > self.follower_leader_commit {
                self.follower_leader_commit = bounded;
            }
        }

        let match_index = last_new_index.min(self.log.last_index());
        // Persistence Safety Invariant: a follower must NEVER report a `match_index`
        // higher than its durably persisted index unless this response is deferred
        // behind the corresponding WAL `PersistBatch`.
        let needs_defer = mutated_log || self.dirty_hard_state;
        let reported_match = if needs_defer {
            match_index
        } else {
            match_index.min(self.persisted_index)
        };
        let resp = OutboundMessage {
            to: leader_id,
            msg: RaftMessage::AppendEntriesResp {
                term: self.current_term,
                from: self.cfg.node_id,
                success: true,
                match_index: reported_match,
                conflict_term: 0,
                conflict_index: 0,
                echo_send_ms: send_ms,
                echo_read_round: read_round,
                peer_clock_ms: now_ms,
            },
        };

        if needs_defer {
            self.pending_deferred_msgs.push(resp);
        } else {
            self.advance_follower_commit(now_ms);
            self.out_messages.push(resp);
        }
    }

    fn emit_or_defer_msg(&mut self, msg: OutboundMessage) {
        if self.dirty_hard_state || !self.pending_entries.is_empty() {
            self.pending_deferred_msgs.push(msg);
        } else {
            self.out_messages.push(msg);
        }
    }

    fn advance_follower_commit(&mut self, now_ms: u64) {
        let target = self
            .follower_leader_commit
            .min(self.persisted_index)
            .min(self.log.last_index());
        if target > self.commit_index {
            self.advance_commit_to(target, now_ms);
        }
    }

    /// Advances `commit_index` up to `target_commit`, applying any committed `ConfChange`
    /// entries in strict log index order. Returns `true` if a `ConfChange` was applied and
    /// caller should re-evaluate quorum under the updated configuration.
    fn advance_commit_to(&mut self, target_commit: LogIndex, now_ms: u64) -> bool {
        let mut applied_conf = false;
        while self.commit_index < target_commit {
            let mut next_conf: Option<(LogIndex, Bytes)> = None;
            for idx in (self.commit_index + 1)..=target_commit {
                if let Some((_, EntryType::ConfChange, _)) = self.log.entry_meta_at(idx) {
                    if let Some(e) = self.log.entry_at(idx) {
                        next_conf = Some((idx, e.data));
                        break;
                    }
                }
            }
            let Some((conf_idx, cc_bytes)) = next_conf else {
                self.commit_index = target_commit;
                break;
            };
            self.commit_index = conf_idx;
            if conf_idx > self.conf_applied_index {
                if let Ok(cc) = ConfChange::decode(&cc_bytes) {
                    self.apply_committed_conf_change(conf_idx, cc, now_ms);
                    applied_conf = true;
                }
                if self.role == Role::Leader {
                    if !self.cluster_config.is_voter(self.cfg.node_id) {
                        // Leader removed itself: push updated commit index to remaining peers,
                        // then step down cleanly!
                        self.broadcast_append(now_ms, true);
                        self.become_follower(self.current_term, None, now_ms);
                        return true;
                    }
                    // Re-evaluate quorum under the new configuration before committing further.
                    return true;
                }
            }
        }
        applied_conf
    }

    fn apply_committed_conf_change(&mut self, idx: LogIndex, cc: ConfChange, now_ms: u64) {
        let added_peer = match &cc {
            ConfChange::AddNode { id, .. } => Some(*id),
            _ => None,
        };
        let removed_peer = match &cc {
            ConfChange::RemoveNode { id } => Some(*id),
            _ => None,
        };
        let old_quorum = self.cluster_config.quorum();

        self.cluster_config.apply_conf_change(&cc);
        self.conf_applied_index = idx;
        self.cfg.peers = self.cluster_config.all_peer_ids();
        self.dirty_cluster_config = Some((idx, self.cluster_config.clone()));
        self.out_conf_changed = Some(self.cluster_config.clone());

        if self.role == Role::Leader {
            if let Some(pid) = added_peer {
                if pid != self.cfg.node_id && !self.progress.contains_key(&pid) {
                    self.progress.insert(
                        pid,
                        PeerProgress::new(0, self.log.last_index() + 1, 0, now_ms, false),
                    );
                    self.send_append_to(pid, now_ms, true);
                }
            }
            if let Some(pid) = removed_peer {
                self.progress.remove(&pid);
                if self.lead_transferee == Some(pid) {
                    self.lead_transferee = None;
                }
            }
            if self.cluster_config.quorum() > old_quorum {
                // Quorum increased (e.g., 1->2 or 2->3 voters): invalidate old lease immediately!
                self.lease_valid_until_ms = 0;
            }
        } else if self.cluster_config.voter_count() == 1
            && self.cluster_config.is_voter(self.cfg.node_id)
        {
            self.election_deadline_ms = now_ms;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_append_entries_resp(
        &mut self,
        term: Term,
        from: NodeId,
        success: bool,
        match_index: LogIndex,
        conflict_term: Term,
        conflict_index: LogIndex,
        echo_send_ms: u64,
        echo_read_round: u64,
        peer_clock_ms: u64,
        now_ms: u64,
    ) {
        if term > self.current_term {
            self.become_follower(term, None, now_ms);
            return;
        }
        if self.role != Role::Leader || term != self.current_term {
            return;
        }

        let max_drift_pct = self.cfg.max_clock_drift_pct;
        let min_sample_dl = self.cfg.heartbeat_interval_ms.clamp(25, 100);
        let max_healthy_rtt = (self.cfg.election_timeout_min_ms / 3).max(20);
        let mut clock_anomaly = false;

        let Some(prog) = self.progress.get_mut(&from) else {
            return;
        };
        prog.last_active_ms = now_ms;
        let is_newer_ack = echo_send_ms > prog.last_ack_send_ms;
        if is_newer_ack {
            prog.last_ack_send_ms = echo_send_ms;
        }
        if echo_read_round > prog.last_read_round {
            prog.last_read_round = echo_read_round;
        }

        // Zero-config adaptive LeaseRead clock health self-check.
        // Only evaluate strictly monotonic `echo_send_ms` replies so reordered network packets
        // never masquerade as backward clock jumps or false RTT spikes!
        if is_newer_ack && echo_send_ms > 0 && now_ms >= echo_send_ms && peer_clock_ms > 0 {
            let rtt = now_ms - echo_send_ms;
            let mid_ms = echo_send_ms + rtt / 2;

            if rtt > max_healthy_rtt {
                prog.high_rtt_streak = prog.high_rtt_streak.saturating_add(1);
                prog.clock_healthy = false;
                prog.clean_heartbeat_streak = 0;
                // Sustained heartbeat RTT jitter degrades the whole lease; a single delayed
                // minority packet merely excludes that peer from lease quorum.
                if prog.high_rtt_streak >= 3 {
                    clock_anomaly = true;
                }
            } else if prog.last_peer_clock_ms > 0 && peer_clock_ms < prog.last_peer_clock_ms {
                prog.reset_clock_health();
                prog.clock_anchor_leader_ms = mid_ms;
                prog.clock_anchor_peer_ms = peer_clock_ms;
                prog.clock_anchor_rtt_ms = rtt;
                prog.last_sample_leader_ms = mid_ms;
                prog.last_sample_peer_ms = peer_clock_ms;
                prog.last_sample_rtt_ms = rtt;
                clock_anomaly = true;
            } else {
                prog.high_rtt_streak = 0;
                if prog.clock_anchor_leader_ms == 0 || mid_ms < prog.clock_anchor_leader_ms {
                    prog.clock_anchor_leader_ms = mid_ms;
                    prog.clock_anchor_peer_ms = peer_clock_ms;
                    prog.clock_anchor_rtt_ms = rtt;
                    prog.last_sample_leader_ms = mid_ms;
                    prog.last_sample_peer_ms = peer_clock_ms;
                    prog.last_sample_rtt_ms = rtt;
                } else {
                    let mut drift_bad = false;
                    let mut evaluated = false;

                    if mid_ms >= prog.last_sample_leader_ms
                        && peer_clock_ms >= prog.last_sample_peer_ms
                    {
                        let dl_s = mid_ms - prog.last_sample_leader_ms;
                        if dl_s >= min_sample_dl {
                            let dp_s = peer_clock_ms - prog.last_sample_peer_ms;
                            let jitter_s = (rtt + prog.last_sample_rtt_ms) / 2 + 6;
                            let max_dp = dl_s.saturating_mul(100 + max_drift_pct) / 100 + jitter_s;
                            let min_dp = (dl_s.saturating_mul(100) / (100 + max_drift_pct))
                                .saturating_sub(jitter_s);
                            if dp_s > max_dp || dp_s < min_dp {
                                drift_bad = true;
                            }
                            evaluated = true;
                            prog.last_sample_leader_ms = mid_ms;
                            prog.last_sample_peer_ms = peer_clock_ms;
                            prog.last_sample_rtt_ms = rtt;
                        }
                    }

                    if !drift_bad && peer_clock_ms >= prog.clock_anchor_peer_ms {
                        let dl_l = mid_ms - prog.clock_anchor_leader_ms;
                        if dl_l >= 250 {
                            let dp_l = peer_clock_ms - prog.clock_anchor_peer_ms;
                            let jitter_l = (rtt + prog.clock_anchor_rtt_ms) / 2 + 4;
                            let max_dp = dl_l.saturating_mul(100 + max_drift_pct) / 100 + jitter_l;
                            let min_dp = (dl_l.saturating_mul(100) / (100 + max_drift_pct))
                                .saturating_sub(jitter_l);
                            if dp_l > max_dp || dp_l < min_dp {
                                drift_bad = true;
                            }
                            evaluated = true;
                            if dl_l >= 1_500 {
                                prog.clock_anchor_leader_ms = mid_ms;
                                prog.clock_anchor_peer_ms = peer_clock_ms;
                                prog.clock_anchor_rtt_ms = rtt;
                            }
                        }
                    }

                    if drift_bad {
                        prog.reset_clock_health();
                        prog.clock_anchor_leader_ms = mid_ms;
                        prog.clock_anchor_peer_ms = peer_clock_ms;
                        prog.clock_anchor_rtt_ms = rtt;
                        prog.last_sample_leader_ms = mid_ms;
                        prog.last_sample_peer_ms = peer_clock_ms;
                        prog.last_sample_rtt_ms = rtt;
                        clock_anomaly = true;
                    } else if evaluated {
                        prog.clock_calibrated = true;
                        prog.clock_healthy = true;
                        prog.clean_heartbeat_streak = prog.clean_heartbeat_streak.saturating_add(1);
                    }
                }
            }
            prog.last_peer_clock_ms = peer_clock_ms;
        }

        if clock_anomaly {
            self.degrade_lease(now_ms, false);
        }

        if success {
            let Some(prog) = self.progress.get_mut(&from) else {
                return;
            };
            prog.snapshot_inflight = false;
            if match_index > prog.match_index {
                prog.match_index = match_index;
                while let Some(&front) = prog.inflight.front() {
                    if front <= match_index {
                        prog.inflight.pop_front();
                    } else {
                        break;
                    }
                }
                if prog.next_index <= match_index {
                    prog.next_index = match_index + 1;
                }
            }
            let need_more = prog.next_index <= self.log.last_index();
            let peer_needs_commit = prog.inflight.is_empty()
                && prog.match_index >= self.commit_index
                && prog.last_sent_commit < self.commit_index;
            let trigger_timeout_now =
                self.lead_transferee == Some(from) && prog.match_index >= self.log.last_index();
            let old_commit = self.commit_index;
            self.maybe_advance_commit_index(now_ms);
            self.recompute_lease(now_ms);
            self.resolve_pending_reads();
            if self.role != Role::Leader {
                return;
            }
            if trigger_timeout_now {
                self.out_messages.push(OutboundMessage {
                    to: from,
                    msg: RaftMessage::TimeoutNow {
                        term: self.current_term,
                        leader_id: self.cfg.node_id,
                    },
                });
            }
            if need_more {
                self.send_append_to(from, now_ms, false);
            } else if peer_needs_commit && self.commit_index == old_commit {
                self.send_append_to(from, now_ms, true);
            }
            if self.commit_index > old_commit {
                self.notify_commit_to_idle_peers(now_ms);
            }
        } else {
            let Some(prog) = self.progress.get_mut(&from) else {
                return;
            };
            if conflict_index > 0 && conflict_index <= prog.match_index {
                return;
            }
            let new_next = if conflict_term > 0 {
                if let Some(last_idx) = self.log.last_index_of_term(conflict_term) {
                    last_idx + 1
                } else {
                    conflict_index.max(1)
                }
            } else if conflict_index > 0 {
                conflict_index.max(1)
            } else {
                prog.next_index.saturating_sub(1).max(1)
            };
            prog.next_index = new_next.max(prog.match_index + 1);
            prog.inflight.clear();
            self.send_append_to(from, now_ms, false);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_install_snapshot_req(
        &mut self,
        term: Term,
        leader_id: NodeId,
        last_included_index: LogIndex,
        last_included_term: Term,
        data: Bytes,
        send_ms: u64,
        now_ms: u64,
    ) {
        if term < self.current_term {
            self.out_messages.push(OutboundMessage {
                to: leader_id,
                msg: RaftMessage::InstallSnapshotResp {
                    term: self.current_term,
                    from: self.cfg.node_id,
                    success: false,
                    match_index: 0,
                    echo_send_ms: send_ms,
                },
            });
            return;
        }
        if term > self.current_term || self.role != Role::Follower {
            self.become_follower(term, Some(leader_id), now_ms);
        } else {
            self.leader_id = Some(leader_id);
            self.reset_election_deadline(now_ms);
        }
        self.last_leader_contact_ms = now_ms;

        if last_included_index <= self.commit_index {
            let resp = OutboundMessage {
                to: leader_id,
                msg: RaftMessage::InstallSnapshotResp {
                    term: self.current_term,
                    from: self.cfg.node_id,
                    success: true,
                    match_index: self.commit_index.min(self.persisted_index),
                    echo_send_ms: send_ms,
                },
            };
            self.emit_or_defer_msg(resp);
            return;
        }

        let (snap_pids, snap_cc, app_data) = decode_snapshot_envelope_v2(&data);
        if last_included_term > self.committed_term {
            self.committed_term = last_included_term;
            self.committed_curp_in_term.clear();
            let stale = self.spec_pool.evict_older_than_term(self.committed_term);
            self.pending_curp_removes.extend(stale);
        }
        for pid in snap_pids {
            self.spec_pool.mark_committed(pid);
            if last_included_term == self.committed_term
                && !self.committed_curp_in_term.contains(&pid)
            {
                self.committed_curp_in_term.push(pid);
            }
            self.pending_curp_removes.push(pid);
        }
        if let Some(cc) = snap_cc {
            self.cluster_config = cc.clone();
            self.conf_applied_index = last_included_index;
            self.cfg.peers = self.cluster_config.all_peer_ids();
            self.dirty_cluster_config = Some((last_included_index, cc.clone()));
            self.out_conf_changed = Some(cc);
        }

        self.log
            .install_snapshot(last_included_index, last_included_term);
        self.commit_index = last_included_index;
        self.last_delivered_commit = last_included_index;
        self.follower_leader_commit = self.follower_leader_commit.max(last_included_index);
        // Persistence Safety Invariant: do NOT bump `self.persisted_index` here!
        // `take_ready()` records `persisted_log_index = self.log.last_index()` and
        // `on_persisted()` advances `self.persisted_index` ONLY after `batch.snapshot`
        // is durably synced to disk (prevents advertising an unpersisted snapshot index
        // if a subsequent heartbeat arrives right before an ENOSPC/crash!).
        self.pending_entries
            .retain(|e| e.index > last_included_index);
        self.latest_snapshot = Some((last_included_index, last_included_term, data.clone()));
        self.pending_snapshot_persist = Some((last_included_index, last_included_term, data));
        self.out_installed_snapshot = Some((last_included_index, last_included_term, app_data));

        self.pending_deferred_msgs.push(OutboundMessage {
            to: leader_id,
            msg: RaftMessage::InstallSnapshotResp {
                term: self.current_term,
                from: self.cfg.node_id,
                success: true,
                match_index: last_included_index,
                echo_send_ms: send_ms,
            },
        });
    }

    fn handle_install_snapshot_resp(
        &mut self,
        term: Term,
        from: NodeId,
        success: bool,
        match_index: LogIndex,
        echo_send_ms: u64,
        now_ms: u64,
    ) {
        if term > self.current_term {
            self.become_follower(term, None, now_ms);
            return;
        }
        if self.role != Role::Leader || term != self.current_term {
            return;
        }
        let mut trigger_timeout_now = false;
        if let Some(prog) = self.progress.get_mut(&from) {
            prog.snapshot_inflight = false;
            prog.last_active_ms = now_ms;
            if echo_send_ms > prog.last_ack_send_ms {
                prog.last_ack_send_ms = echo_send_ms;
            }
            if success && match_index > prog.match_index {
                prog.match_index = match_index;
                prog.next_index = match_index + 1;
                prog.inflight.clear();
            }
            if self.lead_transferee == Some(from) && prog.match_index >= self.log.last_index() {
                trigger_timeout_now = true;
            }
        }
        self.maybe_advance_commit_index(now_ms);
        self.recompute_lease(now_ms);
        if self.role != Role::Leader {
            return;
        }
        if trigger_timeout_now {
            self.out_messages.push(OutboundMessage {
                to: from,
                msg: RaftMessage::TimeoutNow {
                    term: self.current_term,
                    leader_id: self.cfg.node_id,
                },
            });
        }
        self.send_append_to(from, now_ms, false);
    }

    fn broadcast_append(&mut self, now_ms: u64, force_empty: bool) {
        let peers: Vec<NodeId> = self
            .cluster_config
            .all_peer_ids()
            .into_iter()
            .filter(|&p| p != self.cfg.node_id)
            .collect();
        for peer in peers {
            self.send_append_to(peer, now_ms, force_empty);
        }
    }

    fn notify_commit_to_idle_peers(&mut self, now_ms: u64) {
        let idle_peers: Vec<NodeId> = self
            .progress
            .iter()
            .filter_map(|(&id, p)| {
                if id != self.cfg.node_id
                    && p.inflight.is_empty()
                    && !p.snapshot_inflight
                    && p.last_sent_commit < self.commit_index
                {
                    Some(id)
                } else {
                    None
                }
            })
            .collect();
        for peer in idle_peers {
            self.send_append_to(peer, now_ms, true);
        }
    }

    fn send_append_to(&mut self, peer: NodeId, now_ms: u64, force_empty: bool) {
        if self.role != Role::Leader {
            return;
        }
        let read_round = self.current_read_round;
        let mut sent_any = false;

        loop {
            let Some(prog) = self.progress.get(&peer) else {
                return;
            };
            if prog.snapshot_inflight && !force_empty {
                return;
            }
            let next_idx = prog.next_index;
            let inflight_len = prog.inflight.len();

            if next_idx <= self.log.snapshot_index() {
                if let Some((snap_idx, snap_term, ref snap_data)) = self.latest_snapshot {
                    if let Some(p) = self.progress.get_mut(&peer) {
                        p.snapshot_inflight = true;
                    }
                    self.out_messages.push(OutboundMessage {
                        to: peer,
                        msg: RaftMessage::InstallSnapshotReq {
                            term: self.current_term,
                            leader_id: self.cfg.node_id,
                            last_included_index: snap_idx,
                            last_included_term: snap_term,
                            data: snap_data.clone(),
                            send_ms: now_ms,
                        },
                    });
                    return;
                }
            }

            if next_idx > self.log.last_index() || inflight_len >= self.cfg.max_inflight_msgs {
                break;
            }

            let prev_idx = next_idx - 1;
            let Some(prev_term) = self.log.term_at(prev_idx) else {
                break;
            };
            let entries = self.log.slice(next_idx, self.cfg.max_append_bytes);
            if entries.is_empty() {
                break;
            }
            let last_sent = entries[entries.len() - 1].index;
            if let Some(p) = self.progress.get_mut(&peer) {
                p.next_index = last_sent + 1;
                p.inflight.push_back(last_sent);
                p.last_sent_commit = self.commit_index;
            }
            self.out_messages.push(OutboundMessage {
                to: peer,
                msg: RaftMessage::AppendEntriesReq {
                    term: self.current_term,
                    leader_id: self.cfg.node_id,
                    prev_log_index: prev_idx,
                    prev_log_term: prev_term,
                    entries,
                    leader_commit: self.commit_index,
                    send_ms: now_ms,
                    read_round,
                },
            });
            sent_any = true;
        }

        if force_empty && !sent_any {
            let prev_idx = match self.progress.get(&peer) {
                Some(prog) => prog.next_index.saturating_sub(1).min(self.log.last_index()),
                None => return,
            };
            if let Some(prev_term) = self.log.term_at(prev_idx) {
                if let Some(p) = self.progress.get_mut(&peer) {
                    p.last_sent_commit = self.commit_index;
                }
                self.out_messages.push(OutboundMessage {
                    to: peer,
                    msg: RaftMessage::AppendEntriesReq {
                        term: self.current_term,
                        leader_id: self.cfg.node_id,
                        prev_log_index: prev_idx,
                        prev_log_term: prev_term,
                        entries: Vec::new(),
                        leader_commit: self.commit_index,
                        send_ms: now_ms,
                        read_round,
                    },
                });
            }
        }
    }

    fn maybe_advance_commit_index(&mut self, now_ms: u64) {
        loop {
            if self.role != Role::Leader {
                return;
            }
            let mut matches: Vec<LogIndex> = self
                .cluster_config
                .voters()
                .map(|id| self.progress.get(&id).map_or(0, |p| p.match_index))
                .collect();
            matches.sort_unstable_by(|a, b| b.cmp(a));
            let quorum_idx = self.voter_quorum().saturating_sub(1);
            let Some(&quorum_match) = matches.get(quorum_idx) else {
                return;
            };
            if quorum_match > self.commit_index
                && self.log.term_at(quorum_match) == Some(self.current_term)
            {
                let applied_conf = self.advance_commit_to(quorum_match, now_ms);
                if applied_conf && self.role == Role::Leader {
                    // Re-evaluate with updated voting set in case further entries are also committed!
                    continue;
                }
            }
            break;
        }
    }

    fn degrade_lease(&mut self, now_ms: u64, reset_all_peers: bool) {
        let was_degraded = now_ms < self.lease_degraded_until_ms;
        self.lease_valid_until_ms = 0;
        let cooldown = self
            .cfg
            .election_timeout_max_ms
            .saturating_mul(2)
            .max(1_000);
        self.lease_degraded_until_ms = now_ms.saturating_add(cooldown);
        if !was_degraded {
            self.lease_degradations_total = self.lease_degradations_total.saturating_add(1);
        }
        if reset_all_peers {
            let my_id = self.cfg.node_id;
            for (&id, p) in &mut self.progress {
                if id != my_id {
                    p.reset_clock_health();
                }
            }
        }
    }

    fn recompute_lease(&mut self, now_ms: u64) {
        if self.role != Role::Leader
            || !self.cfg.lease_read_enabled
            || self.term_lease_disabled
            || self.lead_transferee.is_some()
            || now_ms < self.lease_degraded_until_ms
        {
            self.lease_valid_until_ms = 0;
            return;
        }
        let my_id = self.cfg.node_id;
        let require_streak = if self.lease_degradations_total > 0 {
            3
        } else {
            1
        };
        let mut acks: Vec<u64> = self
            .cluster_config
            .voters()
            .map(|id| {
                if id == my_id {
                    self.progress.get(&id).map_or(0, |p| p.last_ack_send_ms)
                } else {
                    match self.progress.get(&id) {
                        Some(p)
                            if p.clock_calibrated
                                && p.clock_healthy
                                && p.clean_heartbeat_streak >= require_streak =>
                        {
                            p.last_ack_send_ms
                        }
                        _ => 0,
                    }
                }
            })
            .collect();
        acks.sort_unstable_by(|a, b| b.cmp(a));
        let quorum_idx = self.voter_quorum().saturating_sub(1);
        let Some(&q_send_ms) = acks.get(quorum_idx) else {
            return;
        };
        if q_send_ms > 0 {
            let until = q_send_ms + self.cfg.safe_lease_ms();
            if until > self.lease_valid_until_ms {
                self.lease_valid_until_ms = until;
            }
        }
    }

    fn resolve_pending_reads(&mut self) {
        if self.role != Role::Leader || self.pending_reads.is_empty() {
            return;
        }
        if self.commit_index < self.term_start_index || self.term_start_index == 0 {
            return;
        }
        let mut rounds: Vec<u64> = self
            .cluster_config
            .voters()
            .map(|id| {
                if id == self.cfg.node_id {
                    self.current_read_round
                } else {
                    self.progress.get(&id).map_or(0, |p| p.last_read_round)
                }
            })
            .collect();
        rounds.sort_unstable_by(|a, b| b.cmp(a));
        let quorum_idx = self.voter_quorum().saturating_sub(1);
        let Some(&confirmed_round) = rounds.get(quorum_idx) else {
            return;
        };
        while let Some(front) = self.pending_reads.front() {
            if front.required_round <= confirmed_round {
                if let Some(req) = self.pending_reads.pop_front() {
                    self.out_ready_reads.push((req.read_id, req.read_index));
                }
            } else {
                break;
            }
        }
    }

    fn check_quorum(&self, now_ms: u64) -> bool {
        let mut active = 0usize;
        for id in self.cluster_config.voters() {
            if id == self.cfg.node_id
                || self.progress.get(&id).is_some_and(|prog| {
                    now_ms.saturating_sub(prog.last_active_ms) <= self.cfg.election_timeout_max_ms
                })
            {
                active += 1;
            }
        }
        active >= self.voter_quorum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{decode_message, encode_message};
    use bytes::BytesMut;

    fn make_3node_cores() -> Vec<RaftCore> {
        let peers = vec![1, 2, 3];
        peers
            .iter()
            .map(|&id| {
                let mut cfg = RaftConfig::new(id, peers.clone());
                cfg.rng_seed = id * 101;
                RaftCore::new(cfg, 0, None, None, Vec::new(), Vec::new())
            })
            .collect()
    }

    fn deliver_all(nodes: &mut [RaftCore], now_ms: u64) -> Vec<(NodeId, Vec<LogEntry>)> {
        let mut committed = Vec::new();
        let mut queue: VecDeque<OutboundMessage> = VecDeque::new();
        for _ in 0..32 {
            let mut progressed = false;
            for n in nodes.iter_mut() {
                let ready = n.take_ready();
                if let Some(batch) = ready.persist {
                    n.on_persisted(batch.batch_id, now_ms);
                    progressed = true;
                }
                if !ready.committed_entries.is_empty() {
                    committed.push((n.node_id(), ready.committed_entries));
                    progressed = true;
                }
                for m in ready.messages {
                    // Roundtrip binary wire codec on every message!
                    let mut buf = BytesMut::new();
                    encode_message(&m.msg, &mut buf);
                    let dec = decode_message(buf.freeze()).expect("wire decode");
                    assert_eq!(m.msg, dec);
                    queue.push_back(OutboundMessage { to: m.to, msg: dec });
                    progressed = true;
                }
            }
            while let Some(om) = queue.pop_front() {
                if let Some(target) = nodes.iter_mut().find(|n| n.node_id() == om.to) {
                    target.step(om.msg, now_ms);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        committed
    }

    #[test]
    fn test_3node_election_pipelined_commit_and_lease_read() {
        let mut nodes = make_3node_cores();
        let mut now = 0u64;
        for _ in 0..40 {
            now += 25;
            for n in &mut nodes {
                n.tick(now);
            }
            deliver_all(&mut nodes, now);
            if nodes.iter().any(|n| n.is_leader()) {
                break;
            }
        }

        let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
        // Immediately after election (before 1 heartbeat interval calibrates peer clock rates),
        // linearizable reads safely fall back to Batched ReadIndex; after 1 healthy heartbeat
        // interval (~50ms), LeaseRead automatically activates!
        now += 60;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        assert!(nodes[leader_idx].has_valid_lease(now));

        // Linearizable LeaseRead succeeds in 0 RTT!
        let read_dec = nodes[leader_idx]
            .request_linearizable_read(now)
            .expect("read");
        assert!(matches!(
            read_dec,
            LinearizableReadDecision::LeaseImmediate { .. }
        ));

        // Propose pipelined batch
        let idxs = nodes[leader_idx]
            .propose_batch(
                vec![
                    (None, Bytes::from_static(b"cmd-1")),
                    (None, Bytes::from_static(b"cmd-2")),
                ],
                now,
            )
            .expect("propose");
        assert_eq!(idxs.len(), 2);

        deliver_all(&mut nodes, now + 5);
        let commit = nodes[leader_idx].commit_index();
        assert_eq!(commit, idxs[1]);
        for n in &nodes {
            assert_eq!(n.commit_index(), commit);
        }
    }

    #[test]
    fn test_curp_1rtt_fast_path_and_leader_crash_recovery() {
        let mut nodes = make_3node_cores();
        let mut now = 0u64;
        for _ in 0..40 {
            now += 25;
            for n in &mut nodes {
                n.tick(now);
            }
            deliver_all(&mut nodes, now);
            if nodes.iter().any(|n| n.is_leader()) {
                break;
            }
        }

        let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
        let witness_idx = (leader_idx + 1) % 3;

        let pid = ProposeId {
            client_id: 99,
            seq_num: 1,
        };
        let span = smallvec::smallvec![KeySpan::Single(Bytes::from_static(b"wan-key"))];

        // Client broadcasts CURP propose to leader + witness in parallel.
        let out_l =
            nodes[leader_idx].propose_curp(pid, Bytes::from_static(b"wan-val"), span.clone(), now);
        let out_w = nodes[witness_idx].propose_curp(pid, Bytes::from_static(b"wan-val"), span, now);
        assert!(matches!(out_l, CurpProposeOutcome::FastPending { .. }));
        assert!(matches!(out_w, CurpProposeOutcome::FastPending { .. }));

        // Persist BOTH leader and witness locally WITHOUT delivering leader's AppendEntries!
        // (Simulates 1-RTT FastAck complete, THEN leader immediately crashes before Raft sync!)
        let rl = nodes[leader_idx].take_ready();
        nodes[leader_idx].on_persisted(rl.persist.expect("l persist").batch_id, now);
        let rl2 = nodes[leader_idx].take_ready();
        assert_eq!(rl2.curp_fast_acks.len(), 1);
        assert!(rl2.curp_fast_acks[0].is_leader);

        let rw = nodes[witness_idx].take_ready();
        nodes[witness_idx].on_persisted(rw.persist.expect("w persist").batch_id, now);
        let rw2 = nodes[witness_idx].take_ready();
        assert_eq!(rw2.curp_fast_acks.len(), 1);
        assert!(!rw2.curp_fast_acks[0].is_leader);

        // Now KILL the old leader (partition it permanently) and let the two surviving
        // followers elect a new leader — MUST recover `pid` from witness's spec_pool!
        let mut survivors: Vec<RaftCore> = nodes
            .into_iter()
            .enumerate()
            .filter(|(i, _)| *i != leader_idx)
            .map(|(_, n)| n)
            .collect();

        let mut recovered = false;
        for _ in 0..80 {
            now += 25;
            for n in &mut survivors {
                n.tick(now);
            }
            for (_nid, ents) in deliver_all(&mut survivors, now) {
                if ents.iter().any(|e| e.propose_id == Some(pid)) {
                    recovered = true;
                }
            }
            if recovered {
                break;
            }
        }
        assert!(
            recovered,
            "CURP fast-path command MUST be recovered by new leader after old leader crash!"
        );
    }

    #[test]
    fn test_membership_replace_via_learner_snapshot_promote_and_move_leader() {
        let mut nodes = make_3node_cores();
        let mut now = 0u64;
        for _ in 0..40 {
            now += 25;
            for n in &mut nodes {
                n.tick(now);
            }
            deliver_all(&mut nodes, now);
            if nodes.iter().any(|n| n.is_leader()) {
                break;
            }
        }
        let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
        let leader_id = nodes[leader_idx].node_id();
        // Pick a non-leader follower to destroy.
        let victim_idx = (leader_idx + 1) % 3;
        let victim_id = nodes[victim_idx].node_id();

        // Commit some writes & take a snapshot so the replacement learner MUST sync via InstallSnapshot!
        let idxs = nodes[leader_idx]
            .propose_batch(
                vec![
                    (None, Bytes::from_static(b"k1=v1")),
                    (None, Bytes::from_static(b"k2=v2")),
                    (None, Bytes::from_static(b"k3=v3")),
                ],
                now,
            )
            .expect("propose");
        now += 10;
        deliver_all(&mut nodes, now);
        let snap_idx = idxs[2];
        assert!(nodes[leader_idx]
            .install_local_snapshot(snap_idx, Bytes::from_static(b"mvcc-snap-state"))
            .is_some());

        // 1. Permanently destroy victim node.
        nodes.remove(victim_idx);
        let leader_idx = nodes
            .iter()
            .position(|n| n.node_id() == leader_id)
            .expect("leader");

        // 2. Remove dead node via single-step ConfChange.
        let rem_idx = nodes[leader_idx]
            .propose_conf_change(ConfChange::RemoveNode { id: victim_id }, now)
            .expect("propose remove");
        // Single-step guard: proposing a second ConfChange before first commits must fail!
        assert!(matches!(
            nodes[leader_idx].propose_conf_change(
                ConfChange::AddNode {
                    id: 4,
                    name: "kvox-4".into(),
                    peer_urls: vec!["http://127.0.0.1:24104".into()],
                    client_urls: vec!["http://127.0.0.1:24204".into()],
                    is_learner: true,
                },
                now,
            ),
            Err(ConsensusError::ConfChangeInProgress)
        ));
        now += 10;
        deliver_all(&mut nodes, now);
        assert!(nodes[leader_idx].commit_index() >= rem_idx);
        assert!(!nodes[leader_idx].cluster_config().contains(victim_id));
        assert_eq!(nodes[leader_idx].cluster_config().voter_count(), 2);

        // 3. Add node 4 as Learner while node 4 is NOT yet started!
        let add_idx = nodes[leader_idx]
            .propose_conf_change(
                ConfChange::AddNode {
                    id: 4,
                    name: "kvox-4".into(),
                    peer_urls: vec!["http://127.0.0.1:24104".into()],
                    client_urls: vec!["http://127.0.0.1:24204".into()],
                    is_learner: true,
                },
                now,
            )
            .expect("propose add learner");
        now += 10;
        deliver_all(&mut nodes, now);
        assert!(nodes[leader_idx].commit_index() >= add_idx);
        assert!(nodes[leader_idx].cluster_config().is_learner(4));

        // Promoting learner 4 BEFORE it has synced MUST fail with LearnerNotReady!
        assert!(matches!(
            nodes[leader_idx].propose_conf_change(ConfChange::PromoteLearner { id: 4 }, now),
            Err(ConsensusError::LearnerNotReady { id: 4, .. })
        ));

        // 4. Start brand-new empty node 4 as a joining learner -> receives InstallSnapshot!
        let mut cfg4 = RaftConfig::new(4, vec![1, 2, 4]);
        cfg4.start_as_learner = true;
        cfg4.rng_seed = 404;
        let node4 = RaftCore::new(cfg4, now, None, None, Vec::new(), Vec::new());
        assert!(node4.is_learner());
        nodes.push(node4);

        for _ in 0..10 {
            now += 50;
            for n in &mut nodes {
                n.tick(now);
            }
            deliver_all(&mut nodes, now);
        }
        let n4 = nodes.iter().find(|n| n.node_id() == 4).expect("node 4");
        assert!(
            n4.commit_index() >= add_idx,
            "learner 4 must catch up via snapshot + log"
        );
        assert!(
            n4.is_learner(),
            "node 4 should adopt learner status from cluster"
        );

        // 5. Promote learner 4 -> voter!
        let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
        let prom_idx = nodes[leader_idx]
            .propose_conf_change(ConfChange::PromoteLearner { id: 4 }, now)
            .expect("promote learner 4");
        now += 10;
        deliver_all(&mut nodes, now);
        assert!(nodes[leader_idx].commit_index() >= prom_idx);
        for n in &nodes {
            assert_eq!(n.cluster_config().voter_count(), 3);
            assert!(n.cluster_config().is_voter(4));
        }

        // 6. Smooth MoveLeader -> transfer leadership directly to newly promoted node 4!
        let old_leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
        let old_term = nodes[old_leader_idx].term();
        nodes[old_leader_idx]
            .transfer_leadership(4, now)
            .expect("transfer leadership to 4");
        // Safety check: old leader MUST immediately revoke LeaseRead!
        assert!(!nodes[old_leader_idx].has_valid_lease(now));

        for _ in 0..10 {
            now += 15;
            for n in &mut nodes {
                n.tick(now);
            }
            deliver_all(&mut nodes, now);
            if nodes.iter().any(|n| n.node_id() == 4 && n.is_leader()) {
                break;
            }
        }
        let new_leader = nodes.iter().find(|n| n.node_id() == 4).expect("node 4");
        assert!(
            new_leader.is_leader(),
            "node 4 must become leader after MoveLeader"
        );
        assert!(new_leader.term() > old_term);

        // 7. New leader 4 removes ITSELF cleanly and steps down; remaining voters elect a leader!
        let n4_idx = nodes.iter().position(|n| n.node_id() == 4).expect("n4");
        // Ensure term no-op committed first.
        now += 20;
        deliver_all(&mut nodes, now);
        nodes[n4_idx]
            .propose_conf_change(ConfChange::RemoveNode { id: 4 }, now)
            .expect("leader self-remove");
        now += 20;
        deliver_all(&mut nodes, now);
        assert!(
            !nodes[n4_idx].is_leader(),
            "self-removed leader must step down"
        );
        for _ in 0..40 {
            now += 25;
            for n in &mut nodes {
                n.tick(now);
            }
            deliver_all(&mut nodes, now);
            if nodes.iter().any(|n| n.node_id() != 4 && n.is_leader()) {
                break;
            }
        }
        assert!(
            nodes.iter().any(|n| n.node_id() != 4 && n.is_leader()),
            "remaining voters must elect a new leader after old leader self-removal"
        );
    }

    #[test]
    fn test_adaptive_lease_read_degrades_on_clock_drift_and_recovers() {
        let mut nodes = make_3node_cores();
        let mut clocks = [0u64; 3];
        // Elect a leader under healthy synchronized clocks.
        for _ in 0..40 {
            for c in &mut clocks {
                *c += 25;
            }
            for (i, n) in nodes.iter_mut().enumerate() {
                n.tick(clocks[i]);
            }
            deliver_all_skewed(&mut nodes, &clocks);
            if nodes.iter().any(|n| n.is_leader()) {
                break;
            }
        }
        let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");

        // Advance 2 healthy heartbeat intervals -> LeaseRead calibrates & activates.
        for _ in 0..3 {
            for c in &mut clocks {
                *c += 55;
            }
            for (i, n) in nodes.iter_mut().enumerate() {
                n.tick(clocks[i]);
            }
            deliver_all_skewed(&mut nodes, &clocks);
        }
        assert!(nodes[leader_idx].has_valid_lease(clocks[leader_idx]));
        assert_eq!(nodes[leader_idx].lease_degradations_total(), 0);

        // Now inject severe +40% clock drift on followers (1.4x speed vs leader 1.0x)!
        for _ in 0..4 {
            for (i, c) in clocks.iter_mut().enumerate() {
                *c += if i == leader_idx { 50 } else { 70 };
            }
            for (i, n) in nodes.iter_mut().enumerate() {
                n.tick(clocks[i]);
            }
            deliver_all_skewed(&mut nodes, &clocks);
        }
        assert!(
            nodes[leader_idx].lease_degradations_total() >= 1,
            "expected adaptive clock drift detector to trigger degradation"
        );
        assert!(
            !nodes[leader_idx].has_valid_lease(clocks[leader_idx]),
            "LeaseRead MUST be disabled during active >5% clock drift"
        );
        // Reads seamlessly degrade to Batched ReadIndex (0 errors!).
        let dec = nodes[leader_idx]
            .request_linearizable_read(clocks[leader_idx])
            .expect("read must succeed via ReadIndex");
        assert!(matches!(
            dec,
            LinearizableReadDecision::ReadIndexPending { .. }
        ));

        // Stabilize clocks back to 1.0x and advance past cooldown + clean streak -> auto-recover!
        for _ in 0..35 {
            for c in &mut clocks {
                *c += 50;
            }
            for (i, n) in nodes.iter_mut().enumerate() {
                n.tick(clocks[i]);
            }
            deliver_all_skewed(&mut nodes, &clocks);
        }
        assert!(
            nodes[leader_idx].has_valid_lease(clocks[leader_idx]),
            "LeaseRead should smoothly auto-recover after clocks stabilize"
        );
    }

    fn deliver_all_skewed(nodes: &mut [RaftCore], clocks: &[u64]) {
        let mut queue: VecDeque<OutboundMessage> = VecDeque::new();
        for _ in 0..32 {
            let mut progressed = false;
            for (i, n) in nodes.iter_mut().enumerate() {
                let ready = n.take_ready();
                if let Some(batch) = ready.persist {
                    n.on_persisted(batch.batch_id, clocks[i]);
                    progressed = true;
                }
                for m in ready.messages {
                    queue.push_back(m);
                    progressed = true;
                }
            }
            while let Some(om) = queue.pop_front() {
                if let Some(idx) = nodes.iter().position(|n| n.node_id() == om.to) {
                    nodes[idx].step(om.msg, clocks[idx]);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
    }

    #[test]
    fn test_raft_log_byte_tracking_eviction_and_wal_pread_hydration() {
        struct MockWalReader(FxHashMap<LogIndex, Bytes>);
        impl LogPayloadReader for MockWalReader {
            fn read_entry_data(&self, index: LogIndex) -> Option<Bytes> {
                self.0.get(&index).cloned()
            }
        }

        let mut log = RaftLog::default();
        let mut map = FxHashMap::default();
        for idx in 1..=20u64 {
            let payload = Bytes::from(vec![idx as u8; 4096]);
            map.insert(idx, payload.clone());
            log.append(LogEntry {
                index: idx,
                term: 1,
                entry_type: EntryType::Normal,
                propose_id: None,
                data: payload,
            });
        }
        assert!(log.total_bytes() >= 20 * 4096);
        assert_eq!(log.in_memory_bytes(), log.total_bytes());

        log.set_payload_reader(Arc::new(MockWalReader(map)));
        let freed = log.evict_persisted_payloads(15, 24 * 1024);
        assert!(freed >= 10 * 4096);
        assert!(log.in_memory_bytes() <= 32 * 1024);
        assert!(log.total_bytes() >= 20 * 4096);

        // Transparent hydration on `entry_at` and `slice` for evicted indices!
        let e3 = log.entry_at(3).expect("hydrated entry 3");
        assert_eq!(e3.data, Bytes::from(vec![3u8; 4096]));
        let sl = log.slice(1, 100 * 1024);
        assert_eq!(sl.len(), 20);
        assert_eq!(sl[0].data, Bytes::from(vec![1u8; 4096]));
        assert_eq!(sl[19].data, Bytes::from(vec![20u8; 4096]));
    }

    #[test]
    fn test_peer_handshake_negotiation_and_stream_chunk_wire_roundtrip() {
        use crate::wire::{
            negotiate_handshake, PeerHandshake, PEER_FEAT_ALL, PEER_FEAT_STREAM_SNAPSHOT,
        };

        let h1 = PeerHandshake::current(1, 0x1234);
        let enc = h1.encode();
        let dec = PeerHandshake::decode(&enc).expect("decode handshake");
        assert_eq!(h1, dec);

        let h2 = PeerHandshake::current(2, 0x1234);
        let caps = negotiate_handshake(h1, h2).expect("negotiate");
        assert_eq!(caps.version, 2);
        assert_eq!(caps.features, PEER_FEAT_ALL);
        assert!(caps.supports_stream_snapshot());

        // Cluster ID mismatch must fail!
        let h_bad = PeerHandshake::current(3, 0x9999);
        assert!(negotiate_handshake(h1, h_bad).is_err());

        // Chunked InstallSnapshot wire roundtrip.
        let req = RaftMessage::InstallSnapshotChunkReq {
            term: 7,
            leader_id: 1,
            snapshot_id: 42,
            last_included_index: 999,
            last_included_term: 6,
            offset: 131_072,
            data: Bytes::from_static(b"chunk-payload"),
            done: false,
            send_ms: 12345,
        };
        let mut buf = BytesMut::new();
        encode_message(&req, &mut buf);
        assert_eq!(decode_message(buf.freeze()).expect("dec req"), req);

        let resp = RaftMessage::InstallSnapshotChunkResp {
            term: 7,
            from: 2,
            snapshot_id: 42,
            accepted: true,
            next_offset: 131_085,
            done: false,
            match_index: 0,
            echo_send_ms: 12345,
        };
        let mut buf2 = BytesMut::new();
        encode_message(&resp, &mut buf2);
        assert_eq!(decode_message(buf2.freeze()).expect("dec resp"), resp);
        assert_ne!(PEER_FEAT_STREAM_SNAPSHOT, 0);
    }

    #[test]
    fn test_best_transfer_target_prefers_healthiest_up_to_date_voter() {
        let mut nodes = make_3node_cores();
        let mut now = 0u64;
        for _ in 0..40 {
            now += 25;
            for n in &mut nodes {
                n.tick(now);
            }
            deliver_all(&mut nodes, now);
            if nodes.iter().any(|n| n.is_leader()) {
                break;
            }
        }
        let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
        let target = nodes[leader_idx]
            .best_transfer_target(now)
            .expect("must pick a healthy voter follower");
        assert_ne!(target, nodes[leader_idx].node_id());
    }
}
