use std::collections::VecDeque;
use std::sync::Arc;

use bytes::Bytes;
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::curp::{curp_recovery_threshold, SpecPool};
use crate::log::RaftLog;
use crate::traits::LogPayloadReader;
use crate::types::{
    decode_snapshot_envelope_v3, encode_snapshot_envelope_v3, ChunkInstallAction, ClusterConfig,
    ConfChange, ConsensusError, CurpFastAck, CurpProposeOutcome, EntryType, HardState, KeySpan,
    LinearizableReadDecision, LogEntry, LogIndex, NodeId, OutboundMessage, PersistBatch, ProposeId,
    RaftConfig, RaftMessage, Ready, Role, SnapshotEnvelopeMeta, SpecEntry, Term,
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
    snapshot_sent_ms: u64,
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
            snapshot_sent_ms: 0,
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
struct PendingRemoteRead {
    from: NodeId,
    req_id: u64,
    read_index: LogIndex,
    required_round: u64,
}

#[derive(Debug)]
struct PendingFollowerRead {
    req_id: u64,
    term: Term,
    sent_ms: u64,
}

#[derive(Debug)]
struct PendingPersistEntry {
    batch_id: u64,
    log_epoch: u64,
    persisted_log_index: LogIndex,
    persisted_hard_state: Option<HardState>,
    persisted_curp_ids: Vec<ProposeId>,
    deferred_messages: Vec<OutboundMessage>,
    deferred_curp_acks: Vec<CurpFastAck>,
}

/// Pure sans-IO deterministic Pipelined Raft + LeaseRead + CURP consensus core.
pub struct RaftCore {
    cfg: RaftConfig,
    cluster_config: ClusterConfig,
    conf_applied_index: LogIndex,
    /// Ordered history of `(log_index, ClusterConfig)` transitions so snapshots taken at
    /// `applied_index` capture the exact `ClusterConfig` at `applied_index` (not an ahead
    /// `commit_index` conf change that hasn't been applied yet).
    conf_history: VecDeque<(LogIndex, ClusterConfig)>,
    pending_conf_index: LogIndex,

    role: Role,
    current_term: Term,
    voted_for: Option<NodeId>,
    leader_id: Option<NodeId>,

    log: RaftLog,
    commit_index: LogIndex,
    committed_term: Term,
    committed_curp_set: FxHashSet<ProposeId>,
    committed_curp_order: VecDeque<ProposeId>,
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
    recovered_spec_entries: Vec<(NodeId, SpecEntry)>,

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
    /// Staged ReadIndex requests (Leader local + Follower `ReadIndexReq`) waiting for the
    /// active quorum heartbeat round to complete so ALL 3 nodes coalesce into O(1) heartbeats
    /// per RTT while strictly upholding Raft §6.4 (never reusing an already-broadcast round!).
    staged_local_reads: Vec<u64>,
    staged_remote_reads: Vec<(NodeId, u64)>,
    staged_read_ms: u64,
    pending_reads: VecDeque<PendingRead>,
    pending_remote_reads: VecDeque<PendingRemoteRead>,
    pending_follower_reads: VecDeque<PendingFollowerRead>,

    // CURP speculative pool
    spec_pool: SpecPool,
    /// CURP witness ProposeIds known to be durably persisted in local WAL.
    persisted_curp_specs: FxHashSet<ProposeId>,
    /// Uncommitted CURP ProposeIds already appended to this Leader's Raft log (prevents
    /// client retries from appending duplicate entries & double-executing commands).
    in_log_curp: FxHashMap<ProposeId, LogIndex>,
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
    /// Explicit durably persisted HardState (updated ONLY on `on_persisted()`).
    persisted_term: Term,
    persisted_voted_for: Option<NodeId>,
    /// Latest HardState already submitted into a `PersistBatch` (prevents duplicate WAL writes
    /// while `persisted_term`/`persisted_voted_for` still gate outbound RPC safety).
    submitted_term: Term,
    submitted_voted_for: Option<NodeId>,
    /// Monotonic epoch incremented on every log truncation / snapshot log replacement so
    /// stale inflight persistence completions can never mark newly truncated entries durable.
    log_epoch: u64,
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
    out_failed_reads: Vec<u64>,
    out_curp_fast_acks: Vec<CurpFastAck>,
    out_conf_changed: Option<ClusterConfig>,
    out_attr_announces: Vec<(NodeId, String, Vec<String>)>,
    out_alarm_reports: Vec<(NodeId, bool, u8)>,
    out_forwarded_proposes: Vec<(NodeId, u64, Bytes, u64)>,
    out_forwarded_responses: Vec<(NodeId, u64, Term, u8, Bytes)>,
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

        let mut spec_pool = SpecPool::new();
        let mut persisted_curp_specs = FxHashSet::default();
        let mut committed_curp_set = FxHashSet::default();
        let mut committed_curp_order = VecDeque::new();
        let mut snap_cluster: Option<(LogIndex, ClusterConfig)> = None;
        let mut snap_hard_state: Option<HardState> = None;
        if let Some((_, _, ref snap_blob)) = snapshot {
            let (meta, _) = decode_snapshot_envelope_v3(snap_blob);
            for pid in meta.committed_curp {
                spec_pool.mark_committed(pid);
                if committed_curp_set.insert(pid) {
                    committed_curp_order.push_back(pid);
                    while committed_curp_order.len() > 65_536 {
                        if let Some(old) = committed_curp_order.pop_front() {
                            committed_curp_set.remove(&old);
                        }
                    }
                }
            }
            if let Some(cc) = meta.cluster_config {
                snap_cluster = Some((snap_idx, cc));
            }
            snap_hard_state = meta.hard_state;
        }
        for s in recovered_curp {
            if s.term >= snap_term && !spec_pool.is_committed(&s.id) {
                persisted_curp_specs.insert(s.id);
                spec_pool.insert(s);
            }
        }

        // Merge durable HardState from WAL and snapshot envelope (higher term wins; on tie,
        // prefer non-None vote, with WAL authoritative over older snapshot).
        let durable_hs = match (hard_state, snap_hard_state) {
            (Some(w), Some(s)) => {
                if w.term > s.term {
                    w
                } else if s.term > w.term {
                    s
                } else if w.voted_for.is_some() {
                    w
                } else {
                    s
                }
            }
            (Some(w), None) => w,
            (None, Some(s)) => s,
            (None, None) => HardState::default(),
        };
        let min_term = snap_term.max(log.last_term());
        let (init_term, init_voted_for) = if min_term > durable_hs.term {
            (min_term, None)
        } else {
            (durable_hs.term, durable_hs.voted_for)
        };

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

        let mut conf_history = VecDeque::new();
        conf_history.push_back((conf_applied_index, cluster_config.clone()));

        let mut core = Self {
            cfg,
            cluster_config,
            conf_applied_index,
            conf_history,
            pending_conf_index: 0,
            role: Role::Follower,
            current_term: init_term,
            voted_for: init_voted_for,
            leader_id: None,
            log,
            commit_index: snap_idx,
            committed_term: snap_term,
            committed_curp_set,
            committed_curp_order,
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
            staged_local_reads: Vec::new(),
            staged_remote_reads: Vec::new(),
            staged_read_ms: 0,
            pending_reads: VecDeque::new(),
            pending_remote_reads: VecDeque::new(),
            pending_follower_reads: VecDeque::new(),
            spec_pool,
            persisted_curp_specs,
            in_log_curp: FxHashMap::default(),
            last_non_curp_index: persisted_index,
            max_curp_log_index: 0,
            next_batch_id: 1,
            persisted_term: durable_hs.term,
            persisted_voted_for: durable_hs.voted_for,
            submitted_term: durable_hs.term,
            submitted_voted_for: durable_hs.voted_for,
            log_epoch: 0,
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
            out_failed_reads: Vec::new(),
            out_curp_fast_acks: Vec::new(),
            out_conf_changed: None,
            out_attr_announces: Vec::new(),
            out_alarm_reports: Vec::new(),
            out_forwarded_proposes: Vec::new(),
            out_forwarded_responses: Vec::new(),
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
    pub fn hard_state(&self) -> HardState {
        HardState {
            term: self.current_term,
            voted_for: self.voted_for,
        }
    }

    #[inline]
    pub fn is_hard_state_persisted(&self) -> bool {
        self.persisted_term == self.current_term && self.persisted_voted_for == self.voted_for
    }

    #[inline]
    fn hard_state_needs_submit(&self) -> bool {
        self.submitted_term != self.current_term || self.submitted_voted_for != self.voted_for
    }

    #[inline]
    pub fn is_leader_term_ready(&self) -> bool {
        self.role == Role::Leader
            && self.term_start_index > 0
            && self.commit_index >= self.term_start_index
    }

    /// Returns the exact committed `ClusterConfig` effective at `index` (used so snapshots
    /// captured at `applied_index` never embed a future `ConfChange` that is only committed at
    /// a higher index).
    pub fn cluster_config_at(&self, index: LogIndex) -> ClusterConfig {
        for (cidx, cc) in self.conf_history.iter().rev() {
            if *cidx <= index {
                return cc.clone();
            }
        }
        self.conf_history
            .front()
            .map(|(_, cc)| cc.clone())
            .unwrap_or_else(|| self.cluster_config.clone())
    }

    fn prune_conf_history_to(&mut self, keep_index: LogIndex) {
        while self.conf_history.len() >= 2 {
            if self.conf_history[1].0 <= keep_index {
                self.conf_history.pop_front();
            } else {
                break;
            }
        }
    }

    /// Queues an authenticated peer-transport `AlarmReport` to the current leader when this
    /// node is a follower. Returns `true` if queued, or `false` if no known leader or already leader.
    pub fn queue_alarm_report(&mut self, activate: bool, alarm: u8) -> bool {
        if self.role == Role::Leader {
            return false;
        }
        let Some(lid) = self.leader_id else {
            return false;
        };
        if lid == self.cfg.node_id {
            return false;
        }
        self.out_messages.push(OutboundMessage {
            to: lid,
            msg: RaftMessage::AlarmReport {
                from: self.cfg.node_id,
                activate,
                alarm,
            },
        });
        true
    }

    /// Queues an outbound consensus message (e.g. `InstallSnapshotChunkResp`) ensuring it is
    /// never transmitted onto the network before the current `HardState` is durably fsynced.
    pub fn enqueue_outbound_requiring_hard_state(&mut self, msg: OutboundMessage) {
        self.emit_if_hard_state_persisted(msg);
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

    #[inline]
    pub fn has_inflight_curp(&self, id: &ProposeId) -> bool {
        self.spec_pool.contains(id) || self.in_log_curp.contains_key(id)
    }

    fn record_committed_curp_in_term(&mut self, pid: ProposeId) {
        if self.committed_curp_set.insert(pid) {
            self.committed_curp_order.push_back(pid);
            while self.committed_curp_order.len() > 65_536 {
                if let Some(old) = self.committed_curp_order.pop_front() {
                    self.committed_curp_set.remove(&old);
                }
            }
        }
    }

    fn clear_committed_curp_in_term(&mut self) {
        self.committed_curp_set.clear();
        self.committed_curp_order.clear();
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
        self.committed_curp_order.iter().copied().collect()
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

    /// Returns `true` when new entries or outbound messages are staged for immediate `take_ready()`.
    #[inline]
    pub fn has_ready_work_hint_for_proposals(&self) -> bool {
        !self.pending_entries.is_empty() || !self.out_messages.is_empty()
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
                        // Retry TimeoutNow once all appended entries are committed and replicated
                        // to the transferee (guards against packet drop without aborting in-flight
                        // leader writes before they commit and reply!).
                        if self.transferee_ready_for_timeout_now(target) {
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
                if self.cluster_config.voter_count() <= 1 {
                    self.last_leader_contact_ms = self.last_leader_contact_ms.max(now_ms);
                } else if now_ms >= self.next_check_quorum_ms {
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
                // Fail stale follower ReadIndex requests promptly if leader is unreachable
                // or a packet was dropped, so callers fall back cleanly.
                while let Some(front) = self.pending_follower_reads.front() {
                    if front.term != self.current_term
                        || now_ms.saturating_sub(front.sent_ms) >= self.cfg.election_timeout_min_ms
                    {
                        if let Some(r) = self.pending_follower_reads.pop_front() {
                            self.out_failed_reads.push(r.req_id);
                        }
                    } else {
                        break;
                    }
                }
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

    /// Counts currently active voting members (including `self`) that have communicated with this
    /// leader within the election timeout window (used by `--strict-reconfig-check`).
    pub fn confirmed_active_voter_count(&self, now_ms: u64) -> usize {
        self.cluster_config
            .voters()
            .filter(|&id| self.is_voter_confirmed_active(id, now_ms))
            .count()
    }

    fn is_voter_confirmed_active(&self, id: NodeId, now_ms: u64) -> bool {
        if id == self.cfg.node_id {
            return self.cluster_config.is_voter(id);
        }
        self.progress.get(&id).is_some_and(|p| {
            p.last_ack_send_ms > 0
                && now_ms.saturating_sub(p.last_active_ms) <= self.cfg.election_timeout_max_ms
        })
    }

    /// Validates whether removing `id` satisfies `--strict-reconfig-check` (called both inside
    /// `propose_conf_change` and BEFORE transferring leadership on `RemoveNode(leader)`).
    pub fn check_strict_reconfig_remove(
        &self,
        id: NodeId,
        now_ms: u64,
    ) -> Result<(), ConsensusError> {
        if !self.cfg.strict_reconfig_check || !self.cluster_config.is_voter(id) {
            return Ok(());
        }
        let voters = self.cluster_config.voter_count();
        if voters <= 1 {
            return Err(ConsensusError::CannotRemoveLastVoter);
        }
        // Removing a downed peer never reduces the active quorum.
        if id != self.cfg.node_id && !self.is_voter_confirmed_active(id, now_ms) {
            return Ok(());
        }
        let active = self.confirmed_active_voter_count(now_ms);
        let new_quorum = (voters - 1) / 2 + 1;
        if active.saturating_sub(1) < new_quorum {
            return Err(ConsensusError::UnhealthyCluster);
        }
        Ok(())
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
                if *is_learner {
                    if self.cluster_config.learner_count()
                        >= self.cluster_config.voter_count().max(1)
                    {
                        return Err(ConsensusError::TooManyLearners);
                    }
                } else if self.cfg.strict_reconfig_check {
                    let voters = self.cluster_config.voter_count();
                    if voters > 1 {
                        let active = self.confirmed_active_voter_count(now_ms);
                        let new_voters = voters + 1;
                        let new_quorum = new_voters / 2 + 1;
                        if active < new_quorum {
                            return Err(ConsensusError::UnhealthyCluster);
                        }
                    }
                }
            }
            ConfChange::RemoveNode { id } => {
                if !self.cluster_config.contains(*id) {
                    return Err(ConsensusError::MemberNotFound(*id));
                }
                if self.cluster_config.is_voter(*id) && self.cluster_config.voter_count() <= 1 {
                    return Err(ConsensusError::CannotRemoveLastVoter);
                }
                self.check_strict_reconfig_remove(*id, now_ms)?;
            }
            ConfChange::PromoteLearner { id } => {
                self.check_learner_ready(*id)?;
                if self.cfg.strict_reconfig_check {
                    let voters = self.cluster_config.voter_count();
                    if voters > 1 {
                        let active = self.confirmed_active_voter_count(now_ms);
                        let new_voters = voters + 1;
                        let new_quorum = new_voters / 2 + 1;
                        if active < new_quorum {
                            return Err(ConsensusError::UnhealthyCluster);
                        }
                    }
                }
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

        if self.transferee_ready_for_timeout_now(target_id) {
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

    /// Returns `true` only when every already-appended entry on the Leader is both
    /// quorum-committed (`commit_index >= last_index`) AND replicated to `target`.
    /// Waiting for `commit_index >= last_index` ensures in-flight writes finish
    /// committing & replying before `TimeoutNow` triggers step-down (zero-error MoveLeader).
    #[inline]
    fn transferee_ready_for_timeout_now(&self, target: NodeId) -> bool {
        let last = self.log.last_index();
        self.commit_index >= last
            && self
                .progress
                .get(&target)
                .is_some_and(|p| p.match_index >= last)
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

        // Idempotency invariant on Leader: if this `ProposeId` is ALREADY in the uncommitted
        // Raft log, NEVER append a duplicate entry! Re-emit FastAck (once persisted) if it
        // was accepted conflict-free, or return Conflict(existing_idx) for WaitSynced.
        if is_leader {
            if let Some(&existing_idx) = self.in_log_curp.get(&id) {
                if self.spec_pool.contains(&id) {
                    let ack = CurpFastAck {
                        id,
                        term: self.current_term,
                        is_leader: true,
                        log_index: Some(existing_idx),
                    };
                    if self.is_hard_state_persisted()
                        && self.persisted_index >= existing_idx
                        && self.persisted_curp_specs.contains(&id)
                    {
                        self.out_curp_fast_acks.push(ack);
                    } else {
                        self.pending_deferred_curp_acks.push(ack);
                    }
                    return CurpProposeOutcome::FastPending {
                        term: self.current_term,
                        is_leader: true,
                        log_index: Some(existing_idx),
                    };
                }
                return CurpProposeOutcome::Conflict {
                    term: self.current_term,
                    is_leader: true,
                    log_index: Some(existing_idx),
                };
            }
        }

        // Leader must commit its `term_start_index` (including any recovered CURP commands)
        // before granting 1-RTT fast-path speculative results; fall back to Raft slow path until ready.
        let leader_not_ready = is_leader && !self.is_leader_term_ready();
        let has_conflict = leader_not_ready || self.spec_pool.conflicts_with(&spans, Some(id));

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
                self.in_log_curp.insert(id, idx);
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
            self.in_log_curp.insert(id, idx);
            self.max_curp_log_index = self.max_curp_log_index.max(idx);
            if !already_in_pool {
                self.pending_curp_inserts.push(spec);
            }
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
            let ack = CurpFastAck {
                id,
                term: self.current_term,
                is_leader: false,
                log_index: None,
            };
            if self.is_hard_state_persisted() && self.persisted_curp_specs.contains(&id) {
                self.out_curp_fast_acks.push(ack);
            } else {
                self.pending_deferred_curp_acks.push(ack);
            }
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

        // Batched ReadIndex fallback (Raft §6.4): stage into the UNBROADCAST next-generation
        // queue. Never reuse a round whose heartbeat was already sent (which could have been
        // acked before a new leader took over and committed newer writes!). Once any active
        // round resolves (or immediately in `take_ready()` if idle), ALL staged Leader +
        // Follower reads seal together into ONE fresh quorum heartbeat round.
        let read_id = self.next_read_id;
        self.next_read_id += 1;
        self.staged_local_reads.push(read_id);
        self.staged_read_ms = now_ms;
        Ok(LinearizableReadDecision::ReadIndexPending { read_id })
    }

    /// Raft §6.4 Follower-local linearizable `ReadIndex` barrier: sends a lightweight
    /// `ReadIndexReq` to the known Leader to obtain a quorum-confirmed `read_index`.
    ///
    /// Strictly voting Followers only (Learners return `NotSupportedForLearner`). The caller
    /// MUST wait until local `applied_index >= read_index` before serving from local MVCC!
    pub fn request_follower_read_index(&mut self, now_ms: u64) -> Result<u64, ConsensusError> {
        if !self.cluster_config.is_voter(self.cfg.node_id) {
            return Err(ConsensusError::NotSupportedForLearner);
        }
        if self.role != Role::Follower {
            return Err(ConsensusError::NotLeader {
                leader_id: self.leader_id,
            });
        }
        let Some(leader) = self.leader_id else {
            return Err(ConsensusError::NotLeader { leader_id: None });
        };
        if leader == self.cfg.node_id {
            return Err(ConsensusError::NotLeader {
                leader_id: Some(leader),
            });
        }
        let req_id = self.next_read_id;
        self.next_read_id += 1;
        self.pending_follower_reads.push_back(PendingFollowerRead {
            req_id,
            term: self.current_term,
            sent_ms: now_ms,
        });
        self.out_messages.push(OutboundMessage {
            to: leader,
            msg: RaftMessage::ReadIndexReq {
                term: self.current_term,
                from: self.cfg.node_id,
                req_id,
            },
        });
        Ok(req_id)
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
                        self.emit_if_hard_state_persisted(OutboundMessage {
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
                        self.emit_if_hard_state_persisted(OutboundMessage {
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
            RaftMessage::AlarmReport {
                from,
                activate,
                alarm,
            } => {
                if self.role == Role::Leader && self.cluster_config.contains(from) {
                    self.out_alarm_reports.push((from, activate, alarm));
                }
            }
            RaftMessage::ReadIndexReq { term, from, req_id } => {
                self.handle_read_index_req(term, from, req_id, now_ms);
            }
            RaftMessage::ReadIndexResp {
                term,
                from,
                req_id,
                ok,
                read_index,
            } => {
                self.handle_read_index_resp(term, from, req_id, ok, read_index, now_ms);
            }
            RaftMessage::ForwardProposeReq {
                from,
                req_id,
                data,
                auth_rev,
            } => {
                if self.cluster_config.is_voter(from) {
                    self.out_forwarded_proposes
                        .push((from, req_id, data, auth_rev));
                }
            }
            RaftMessage::ForwardProposeResp {
                from,
                req_id,
                term,
                status,
                payload,
            } => {
                if self.cluster_config.contains(from) {
                    self.out_forwarded_responses
                        .push((from, req_id, term, status, payload));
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
                if let Some(hs) = done.persisted_hard_state {
                    self.persisted_term = hs.term;
                    self.persisted_voted_for = hs.voted_for;
                }
                for pid in done.persisted_curp_ids {
                    if self.spec_pool.contains(&pid) {
                        self.persisted_curp_specs.insert(pid);
                    }
                }
                // `done.persisted_log_index` was clamped at every log truncation/snapshot
                // replacement (tracked by `log_epoch`), so stale batches can NEVER mark
                // newly truncated/appended unpersisted entries as durable!
                let safe_idx = if done.log_epoch <= self.log_epoch {
                    done.persisted_log_index.min(self.log.last_index())
                } else {
                    0
                };
                if safe_idx > self.persisted_index {
                    self.persisted_index = safe_idx;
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
                if let Some(target) = self.lead_transferee {
                    if self.transferee_ready_for_timeout_now(target) {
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
        self.prune_conf_history_to(last_index);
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
    /// in O(N) time using a hash set (eliminating O(N^2) Vec::contains during snapshots).
    pub fn collect_curp_ids_for_snapshot(
        &self,
        last_index: LogIndex,
        last_term: Term,
    ) -> Vec<ProposeId> {
        let mut seen: FxHashSet<ProposeId> = if last_term == self.committed_term {
            self.committed_curp_set.clone()
        } else {
            FxHashSet::default()
        };
        let end = last_index.min(self.log.last_index());
        for idx in self.log.first_index()..=end {
            if let Some((eterm, _etype, Some(pid))) = self.log.entry_meta_at(idx) {
                if eterm == last_term {
                    seen.insert(pid);
                }
            }
        }
        seen.into_iter().collect()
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
                self.clear_committed_curp_in_term();
                let stale = self.spec_pool.evict_older_than_term(self.committed_term);
                for pid in &stale {
                    self.persisted_curp_specs.remove(pid);
                }
                self.pending_curp_removes.extend(stale);
            }
            for pid in snap_pids {
                self.spec_pool.mark_committed(pid);
                self.persisted_curp_specs.remove(&pid);
                self.in_log_curp.remove(&pid);
                if last_included_term == self.committed_term {
                    self.record_committed_curp_in_term(pid);
                }
                self.pending_curp_removes.push(pid);
            }
            if let Some(cc) = snap_cc {
                self.cluster_config = cc.clone();
                self.conf_applied_index = last_included_index;
                self.conf_history.clear();
                self.conf_history
                    .push_back((last_included_index, cc.clone()));
                self.cfg.peers = self.cluster_config.all_peer_ids();
                self.dirty_cluster_config = Some((last_included_index, cc.clone()));
                self.out_conf_changed = Some(cc);
            }
            if self.log.term_at(last_included_index) != Some(last_included_term) {
                self.log_epoch = self.log_epoch.saturating_add(1);
                for p in &mut self.inflight_persists {
                    p.persisted_log_index = 0;
                }
            }
            self.log
                .install_snapshot(last_included_index, last_included_term);
            self.commit_index = last_included_index;
            self.last_delivered_commit = last_included_index;
            self.follower_leader_commit = self.follower_leader_commit.max(last_included_index);
            self.persisted_index = self.persisted_index.max(last_included_index);
            self.pending_entries
                .retain(|e| e.index > last_included_index);
            self.last_non_curp_index = self.last_non_curp_index.max(last_included_index);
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
        if !self.is_hard_state_persisted() || self.dirty_cluster_config.is_some() {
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
        let meta = SnapshotEnvelopeMeta {
            committed_curp: curp_ids,
            cluster_config: Some(self.cluster_config_at(last_index)),
            hard_state: Some(self.hard_state()),
            cluster_id: None,
        };
        let enveloped = encode_snapshot_envelope_v3(&meta, &app_data);
        self.log.compact_to(last_index);
        self.prune_conf_history_to(last_index);
        self.latest_snapshot = Some((last_index, last_term, enveloped.clone()));
        Some(enveloped)
    }

    /// Returns `true` while a Leader quorum ReadIndex heartbeat round is currently in flight.
    #[inline]
    pub fn has_inflight_read_round(&self) -> bool {
        !self.pending_reads.is_empty() || !self.pending_remote_reads.is_empty()
    }

    /// Drains ready/failed ReadIndex handles early so `RaftDriver` can resolve completed
    /// local batches and stage the next Leader `ReadIndexHub` batch BEFORE `take_ready()`
    /// broadcasts the single coalesced Leader + Follower heartbeat round.
    pub fn drain_ready_reads(&mut self) -> (Vec<(u64, LogIndex)>, Vec<u64>) {
        (
            std::mem::take(&mut self.out_ready_reads),
            std::mem::take(&mut self.out_failed_reads),
        )
    }

    /// Extracts all pending persistence batches, outbound messages, committed entries,
    /// ready ReadIndex handles, CURP fast acks, and applied cluster config changes.
    pub fn take_ready(&mut self) -> Ready {
        // Launch a coalesced ReadIndex quorum heartbeat round if idle (at most ONE active
        // round at a time across Leader + all Followers -> O(1) heartbeats per RTT while
        // strictly never reusing an already-broadcast round per Raft §6.4!).
        if !self.staged_local_reads.is_empty() || !self.staged_remote_reads.is_empty() {
            let ms = self.staged_read_ms.max(self.last_tick_ms);
            self.maybe_launch_staged_read_round(ms);
        }

        let mut persist = None;
        let need_hard_state = self.hard_state_needs_submit();
        // `pending_curp_removes` tombstones piggyback onto any real WAL persist batch (entries,
        // HardState, CURP inserts, snapshot, conf change) and only force a standalone flush if
        // >= 1024 tombstones accumulate — eliminating redundant 3rd F_FULLFSYNCs per CURP wave
        // while `become_leader` + snapshots remain 100% crash-recovery idempotent.
        let has_persist = need_hard_state
            || self.dirty_cluster_config.is_some()
            || self.pending_truncate_to.is_some()
            || !self.pending_entries.is_empty()
            || !self.pending_curp_inserts.is_empty()
            || self.pending_curp_removes.len() >= 1024
            || self.pending_snapshot_persist.is_some();

        if has_persist {
            let batch_id = self.next_batch_id;
            self.next_batch_id += 1;
            let hard_state = if need_hard_state {
                self.submitted_term = self.current_term;
                self.submitted_voted_for = self.voted_for;
                Some(HardState {
                    term: self.current_term,
                    voted_for: self.voted_for,
                })
            } else {
                None
            };
            let persisted_curp_ids: Vec<ProposeId> =
                self.pending_curp_inserts.iter().map(|s| s.id).collect();
            let batch = PersistBatch {
                batch_id,
                hard_state,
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
                log_epoch: self.log_epoch,
                persisted_log_index,
                persisted_hard_state: hard_state,
                persisted_curp_ids,
                deferred_messages: std::mem::take(&mut self.pending_deferred_msgs),
                deferred_curp_acks: std::mem::take(&mut self.pending_deferred_curp_acks),
            });
            persist = Some(batch);
        } else if let Some(last_inflight) = self.inflight_persists.back_mut() {
            // An earlier PersistBatch is still in flight (e.g. persisting HardState or a CURP
            // witness for a retried request): attach deferred messages/acks behind it so they
            // are NEVER released before WAL fsync completes!
            last_inflight
                .deferred_messages
                .append(&mut self.pending_deferred_msgs);
            last_inflight
                .deferred_curp_acks
                .append(&mut self.pending_deferred_curp_acks);
        } else {
            // Everything is already durable -> release immediately.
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
                    self.clear_committed_curp_in_term();
                    let stale = self.spec_pool.evict_older_than_term(self.committed_term);
                    for pid in &stale {
                        self.persisted_curp_specs.remove(pid);
                    }
                    self.pending_curp_removes.extend(stale);
                }
                if let Some(pid) = e.propose_id {
                    self.spec_pool.mark_committed(pid);
                    self.persisted_curp_specs.remove(&pid);
                    self.in_log_curp.remove(&pid);
                    if e.term == self.committed_term {
                        self.record_committed_curp_in_term(pid);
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
            failed_reads: std::mem::take(&mut self.out_failed_reads),
            curp_fast_acks: std::mem::take(&mut self.out_curp_fast_acks),
            conf_changed: self.out_conf_changed.take(),
            attr_announces: std::mem::take(&mut self.out_attr_announces),
            alarm_reports: std::mem::take(&mut self.out_alarm_reports),
            forwarded_proposes: std::mem::take(&mut self.out_forwarded_proposes),
            forwarded_responses: std::mem::take(&mut self.out_forwarded_responses),
        }
    }
}

mod handlers;

#[cfg(test)]
mod tests;
