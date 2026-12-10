use std::collections::VecDeque;

use bytes::Bytes;
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::curp::SpecPool;
use crate::log::RaftLog;
use crate::types::{
    decode_snapshot_envelope, encode_snapshot_envelope, ConsensusError, CurpFastAck,
    CurpProposeOutcome, HardState, KeySpan, LinearizableReadDecision, LogEntry, LogIndex, NodeId,
    OutboundMessage, PersistBatch, ProposeId, RaftConfig, RaftMessage, Ready, Role, SpecEntry,
    Term,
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
    pre_votes_granted: FxHashSet<NodeId>,
    votes_granted: FxHashSet<NodeId>,
    recovered_spec_entries: Vec<SpecEntry>,

    // Leader replication state
    progress: FxHashMap<NodeId, PeerProgress>,
    lease_valid_until_ms: u64,
    next_read_id: u64,
    current_read_round: u64,
    pending_reads: VecDeque<PendingRead>,

    // CURP speculative pool
    spec_pool: SpecPool,

    // Staging buffers for Ready
    next_batch_id: u64,
    dirty_hard_state: bool,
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
        if let Some((_, _, ref snap_blob)) = snapshot {
            let (snap_pids, _) = decode_snapshot_envelope(snap_blob);
            for pid in snap_pids {
                spec_pool.mark_committed(pid);
                committed_curp_in_term.push(pid);
            }
        }
        for s in recovered_curp {
            if s.term >= snap_term && !spec_pool.is_committed(&s.id) {
                spec_pool.insert(s);
            }
        }

        let mut core = Self {
            cfg,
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
            pre_votes_granted: FxHashSet::default(),
            votes_granted: FxHashSet::default(),
            recovered_spec_entries: Vec::new(),
            progress: FxHashMap::default(),
            lease_valid_until_ms: 0,
            next_read_id: 1,
            current_read_round: 0,
            pending_reads: VecDeque::new(),
            spec_pool,
            next_batch_id: 1,
            dirty_hard_state: false,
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
        };

        // Single-node cluster can elect itself cleanly on first tick.
        if core.cfg.peers.len() == 1 {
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
    pub fn has_valid_lease(&self, now_ms: u64) -> bool {
        self.role == Role::Leader
            && self.cfg.lease_read_enabled
            && self.commit_index >= self.term_start_index
            && self.term_start_index > 0
            && (self.cfg.peers.len() == 1 || now_ms < self.lease_valid_until_ms)
    }

    #[inline]
    pub fn spec_pool_len(&self) -> usize {
        self.spec_pool.len()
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

    pub fn log_entry_at(&self, index: LogIndex) -> Option<&LogEntry> {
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

    /// Advances timers (elections, heartbeats, CheckQuorum).
    pub fn tick(&mut self, now_ms: u64) {
        match self.role {
            Role::Leader => {
                if self.cfg.peers.len() > 1 && now_ms >= self.next_check_quorum_ms {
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
                if now_ms >= self.election_deadline_ms {
                    if self.cfg.peers.len() == 1 {
                        self.start_election(now_ms);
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
        let mut indices = Vec::with_capacity(payloads.len());
        for (propose_id, data) in payloads {
            let idx = self.log.last_index() + 1;
            let entry = LogEntry {
                index: idx,
                term: self.current_term,
                propose_id,
                data,
            };
            self.log.append(entry.clone());
            self.pending_entries.push(entry);
            indices.push(idx);
        }
        // Immediately pipeline AppendEntries to followers IN PARALLEL with local WAL sync!
        self.broadcast_append(now_ms, false);
        Ok(indices)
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

        let is_leader = self.role == Role::Leader;
        let has_conflict = self.spec_pool.conflicts_with(&spans, Some(id));

        if has_conflict {
            let log_index = if is_leader {
                // Still submit to Raft slow path so client can WaitSynced!
                let idx = self.log.last_index() + 1;
                let entry = LogEntry {
                    index: idx,
                    term: self.current_term,
                    propose_id: Some(id),
                    data,
                };
                self.log.append(entry.clone());
                self.pending_entries.push(entry);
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
                propose_id: Some(id),
                data,
            };
            self.log.append(entry.clone());
            self.pending_entries.push(entry);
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
        if self.has_valid_lease(now_ms) {
            return Ok(LinearizableReadDecision::LeaseImmediate {
                read_index: self.commit_index,
            });
        }

        // Batched ReadIndex fallback: coalesce concurrent reads into a single quorum round.
        let read_id = self.next_read_id;
        self.next_read_id += 1;

        let need_new_round = self
            .pending_reads
            .back()
            .is_none_or(|r| r.read_index < self.commit_index);
        if need_new_round {
            self.current_read_round += 1;
            self.broadcast_append(now_ms, true);
        }
        let required_round = self.current_read_round;
        self.pending_reads.push_back(PendingRead {
            read_id,
            read_index: self.commit_index,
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
            } => self.handle_request_vote_req(
                term,
                candidate_id,
                last_log_index,
                last_log_term,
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
            } => self.handle_append_entries_resp(
                term,
                from,
                success,
                match_index,
                conflict_term,
                conflict_index,
                echo_send_ms,
                echo_read_round,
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
            self.maybe_advance_commit_index();
            self.recompute_lease();
            self.resolve_pending_reads();
            if self.commit_index > old_commit {
                self.notify_commit_to_idle_peers(now_ms);
            }
        } else {
            self.advance_follower_commit();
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

    /// Records a newly created local MVCC snapshot so the Raft log prefix can be compacted
    /// and lagging followers can be caught up via `InstallSnapshotReq`.
    /// Returns the consensus-enveloped snapshot bytes to persist to disk.
    pub fn install_local_snapshot(
        &mut self,
        last_index: LogIndex,
        app_data: Bytes,
    ) -> Option<Bytes> {
        if last_index <= self.log.snapshot_index() || last_index > self.commit_index {
            return None;
        }
        let last_term = self.log.term_at(last_index)?;
        // Collect all CURP ProposeIds committed in `last_term` up through `last_index`.
        let mut curp_ids = self.committed_curp_in_term.clone();
        for idx in self.log.first_index()..=last_index {
            if let Some(e) = self.log.entry_at(idx) {
                if e.term == last_term {
                    if let Some(pid) = e.propose_id {
                        if !curp_ids.contains(&pid) {
                            curp_ids.push(pid);
                        }
                    }
                }
            }
        }
        let enveloped = encode_snapshot_envelope(&curp_ids, &app_data);
        self.log.compact_to(last_index);
        self.latest_snapshot = Some((last_index, last_term, enveloped.clone()));
        Some(enveloped)
    }

    /// Extracts all pending persistence batches, outbound messages, committed entries,
    /// ready ReadIndex handles, and CURP fast acks.
    pub fn take_ready(&mut self) -> Ready {
        let mut persist = None;
        let has_persist = self.dirty_hard_state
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
        }
        self.role = Role::Follower;
        self.leader_id = leader_id;
        self.lease_valid_until_ms = 0;
        self.term_start_index = 0;
        self.pre_votes_granted.clear();
        self.votes_granted.clear();
        self.recovered_spec_entries.clear();
        self.pending_reads.clear();
        self.reset_election_deadline(now_ms);
    }

    fn start_pre_vote(&mut self, now_ms: u64) {
        self.role = Role::PreCandidate;
        self.leader_id = None;
        self.pre_votes_granted.clear();
        self.pre_votes_granted.insert(self.cfg.node_id);
        self.reset_election_deadline(now_ms);

        let next_term = self.current_term + 1;
        let last_log_index = self.log.last_index();
        let last_log_term = self.log.last_term();

        for &peer in &self.cfg.peers {
            if peer == self.cfg.node_id {
                continue;
            }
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

    fn start_election(&mut self, now_ms: u64) {
        self.role = Role::Candidate;
        self.current_term += 1;
        self.voted_for = Some(self.cfg.node_id);
        self.dirty_hard_state = true;
        self.leader_id = None;
        self.votes_granted.clear();
        self.votes_granted.insert(self.cfg.node_id);
        self.recovered_spec_entries = self.spec_pool.snapshot();
        self.reset_election_deadline(now_ms);

        if self.votes_granted.len() >= self.cfg.quorum() {
            self.become_leader(now_ms);
            return;
        }

        let term = self.current_term;
        let last_log_index = self.log.last_index();
        let last_log_term = self.log.last_term();
        for &peer in &self.cfg.peers {
            if peer == self.cfg.node_id {
                continue;
            }
            // Defer RequestVoteReq until HardState (term + self-vote) is durable!
            self.pending_deferred_msgs.push(OutboundMessage {
                to: peer,
                msg: RaftMessage::RequestVoteReq {
                    term,
                    candidate_id: self.cfg.node_id,
                    last_log_index,
                    last_log_term,
                },
            });
        }
    }

    fn become_leader(&mut self, now_ms: u64) {
        self.role = Role::Leader;
        self.leader_id = Some(self.cfg.node_id);
        self.lease_valid_until_ms = 0;
        self.next_heartbeat_ms = now_ms + self.cfg.heartbeat_interval_ms;
        self.next_check_quorum_ms = now_ms + self.cfg.election_timeout_min_ms;

        // Recover any uncommitted CURP fast-path commands collected from vote quorum.
        // Deduplicate by ProposeId (highest term wins) and exclude already-logged/committed IDs.
        let mut logged_ids: FxHashSet<ProposeId> = FxHashSet::default();
        for idx in self.log.first_index()..=self.log.last_index() {
            if let Some(e) = self.log.entry_at(idx) {
                if let Some(pid) = e.propose_id {
                    logged_ids.insert(pid);
                }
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
                    propose_id: Some(s.id),
                    data: s.data,
                };
                self.log.append(entry.clone());
                self.pending_entries.push(entry);
            }
        }

        let next_idx = self.log.last_index() + 1;
        self.progress.clear();
        for &peer in &self.cfg.peers {
            let is_self = peer == self.cfg.node_id;
            self.progress.insert(
                peer,
                PeerProgress {
                    match_index: if is_self { self.persisted_index } else { 0 },
                    next_index: if is_self { next_idx } else { first_idx },
                    inflight: VecDeque::new(),
                    last_sent_commit: 0,
                    last_ack_send_ms: if is_self { now_ms } else { 0 },
                    last_read_round: 0,
                    last_active_ms: now_ms,
                    snapshot_inflight: false,
                },
            );
        }

        self.broadcast_append(now_ms, true);
    }

    fn handle_pre_vote_req(
        &mut self,
        term: Term,
        candidate_id: NodeId,
        last_log_index: LogIndex,
        last_log_term: Term,
        now_ms: u64,
    ) {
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
        if vote_granted {
            self.pre_votes_granted.insert(from);
            if self.pre_votes_granted.len() >= self.cfg.quorum() {
                self.start_election(now_ms);
            }
        }
    }

    fn handle_request_vote_req(
        &mut self,
        term: Term,
        candidate_id: NodeId,
        last_log_index: LogIndex,
        last_log_term: Term,
        now_ms: u64,
    ) {
        // LeaseRead & disruptive-server safety guard: ignore RequestVote while a valid
        // leader has contacted us within election_timeout_min_ms.
        if self.within_leader_lease(now_ms) && self.leader_id != Some(candidate_id) {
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
        if vote_granted {
            self.votes_granted.insert(from);
            self.recovered_spec_entries.extend(spec_pool);
            if self.votes_granted.len() >= self.cfg.quorum() {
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
                self.out_messages.push(OutboundMessage {
                    to: leader_id,
                    msg: RaftMessage::AppendEntriesResp {
                        term: self.current_term,
                        from: self.cfg.node_id,
                        success: true,
                        match_index: self.log.last_index(),
                        conflict_term: 0,
                        conflict_index: 0,
                        echo_send_ms: send_ms,
                        echo_read_round: read_round,
                    },
                });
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
            },
        };

        if needs_defer {
            self.pending_deferred_msgs.push(resp);
        } else {
            self.advance_follower_commit();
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

    fn advance_follower_commit(&mut self) {
        let target = self
            .follower_leader_commit
            .min(self.persisted_index)
            .min(self.log.last_index());
        if target > self.commit_index {
            self.commit_index = target;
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
        now_ms: u64,
    ) {
        if term > self.current_term {
            self.become_follower(term, None, now_ms);
            return;
        }
        if self.role != Role::Leader || term != self.current_term {
            return;
        }

        let Some(prog) = self.progress.get_mut(&from) else {
            return;
        };
        prog.last_active_ms = now_ms;
        if echo_send_ms > prog.last_ack_send_ms {
            prog.last_ack_send_ms = echo_send_ms;
        }
        if echo_read_round > prog.last_read_round {
            prog.last_read_round = echo_read_round;
        }

        if success {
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
            let old_commit = self.commit_index;
            self.maybe_advance_commit_index();
            self.recompute_lease();
            self.resolve_pending_reads();
            if need_more {
                self.send_append_to(from, now_ms, false);
            } else if peer_needs_commit && self.commit_index == old_commit {
                self.send_append_to(from, now_ms, true);
            }
            if self.commit_index > old_commit {
                self.notify_commit_to_idle_peers(now_ms);
            }
        } else {
            // Fast log backtrack (Raft §5.3) with out-of-order rejection protection.
            if conflict_index > 0 && conflict_index <= prog.match_index {
                // Stale pipelined rejection behind already-confirmed match_index; ignore.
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
            self.out_messages.push(OutboundMessage {
                to: leader_id,
                msg: RaftMessage::InstallSnapshotResp {
                    term: self.current_term,
                    from: self.cfg.node_id,
                    success: true,
                    match_index: self.commit_index,
                    echo_send_ms: send_ms,
                },
            });
            return;
        }

        let (snap_pids, app_data) = decode_snapshot_envelope(&data);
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

        self.log
            .install_snapshot(last_included_index, last_included_term);
        self.commit_index = last_included_index;
        self.last_delivered_commit = last_included_index;
        self.follower_leader_commit = self.follower_leader_commit.max(last_included_index);
        self.persisted_index = self.persisted_index.max(last_included_index);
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
        }
        self.maybe_advance_commit_index();
        self.recompute_lease();
        self.send_append_to(from, now_ms, false);
    }

    fn broadcast_append(&mut self, now_ms: u64, force_empty: bool) {
        let peers: Vec<NodeId> = self
            .cfg
            .peers
            .iter()
            .copied()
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

    fn maybe_advance_commit_index(&mut self) {
        if self.role != Role::Leader {
            return;
        }
        let mut matches: Vec<LogIndex> = self.progress.values().map(|p| p.match_index).collect();
        matches.sort_unstable_by(|a, b| b.cmp(a));
        let quorum_idx = self.cfg.quorum() - 1;
        let Some(&quorum_match) = matches.get(quorum_idx) else {
            return;
        };
        if quorum_match > self.commit_index
            && self.log.term_at(quorum_match) == Some(self.current_term)
        {
            self.commit_index = quorum_match;
        }
    }

    fn recompute_lease(&mut self) {
        if self.role != Role::Leader || !self.cfg.lease_read_enabled {
            self.lease_valid_until_ms = 0;
            return;
        }
        let mut acks: Vec<u64> = self.progress.values().map(|p| p.last_ack_send_ms).collect();
        acks.sort_unstable_by(|a, b| b.cmp(a));
        let quorum_idx = self.cfg.quorum() - 1;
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
            .progress
            .iter()
            .map(|(&id, p)| {
                if id == self.cfg.node_id {
                    self.current_read_round
                } else {
                    p.last_read_round
                }
            })
            .collect();
        rounds.sort_unstable_by(|a, b| b.cmp(a));
        let quorum_idx = self.cfg.quorum() - 1;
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
        for (&id, prog) in &self.progress {
            if id == self.cfg.node_id
                || now_ms.saturating_sub(prog.last_active_ms) <= self.cfg.election_timeout_max_ms
            {
                active += 1;
            }
        }
        active >= self.cfg.quorum()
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
}
