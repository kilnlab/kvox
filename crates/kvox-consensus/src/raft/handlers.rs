use super::*;

impl RaftCore {
    // ---- Internal state transitions ----

    pub(super) fn random_timeout(cfg: &RaftConfig, rng: &mut SmallRng) -> u64 {
        let min = cfg.election_timeout_min_ms;
        let max = cfg.election_timeout_max_ms.max(min + 1);
        rng.gen_range(min..max)
    }

    pub(super) fn reset_election_deadline(&mut self, now_ms: u64) {
        let timeout = Self::random_timeout(&self.cfg, &mut self.rng);
        self.election_deadline_ms = now_ms + timeout;
    }

    pub(super) fn within_leader_lease(&self, now_ms: u64) -> bool {
        self.leader_id.is_some()
            && self.last_leader_contact_ms > 0
            && now_ms < self.last_leader_contact_ms + self.cfg.election_timeout_min_ms
    }

    pub(super) fn fail_pending_reads_on_transition(&mut self) {
        while let Some(r) = self.pending_reads.pop_front() {
            self.out_failed_reads.push(r.read_id);
        }
        for read_id in self.staged_local_reads.drain(..) {
            self.out_failed_reads.push(read_id);
        }
        while let Some(rr) = self.pending_remote_reads.pop_front() {
            self.out_messages.push(OutboundMessage {
                to: rr.from,
                msg: RaftMessage::ReadIndexResp {
                    term: self.current_term,
                    from: self.cfg.node_id,
                    req_id: rr.req_id,
                    ok: false,
                    read_index: 0,
                },
            });
        }
        for (from, req_id) in self.staged_remote_reads.drain(..) {
            self.out_messages.push(OutboundMessage {
                to: from,
                msg: RaftMessage::ReadIndexResp {
                    term: self.current_term,
                    from: self.cfg.node_id,
                    req_id,
                    ok: false,
                    read_index: 0,
                },
            });
        }
        while let Some(fr) = self.pending_follower_reads.pop_front() {
            self.out_failed_reads.push(fr.req_id);
        }
    }

    pub(super) fn become_follower(&mut self, term: Term, leader_id: Option<NodeId>, now_ms: u64) {
        let term_changed = term > self.current_term;
        let role_or_leader_changed =
            term_changed || self.role != Role::Follower || self.leader_id != leader_id;
        if term_changed {
            self.current_term = term;
            self.voted_for = None;
            self.term_lease_disabled = false;
        }
        self.role = Role::Follower;
        self.leader_id = leader_id;
        self.lease_valid_until_ms = 0;
        self.lead_transferee = None;
        self.term_start_index = 0;
        self.max_curp_log_index = 0;
        self.in_log_curp.clear();
        self.pre_votes_granted.clear();
        self.votes_granted.clear();
        self.recovered_spec_entries.clear();
        if role_or_leader_changed {
            self.fail_pending_reads_on_transition();
        }
        self.reset_election_deadline(now_ms);
    }

    pub(super) fn start_pre_vote(&mut self, now_ms: u64) {
        if !self.cluster_config.is_voter(self.cfg.node_id) {
            return;
        }
        self.fail_pending_reads_on_transition();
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

    pub(super) fn start_election_inner(&mut self, now_ms: u64, is_leader_transfer: bool) {
        if !self.cluster_config.is_voter(self.cfg.node_id) {
            return;
        }
        self.fail_pending_reads_on_transition();
        self.role = Role::Candidate;
        self.current_term += 1;
        self.voted_for = Some(self.cfg.node_id);
        self.term_lease_disabled = false;
        self.lead_transferee = None;
        self.leader_id = None;
        self.max_curp_log_index = 0;
        self.votes_granted.clear();
        self.votes_granted.insert(self.cfg.node_id);
        let my_id = self.cfg.node_id;
        self.recovered_spec_entries = self
            .spec_pool
            .snapshot()
            .into_iter()
            .map(|s| (my_id, s))
            .collect();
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

    pub(super) fn become_leader(&mut self, now_ms: u64) {
        self.fail_pending_reads_on_transition();
        self.role = Role::Leader;
        self.leader_id = Some(self.cfg.node_id);
        self.last_leader_contact_ms = self.last_leader_contact_ms.max(now_ms);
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

        // Recover ONLY uncommitted CURP fast-path commands that achieved the strict
        // CURP superquorum recovery threshold (`>= curp_recovery_threshold(N)` distinct voters
        // in the election quorum). Because `2 * threshold > Q_R`, NO two conflicting commands
        // can both pass this filter — every recovered command is guaranteed mutually disjoint!
        self.in_log_curp.clear();
        let mut logged_ids: FxHashSet<ProposeId> = FxHashSet::default();
        for idx in self.log.first_index()..=self.log.last_index() {
            if let Some((_, _, Some(pid))) = self.log.entry_meta_at(idx) {
                logged_ids.insert(pid);
                if idx > self.commit_index {
                    self.in_log_curp.insert(pid, idx);
                }
            }
        }
        let recovery_threshold = curp_recovery_threshold(self.cluster_config.voter_count());
        let mut by_id: FxHashMap<ProposeId, (SpecEntry, FxHashSet<NodeId>)> = FxHashMap::default();
        for (voter_id, s) in self.recovered_spec_entries.drain(..) {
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
                .and_modify(|(cur, voters)| {
                    if s.term > cur.term {
                        *cur = s.clone();
                    }
                    voters.insert(voter_id);
                })
                .or_insert_with(|| {
                    let mut voters = FxHashSet::default();
                    voters.insert(voter_id);
                    (s, voters)
                });
        }
        let mut to_recover: Vec<SpecEntry> = by_id
            .into_values()
            .filter(|(_spec, voters)| voters.len() >= recovery_threshold)
            .map(|(spec, _)| spec)
            .collect();
        to_recover.sort_by_key(|s| s.id);

        let first_idx = self.log.last_index() + 1;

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
                let pid = s.id;
                let entry = LogEntry {
                    index: idx,
                    term: self.current_term,
                    entry_type: EntryType::Normal,
                    propose_id: Some(pid),
                    data: s.data,
                };
                self.log.append(entry.clone());
                self.pending_entries.push(entry);
                self.in_log_curp.insert(pid, idx);
            }
        }
        // Safety Invariant: `term_start_index` MUST be the LAST index of the recovery batch
        // (not the first!) so no ReadIndex/LeaseRead or new CURP fast-path executes before
        // ALL recovered fast-committed commands commit and apply!
        let batch_end_idx = self.log.last_index();
        self.term_start_index = batch_end_idx;
        self.last_non_curp_index = batch_end_idx;
        self.max_curp_log_index = batch_end_idx;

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

    pub(super) fn handle_timeout_now(&mut self, term: Term, leader_id: NodeId, now_ms: u64) {
        if term < self.current_term || !self.cluster_config.is_voter(self.cfg.node_id) {
            return;
        }
        if term > self.current_term {
            self.become_follower(term, Some(leader_id), now_ms);
        }
        self.start_election_inner(now_ms, true);
    }

    pub(super) fn handle_pre_vote_req(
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

    pub(super) fn handle_pre_vote_resp(
        &mut self,
        term: Term,
        from: NodeId,
        vote_granted: bool,
        now_ms: u64,
    ) {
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

    pub(super) fn handle_request_vote_req(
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
            self.emit_if_hard_state_persisted(OutboundMessage {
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
            self.voted_for = Some(candidate_id);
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
            self.emit_if_hard_state_persisted(resp);
        } else {
            self.emit_if_hard_state_persisted(OutboundMessage {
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

    pub(super) fn handle_request_vote_resp(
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
        if vote_granted && self.cluster_config.is_voter(from) && self.votes_granted.insert(from) {
            self.recovered_spec_entries
                .extend(spec_pool.into_iter().map(|s| (from, s)));
            if self.votes_granted.len() >= self.voter_quorum() {
                self.become_leader(now_ms);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_append_entries_req(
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
            self.emit_if_hard_state_persisted(OutboundMessage {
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

        // Defensive validation against malformed / non-contiguous / index-0 AppendEntries frames.
        for (i, entry) in entries.iter().enumerate() {
            let expected_idx = prev_log_index.checked_add((i as u64).saturating_add(1));
            if entry.index == 0 || entry.term == 0 || expected_idx != Some(entry.index) {
                let resp = OutboundMessage {
                    to: leader_id,
                    msg: RaftMessage::AppendEntriesResp {
                        term: self.current_term,
                        from: self.cfg.node_id,
                        success: false,
                        match_index: 0,
                        conflict_term: 0,
                        conflict_index: self.log.last_index() + 1,
                        echo_send_ms: send_ms,
                        echo_read_round: read_round,
                        peer_clock_ms: now_ms,
                    },
                };
                self.emit_or_defer_msg(resp);
                return;
            }
        }

        // Handle pipelined AppendEntries whose prev_log_index falls behind our snapshot.
        let snap_idx = self.log.snapshot_index();
        let (eff_prev_idx, eff_prev_term, slice_start) = if prev_log_index < snap_idx {
            let skip_u64 = snap_idx - prev_log_index;
            if skip_u64 > entries.len() as u64 {
                // Entire batch is already inside our committed snapshot.
                // Safety Invariant: NEVER advertise `self.log.last_index()` here because
                // entries after `snap_idx` may be uncommitted stale entries from a prior term!
                // Report ONLY `snap_idx.min(self.persisted_index)`.
                let resp = OutboundMessage {
                    to: leader_id,
                    msg: RaftMessage::AppendEntriesResp {
                        term: self.current_term,
                        from: self.cfg.node_id,
                        success: true,
                        match_index: snap_idx.min(self.persisted_index),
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
            (snap_idx, self.log.snapshot_term(), skip_u64 as usize)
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
                    let keep = entry.index.saturating_sub(1);
                    self.log.truncate_after(keep);
                    self.log_epoch = self.log_epoch.saturating_add(1);
                    for p in &mut self.inflight_persists {
                        p.persisted_log_index = p.persisted_log_index.min(keep);
                    }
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
        let needs_defer = mutated_log || !self.is_hard_state_persisted();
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

    pub(super) fn emit_if_hard_state_persisted(&mut self, msg: OutboundMessage) {
        if self.is_hard_state_persisted() {
            self.out_messages.push(msg);
        } else {
            self.pending_deferred_msgs.push(msg);
        }
    }

    pub(super) fn emit_or_defer_msg(&mut self, msg: OutboundMessage) {
        if !self.is_hard_state_persisted() || !self.pending_entries.is_empty() {
            self.pending_deferred_msgs.push(msg);
        } else {
            self.out_messages.push(msg);
        }
    }

    pub(super) fn advance_follower_commit(&mut self, now_ms: u64) {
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
    pub(super) fn advance_commit_to(&mut self, target_commit: LogIndex, now_ms: u64) -> bool {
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

    pub(super) fn apply_committed_conf_change(
        &mut self,
        idx: LogIndex,
        cc: ConfChange,
        now_ms: u64,
    ) {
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
        self.conf_history
            .push_back((idx, self.cluster_config.clone()));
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
    pub(super) fn handle_append_entries_resp(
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
        self.refresh_leader_contact_from_quorum(now_ms);

        if success {
            let snap_idx = self.log.snapshot_index();
            let Some(prog) = self.progress.get_mut(&from) else {
                return;
            };
            // Only clear `snapshot_inflight` once the follower actually matches at or beyond
            // our compacted snapshot (prevents an in-flight heartbeat ack from aborting tracking).
            if match_index >= snap_idx {
                prog.snapshot_inflight = false;
            }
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
            self.maybe_advance_commit_index(now_ms);
            self.recompute_lease(now_ms);
            self.resolve_pending_reads();
            if self.role != Role::Leader {
                return;
            }
            let trigger_timeout_now =
                self.lead_transferee == Some(from) && self.transferee_ready_for_timeout_now(from);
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
            // Even a rejected heartbeat (e.g. from a lagging follower receiving a snapshot)
            // confirms leader authority for the echoed `read_round` (Raft §6.4)!
            self.recompute_lease(now_ms);
            self.resolve_pending_reads();
            if self.role != Role::Leader {
                return;
            }
            let Some(prog) = self.progress.get_mut(&from) else {
                return;
            };
            // While a snapshot is actively streaming to this follower, do NOT backtrack
            // `next_index` or spam `AppendEntries` retries on heartbeat rejections.
            if prog.snapshot_inflight {
                return;
            }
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
    pub(super) fn handle_install_snapshot_req(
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
            self.emit_if_hard_state_persisted(OutboundMessage {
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

        let (snap_meta, app_data) = decode_snapshot_envelope_v3(&data);
        if last_included_term > self.committed_term {
            self.committed_term = last_included_term;
            self.clear_committed_curp_in_term();
            let stale = self.spec_pool.evict_older_than_term(self.committed_term);
            for pid in &stale {
                self.persisted_curp_specs.remove(pid);
            }
            self.pending_curp_removes.extend(stale);
        }
        for pid in snap_meta.committed_curp {
            self.spec_pool.mark_committed(pid);
            self.persisted_curp_specs.remove(&pid);
            self.in_log_curp.remove(&pid);
            if last_included_term == self.committed_term {
                self.record_committed_curp_in_term(pid);
            }
            self.pending_curp_removes.push(pid);
        }
        if let Some(cc) = snap_meta.cluster_config {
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
        // Persistence Safety Invariant: do NOT bump `self.persisted_index` here!
        // `take_ready()` records `persisted_log_index = self.log.last_index()` and
        // `on_persisted()` advances `self.persisted_index` ONLY after `batch.snapshot`
        // is durably synced to disk (prevents advertising an unpersisted snapshot index
        // if a subsequent heartbeat arrives right before an ENOSPC/crash!).
        self.pending_entries
            .retain(|e| e.index > last_included_index);
        self.last_non_curp_index = self.last_non_curp_index.max(last_included_index);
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

    pub(super) fn handle_install_snapshot_resp(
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
        self.refresh_leader_contact_from_quorum(now_ms);
        self.maybe_advance_commit_index(now_ms);
        self.recompute_lease(now_ms);
        if self.role != Role::Leader {
            return;
        }
        if self.lead_transferee == Some(from) && self.transferee_ready_for_timeout_now(from) {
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

    pub(super) fn broadcast_append(&mut self, now_ms: u64, force_empty: bool) {
        let peers: smallvec::SmallVec<[NodeId; 8]> = self
            .cluster_config
            .members
            .keys()
            .copied()
            .filter(|&p| p != self.cfg.node_id)
            .collect();
        for peer in peers {
            self.send_append_to(peer, now_ms, force_empty);
        }
    }

    pub(super) fn notify_commit_to_idle_peers(&mut self, now_ms: u64) {
        let idle_peers: smallvec::SmallVec<[NodeId; 8]> = self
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

    pub(super) fn send_append_to(&mut self, peer: NodeId, now_ms: u64, force_empty: bool) {
        if self.role != Role::Leader {
            return;
        }
        let read_round = self.current_read_round;
        let mut sent_any = false;

        loop {
            let Some(prog) = self.progress.get(&peer) else {
                return;
            };
            let next_idx = prog.next_index;
            let inflight_len = prog.inflight.len();
            if prog.snapshot_inflight {
                if !force_empty {
                    return;
                }
                // For legacy single-frame snapshots owned by RaftCore (`latest_snapshot.is_some()`),
                // retransmit if no response arrived within `election_timeout_min_ms` (e.g. packet drop!).
                if next_idx <= self.log.snapshot_index()
                    && now_ms.saturating_sub(prog.snapshot_sent_ms)
                        >= self.cfg.election_timeout_min_ms
                {
                    if let Some((snap_idx, snap_term, ref snap_data)) = self.latest_snapshot {
                        if let Some(p) = self.progress.get_mut(&peer) {
                            p.snapshot_sent_ms = now_ms;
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
                    }
                }
                // Always fall through on `force_empty` so an empty heartbeat still goes out
                // while streaming or waiting on a snapshot (keeps follower timer & ReadIndex alive!).
                break;
            }

            if next_idx <= self.log.snapshot_index() {
                if let Some((snap_idx, snap_term, ref snap_data)) = self.latest_snapshot {
                    if let Some(p) = self.progress.get_mut(&peer) {
                        p.snapshot_inflight = true;
                        p.snapshot_sent_ms = now_ms;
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
                // Streaming snapshot will be dispatched asynchronously by the server driver;
                // break out so `force_empty` can still emit a liveness heartbeat.
                break;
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
            let (prev_idx, prev_term) = match self.progress.get(&peer) {
                Some(prog) => {
                    let cand_idx = prog.next_index.saturating_sub(1).min(self.log.last_index());
                    if !prog.snapshot_inflight {
                        if let Some(t) = self.log.term_at(cand_idx) {
                            (cand_idx, t)
                        } else {
                            (self.log.last_index(), self.log.last_term())
                        }
                    } else {
                        // Snapshot in flight: emit heartbeat anchored at leader tip so
                        // follower resets its election timer without falsely matching index 0.
                        (self.log.last_index(), self.log.last_term())
                    }
                }
                None => return,
            };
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

    pub(super) fn maybe_advance_commit_index(&mut self, now_ms: u64) {
        loop {
            if self.role != Role::Leader {
                return;
            }
            let mut matches: smallvec::SmallVec<[LogIndex; 8]> = self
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

    pub(super) fn degrade_lease(&mut self, now_ms: u64, reset_all_peers: bool) {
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

    pub(super) fn refresh_leader_contact_from_quorum(&mut self, now_ms: u64) {
        if self.role != Role::Leader {
            return;
        }
        if self.cluster_config.voter_count() <= 1 {
            self.last_leader_contact_ms = self.last_leader_contact_ms.max(now_ms);
            return;
        }
        let my_id = self.cfg.node_id;
        let mut acks: smallvec::SmallVec<[u64; 8]> = self
            .cluster_config
            .voters()
            .map(|id| {
                if id == my_id {
                    now_ms
                } else {
                    self.progress.get(&id).map_or(0, |p| p.last_ack_send_ms)
                }
            })
            .collect();
        acks.sort_unstable_by(|a, b| b.cmp(a));
        let quorum_idx = self.voter_quorum().saturating_sub(1);
        if let Some(&q_ms) = acks.get(quorum_idx) {
            if q_ms > self.last_leader_contact_ms {
                self.last_leader_contact_ms = q_ms;
            }
        }
    }

    pub(super) fn recompute_lease(&mut self, now_ms: u64) {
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
        let mut acks: smallvec::SmallVec<[u64; 8]> = self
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

    pub(super) fn handle_read_index_req(
        &mut self,
        term: Term,
        from: NodeId,
        req_id: u64,
        now_ms: u64,
    ) {
        if term > self.current_term {
            self.become_follower(term, None, now_ms);
            self.out_messages.push(OutboundMessage {
                to: from,
                msg: RaftMessage::ReadIndexResp {
                    term: self.current_term,
                    from: self.cfg.node_id,
                    req_id,
                    ok: false,
                    read_index: 0,
                },
            });
            return;
        }
        if self.role != Role::Leader
            || term != self.current_term
            || self.term_start_index == 0
            || self.commit_index < self.term_start_index
            || !self.cluster_config.is_voter(from)
        {
            self.out_messages.push(OutboundMessage {
                to: from,
                msg: RaftMessage::ReadIndexResp {
                    term: self.current_term,
                    from: self.cfg.node_id,
                    req_id,
                    ok: false,
                    read_index: 0,
                },
            });
            return;
        }

        let read_index = self.commit_index.max(self.max_curp_log_index);
        if self.has_valid_lease(now_ms) {
            self.out_messages.push(OutboundMessage {
                to: from,
                msg: RaftMessage::ReadIndexResp {
                    term: self.current_term,
                    from: self.cfg.node_id,
                    req_id,
                    ok: true,
                    read_index,
                },
            });
            // Ensure the follower has received the latest `leader_commit` so its local
            // `applied_index` catches up to `read_index` in the exact same turn!
            if self.progress.get(&from).is_some_and(|p| {
                p.inflight.is_empty()
                    && !p.snapshot_inflight
                    && p.last_sent_commit < self.commit_index
            }) {
                self.send_append_to(from, now_ms, true);
            }
            return;
        }

        // Strict Raft §6.4: stage into the UNBROADCAST next-generation queue (never reusing
        // an already-broadcast heartbeat!). Coalesces Leader local + all Follower `ReadIndexReq`s
        // into ONE single quorum heartbeat round (`O(1)` heartbeats/RTT across the cluster).
        self.staged_remote_reads.push((from, req_id));
        self.staged_read_ms = now_ms;
    }

    pub(super) fn maybe_launch_staged_read_round(&mut self, now_ms: u64) {
        if self.role != Role::Leader
            || self.term_start_index == 0
            || self.commit_index < self.term_start_index
            || (self.staged_local_reads.is_empty() && self.staged_remote_reads.is_empty())
        {
            return;
        }
        // Single-active-round coalescing for remote Follower `ReadIndexReq`s: while any
        // quorum heartbeat round is already in flight and no direct local read forced a
        // fresh round, hold Follower requests in `staged_remote_reads` until the active
        // round resolves so Leader + F2 + F3 coalesce into O(1) heartbeats per RTT!
        if self.staged_local_reads.is_empty()
            && (!self.pending_reads.is_empty() || !self.pending_remote_reads.is_empty())
        {
            return;
        }

        let read_index = self.commit_index.max(self.max_curp_log_index);
        if self.has_valid_lease(now_ms) {
            for read_id in self.staged_local_reads.drain(..) {
                self.out_ready_reads.push((read_id, read_index));
            }
            let remotes: smallvec::SmallVec<[(NodeId, u64); 4]> =
                self.staged_remote_reads.drain(..).collect();
            for (from, req_id) in remotes {
                self.out_messages.push(OutboundMessage {
                    to: from,
                    msg: RaftMessage::ReadIndexResp {
                        term: self.current_term,
                        from: self.cfg.node_id,
                        req_id,
                        ok: true,
                        read_index,
                    },
                });
                if self.progress.get(&from).is_some_and(|p| {
                    p.inflight.is_empty()
                        && !p.snapshot_inflight
                        && p.last_sent_commit < self.commit_index
                }) {
                    self.send_append_to(from, now_ms, true);
                }
            }
            return;
        }

        self.current_read_round += 1;
        let required_round = self.current_read_round;
        for read_id in self.staged_local_reads.drain(..) {
            self.pending_reads.push_back(PendingRead {
                read_id,
                read_index,
                required_round,
            });
        }
        for (from, req_id) in self.staged_remote_reads.drain(..) {
            self.pending_remote_reads.push_back(PendingRemoteRead {
                from,
                req_id,
                read_index,
                required_round,
            });
        }
        if self.cluster_config.voter_count() <= 1 {
            self.resolve_pending_reads();
        } else {
            self.broadcast_append(now_ms, true);
        }
    }

    pub(super) fn handle_read_index_resp(
        &mut self,
        term: Term,
        from: NodeId,
        req_id: u64,
        ok: bool,
        read_index: LogIndex,
        now_ms: u64,
    ) {
        if term > self.current_term {
            self.become_follower(term, None, now_ms);
            return;
        }
        if self.role != Role::Follower || term != self.current_term || self.leader_id != Some(from)
        {
            return;
        }
        let Some(pos) = self
            .pending_follower_reads
            .iter()
            .position(|r| r.req_id == req_id && r.term == term)
        else {
            return;
        };
        self.pending_follower_reads.remove(pos);
        if ok {
            self.out_ready_reads.push((req_id, read_index));
        } else {
            self.out_failed_reads.push(req_id);
        }
    }

    pub(super) fn resolve_pending_reads(&mut self) {
        if self.role != Role::Leader
            || (self.pending_reads.is_empty() && self.pending_remote_reads.is_empty())
        {
            return;
        }
        if self.commit_index < self.term_start_index || self.term_start_index == 0 {
            return;
        }
        let mut rounds: smallvec::SmallVec<[u64; 8]> = self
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
        while let Some(front) = self.pending_remote_reads.front() {
            if front.required_round <= confirmed_round {
                if let Some(req) = self.pending_remote_reads.pop_front() {
                    self.out_messages.push(OutboundMessage {
                        to: req.from,
                        msg: RaftMessage::ReadIndexResp {
                            term: self.current_term,
                            from: self.cfg.node_id,
                            req_id: req.req_id,
                            ok: true,
                            read_index: req.read_index,
                        },
                    });
                }
            } else {
                break;
            }
        }
        // Staged Leader + Follower reads launch cleanly inside `take_ready()` so `RaftDriver`
        // can coalesce newly sealed Leader `ReadIndexHub` reads with `staged_remote_reads`
        // into ONE single quorum heartbeat round!
    }

    pub(super) fn check_quorum(&self, now_ms: u64) -> bool {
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
