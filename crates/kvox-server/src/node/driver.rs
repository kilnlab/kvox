use super::*;

pub(super) type CurpSyncWaiter = oneshot::Sender<NodeResult<(u64, CommandResult)>>;

pub(super) struct SnapDoneMsg {
    pub(super) snap_idx: LogIndex,
    pub(super) is_full: bool,
    pub(super) succeeded: bool,
    pub(super) error_msg: Option<String>,
    pub(super) referenced_segs: FxHashSet<u32>,
    pub(super) sync_purge_wal: bool,
    pub(super) notifies: Vec<oneshot::Sender<NodeResult<()>>>,
}

pub(super) struct StreamChunkAck {
    pub(super) term: u64,
    pub(super) accepted: bool,
    pub(super) next_offset: u64,
    pub(super) done: bool,
    pub(super) match_index: LogIndex,
    pub(super) echo_send_ms: u64,
}

pub(super) struct StreamSendDone {
    pub(super) peer_id: NodeId,
    pub(super) snapshot_id: u64,
    pub(super) term: u64,
    pub(super) success: bool,
    pub(super) match_index: LogIndex,
    pub(super) echo_send_ms: u64,
}

pub(super) enum ChunkWriteCmd {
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

pub(super) struct StreamChunkWritten {
    pub(super) snapshot_id: u64,
    pub(super) leader_id: NodeId,
    pub(super) next_offset: u64,
    pub(super) send_ms: u64,
    pub(super) ok: bool,
}

pub(super) struct IncomingStreamSnap {
    pub(super) snapshot_id: u64,
    pub(super) expected_offset: u64,
    pub(super) cmd_tx: crossbeam_channel::Sender<ChunkWriteCmd>,
}

impl Drop for IncomingStreamSnap {
    fn drop(&mut self) {
        let _ = self.cmd_tx.try_send(ChunkWriteCmd::Abort);
    }
}

pub(super) struct StreamRecvDone {
    pub(super) term: u64,
    pub(super) leader_id: NodeId,
    pub(super) snapshot_id: u64,
    pub(super) last_included_index: LogIndex,
    pub(super) last_included_term: u64,
    pub(super) snap_pids: Vec<ProposeId>,
    pub(super) snap_cc: Option<ClusterConfig>,
    pub(super) referenced_segs: FxHashSet<u32>,
    pub(super) staged: Option<StagedRestore>,
    pub(super) send_ms: u64,
    pub(super) succeeded: bool,
}

pub(super) struct RaftDriver {
    pub(super) node: Arc<KvoxNode>,
    pub(super) rt_handle: tokio::runtime::Handle,
    pub(super) core: RaftCore,
    pub(super) transport: PeerTransport,
    pub(super) wal: GroupCommitWal,
    pub(super) pacer: Arc<IoPacer>,
    pub(super) snap_store: SnapshotStore,
    pub(super) persist_wait_tx:
        crossbeam_channel::Sender<(u64, crossbeam_channel::Receiver<kvox_storage::Result<()>>)>,
    pub(super) fatal_tx: watch::Sender<Option<String>>,
    pub(super) applied_tx: watch::Sender<LogIndex>,
    pub(super) applied_index: LogIndex,
    pub(super) last_snapshot_index: LogIndex,
    pub(super) last_full_snap_index: LogIndex,
    pub(super) deltas_since_full: usize,
    pub(super) next_snapshot_at: LogIndex,
    pub(super) snapshot_in_progress: bool,
    /// Strict fence while a received streaming snapshot is staging & persisting to disk:
    /// pauses applying committed AppendEntries, blocks concurrent snapshots & duplicate restores.
    pub(super) stream_restore_in_progress: bool,
    /// `(leader_id, snapshot_id, received_bytes, send_ms)` for periodic progress keepalives.
    pub(super) stream_restore_keepalive: Option<(NodeId, u64, u64, u64)>,
    pub(super) paused_apply_entries: Vec<LogEntry>,
    pub(super) pending_defrag_snaps: Vec<oneshot::Sender<NodeResult<()>>>,
    pub(super) pending_defrag_sync_purge: bool,
    pub(super) snap_done_tx: mpsc::Sender<SnapDoneMsg>,
    pub(super) stream_send_done_tx: mpsc::Sender<StreamSendDone>,
    pub(super) stream_recv_done_tx: mpsc::Sender<StreamRecvDone>,
    pub(super) stream_chunk_written_tx: mpsc::Sender<StreamChunkWritten>,
    pub(super) stream_snap_senders: FxHashMap<u64, mpsc::Sender<StreamChunkAck>>,
    pub(super) next_stream_snap_id: u64,
    pub(super) incoming_stream_snap: Option<IncomingStreamSnap>,
    pub(super) last_submitted_batch_id: u64,
    pub(super) last_persisted_batch_id: u64,
    pub(super) staged_proposals: Vec<ProposalReq>,
    /// Tracks total active write concurrency (`pending_proposals + staged_proposals`,
    /// measured cleanly as disjoint sets when WAL finishes), preventing C/2 double-half-wave
    /// oscillation while keeping concurrency < 8 at 0µs added delay.
    pub(super) estimated_concurrency: usize,
    pub(super) coalesce_deadline: Option<tokio::time::Instant>,
    /// Submit timestamps of in-flight WAL persist batches for EWMA sync-latency measurement.
    pub(super) wal_submit_ts: VecDeque<(u64, Instant)>,
    /// Smoothed WAL sync latency in microseconds (bypasses `F_FULLFSYNC` coalesce stalls when
    /// running on fast NVMe or `--wal-sync-mode=fsync`).
    pub(super) avg_wal_sync_us: u64,

    /// In-flight Leader proposals indexed by Raft log index: `(reply, cached_decoded_cmd)` so
    /// Leader `apply_committed_entries` moves the already-decoded command with ZERO second decode!
    pub(super) pending_proposals:
        FxHashMap<LogIndex, (DirectProposalReply, Option<StateMachineCommand>)>,
    /// In-flight Follower-to-Leader binary forwarded writes keyed by local `req_id`.
    pub(super) pending_forwarded_writes: FxHashMap<u64, PendingForwardedWrite>,
    pub(super) next_forward_req_id: u64,
    pub(super) pending_conf_changes: FxHashMap<LogIndex, PendingConfReply>,
    pub(super) pending_move_leader: Option<(
        NodeId,
        tokio::time::Instant,
        oneshot::Sender<NodeResult<()>>,
    )>,
    /// Active in-flight coalesced `ReadIndex` rounds `(read_id, slot, term, batch_count)` in strict FIFO
    /// order (strictly 1 active round per node -> `O(1)` heartbeats per RTT across all 3 nodes!).
    pub(super) inflight_read_batches: VecDeque<(u64, Arc<ReadBatchSlot>, u64, usize)>,
    /// True active read concurrency (`inflight_read_count + staged_count`, measured cleanly as
    /// disjoint sets right before `resolve_ready_read_batches` wakes clients), eliminating `C/2`
    /// two-half-wave oscillation on `conns=16` while keeping `< 16` at strictly `0µs`.
    pub(super) est_read_concurrency: usize,
    /// Highest Raft log index containing a proposed `StateMachineCommand::Auth(_)` mutation on
    /// this Leader, used to enforce strictly linearizable RBAC on Follower binary `PeerForward`.
    pub(super) last_proposed_auth_index: LogIndex,
    /// Per-index deterministic MVCC revision deltas for unapplied Leader log entries
    /// `(log_index, Some(delta) | None)` — enables concurrent disjoint CURP fast-path
    /// speculative revisions AND instant self-healing as soon as any conflicting entry commits.
    pub(super) unapplied_rev_deltas: VecDeque<(LogIndex, Option<i64>)>,
    pub(super) pending_curp_fast: FxHashMap<
        ProposeId,
        (
            oneshot::Sender<NodeResult<CurpProposeReply>>,
            Option<CommandResult>,
        ),
    >,
    pub(super) pending_curp_sync: FxHashMap<ProposeId, Vec<CurpSyncWaiter>>,
    pub(super) curp_committed_results: FxHashMap<ProposeId, (u64, CommandResult)>,
    pub(super) curp_committed_order: VecDeque<ProposeId>,
    /// Periodic auto-compaction `(timestamp, revision)` history samples (Leader only).
    pub(super) auto_compact_history: VecDeque<(Instant, i64)>,
    pub(super) last_auto_compact_rev: i64,
    /// Wall-clock vs monotonic-clock pair for zero-config OS clock-jump detection.
    pub(super) last_wall_sample: (SystemTime, Instant),
    pub(super) was_leader: bool,
}

impl RaftDriver {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run(
        &mut self,
        mut proposal_rx: mpsc::Receiver<ProposalReq>,
        mut forward_rx: mpsc::Receiver<ForwardWriteReq>,
        mut curp_rx: mpsc::Receiver<CurpReq>,
        mut cluster_op_rx: mpsc::Receiver<ClusterOpReq>,
        mut inbound_rx: mpsc::Receiver<RaftMessage>,
        mut persist_done_rx: mpsc::Receiver<Result<u64, String>>,
        mut snap_done_rx: mpsc::Receiver<SnapDoneMsg>,
        mut defrag_snap_rx: mpsc::Receiver<(bool, oneshot::Sender<NodeResult<()>>)>,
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
                        // OFF the `kvox-raft` thread!
                        self.core.compact_log_only(done.snap_idx);
                        let wal_purge = self.wal.clone();
                        let purge_idx = done.snap_idx;
                        let notifies = done.notifies;
                        if done.sync_purge_wal {
                            tokio::task::spawn_blocking(move || {
                                let _ = wal_purge.purge_before_sync(purge_idx);
                                for tx in notifies {
                                    let _ = tx.send(Ok(()));
                                }
                            });
                        } else {
                            tokio::task::spawn_blocking(move || {
                                let _ = wal_purge.purge_before(purge_idx);
                            });
                            for tx in notifies {
                                let _ = tx.send(Ok(()));
                            }
                        }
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

                Some((sync_purge, notify_tx)) = defrag_snap_rx.recv() => {
                    if self.snapshot_in_progress || self.stream_restore_in_progress {
                        self.pending_defrag_snaps.push(notify_tx);
                        self.pending_defrag_sync_purge |= sync_purge;
                    } else {
                        self.take_local_snapshot(true, vec![notify_tx], sync_purge);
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

    pub(super) fn handle_local_forward_writes(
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
                    auth_rev: req.auth_rev,
                },
            });
        }
    }

    pub(super) fn fail_all_forwarded_writes(&mut self, term: u64) {
        for (_, pf) in self.pending_forwarded_writes.drain() {
            let _ = pf
                .tx
                .try_send((pf.stream_id, term, Err(NodeError::Canceled)));
        }
    }

    /// Detects OS Wall-Clock jumps relative to monotonic clock and immediately degrades
    /// `LeaseRead` to Batched `ReadIndex` until clocks stabilize.
    pub(super) fn check_wall_clock_health(&mut self, now_ms: u64) {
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
    pub(super) fn maybe_run_auto_compaction(&mut self, now_ms: u64) {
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

    pub(super) fn handle_inbound_msg(&mut self, msg: RaftMessage, now_ms: u64) {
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
    pub(super) fn handle_incoming_snapshot_chunk(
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

    pub(super) fn stage_and_maybe_flush(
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
    pub(super) fn maybe_flush_or_arm_coalesce(&mut self, now_ms: u64) {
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

    pub(super) fn flush_staged_proposals(&mut self, now_ms: u64) {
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
                    if matches!(req.cmd, StateMachineCommand::Auth(_)) {
                        self.last_proposed_auth_index = self.last_proposed_auth_index.max(idx);
                    }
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

    pub(super) fn fail_all_read_batches(&mut self) {
        while let Some((_, slot, _, _)) = self.inflight_read_batches.pop_front() {
            slot.fail();
        }
        self.node.read_hub.fail_staged();
    }

    pub(super) fn fail_read_batches_by_ids(&mut self, failed_ids: &[u64]) {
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
    pub(super) fn resolve_ready_read_batches(
        &mut self,
        ready_reads: &[(u64, LogIndex)],
        cur_term: u64,
    ) {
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
    pub(super) fn max_inflight_read_rounds(&self) -> usize {
        if self.core.is_leader() {
            MAX_LEADER_INFLIGHT_READ_ROUNDS
        } else {
            MAX_FOLLOWER_INFLIGHT_READ_ROUNDS
        }
    }

    #[inline]
    pub(super) fn raft_log_hot_budget_bytes(&self) -> usize {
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
    pub(super) fn can_launch_read_index_now(&self) -> bool {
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
    pub(super) fn maybe_launch_staged_reads(&mut self, now_ms: u64) -> bool {
        if self.inflight_read_batches.len() >= self.max_inflight_read_rounds() {
            return false;
        }
        if self.core.is_leader() && self.est_read_concurrency >= 12 {
            // Chunk-aware adaptive micro-coalesce:
            // - For staggered 1-to-4-RPC-per-read clients (e.g. `grpc-go` `Go benchmark` &
            //   `kube-apiserver` across 16 connections), wait up to 65µs for sibling connections
            //   to enroll so they share one heartbeat round (halving peer traffic & tail latency).
            // - For pipelined burst clients (`cur > enrolls * 4`, e.g. 8–32 pipelined streams/conn),
            //   skip spinning completely (`0µs`) so minimum round-trip latency and peer ACK
            //   responsiveness are preserved!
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
        } else if self.inflight_read_batches.is_empty() {
            self.est_read_concurrency = (self.est_read_concurrency * 7 + count) / 8;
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

    pub(super) fn handle_curp_req(&mut self, req: CurpReq, now_ms: u64) {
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

    pub(super) fn handle_cluster_op(&mut self, req: ClusterOpReq, now_ms: u64) {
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

    pub(super) fn maybe_announce_self_attrs(&mut self) {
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

    pub(super) fn check_expired_leases(&mut self, now_ms: u64) {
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

    pub(super) fn check_lease_checkpoints(&mut self, now_ms: u64) {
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

    pub(super) fn process_ready(&mut self, now_ms: u64) {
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
            for (from, req_id, data, auth_rev) in ready.forwarded_proposes {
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
                let auth_in_flight = self.last_proposed_auth_index > self.applied_index
                    || self
                        .staged_proposals
                        .iter()
                        .any(|p| matches!(p.cmd, StateMachineCommand::Auth(_)));
                if auth_in_flight
                    || (self.node.is_auth_enabled()
                        && (auth_rev == 0 || auth_rev != self.node.mvcc.auth_revision()))
                {
                    // Linearizable RBAC barrier: Auth mutated concurrently or Follower checked a
                    // stale Auth revision -> return retryable Canceled so Follower transparently
                    // falls back to tonic forwarding with live Leader credential verification.
                    let (status, payload) = encode_forward_resp_fields(&Err(NodeError::Canceled));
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

    pub(super) fn maybe_trigger_local_snapshot(&mut self) {
        let hit_entry_thresh =
            self.node.cfg.snapshot_entries > 0 && self.applied_index >= self.next_snapshot_at;
        let hit_byte_thresh = self.node.cfg.snapshot_bytes > 0
            && self.core.log_total_bytes() as u64 >= self.node.cfg.snapshot_bytes;
        if !self.snapshot_in_progress
            && !self.stream_restore_in_progress
            && self.applied_index > self.last_snapshot_index
            && (hit_entry_thresh || hit_byte_thresh)
        {
            self.take_local_snapshot(false, Vec::new(), false);
        }
    }

    pub(super) fn apply_committed_entries(&mut self, committed_entries: Vec<LogEntry>) {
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

    pub(super) fn maybe_start_queued_defrag_snap(&mut self) {
        if !self.pending_defrag_snaps.is_empty()
            && !self.snapshot_in_progress
            && !self.stream_restore_in_progress
        {
            let waiters = std::mem::take(&mut self.pending_defrag_snaps);
            let sync_purge = std::mem::take(&mut self.pending_defrag_sync_purge);
            self.take_local_snapshot(true, waiters, sync_purge);
        }
    }

    pub(super) fn spawn_streaming_snapshot_sender(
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
    pub(super) fn compute_curp_spec_result(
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

    pub(super) fn emit_curp_fast_ack(&mut self, ack: CurpFastAck) {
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

    pub(super) fn record_curp_committed(&mut self, pid: ProposeId, term: u64, res: CommandResult) {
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
    pub(super) fn enter_fatal_persist_failure(&mut self, reason: &str) {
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

    pub(super) fn submit_persist_batch(&mut self, batch: PersistBatch) {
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

    pub(super) fn sync_shared_state(&self) {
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

    pub(super) fn take_local_snapshot(
        &mut self,
        force_full: bool,
        notifies: Vec<oneshot::Sender<NodeResult<()>>>,
        sync_purge_wal: bool,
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
                            sync_purge_wal,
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
                    sync_purge_wal,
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
                        sync_purge_wal,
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
                    sync_purge_wal,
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
                sync_purge_wal,
                notifies,
            });
        });
    }
}

/// Encodes optional `ProposeId` and `EntryType` flags into `WalEntry.data`:
/// `[flags: u8 (bit0=has_pid, bit1=conf_change)][optional client_id: 8B, seq_num: 8B][cmd_data...]`
pub(super) fn encode_wal_entry(e: LogEntry) -> WalEntry {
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

pub(super) fn decode_wal_entry(e: WalEntry) -> LogEntry {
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
