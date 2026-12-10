use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use retcd_consensus::{
    decode_snapshot_envelope, encode_snapshot_envelope, CurpProposeOutcome, HardState, KeySpan,
    LinearizableReadDecision, LogEntry, LogIndex, NodeId, PersistBatch, ProposeId, RaftConfig,
    RaftCore, RaftMessage, Role, SpecEntry, Term,
};
use retcd_mvcc::{
    AlarmAction, AlarmType, CommandResult, CompareCmd, CompareOp, CompareTargetValue,
    DeleteRangeCmd, KeyRange, MvccConfig, MvccError, MvccStore, PutCmd, RangeCmd,
    StateMachineCommand, TxnCmd, TxnOp,
};
use retcd_storage::MemColdLog;
use rustc_hash::FxHashMap;
use smallvec::SmallVec;

use crate::linearizability::{check_linearizable, HistoryEvent, OpKind, OpResult};

/// Simulated durable disk for one node (survives node crash & restart).
#[derive(Debug, Default)]
struct SimDisk {
    hard_state: Option<HardState>,
    entries: BTreeMap<LogIndex, LogEntry>,
    /// Local base snapshot (Full `MVC2` or portable `MVCP` from InstallSnapshot).
    local_base_snapshot: Option<(LogIndex, Term, Bytes)>,
    /// Incremental local delta snapshots (`MVD2`) chained on top of `local_base_snapshot`.
    local_deltas: Vec<(LogIndex, Term, Bytes)>,
    /// Portable snapshot envelope for RaftCore initialization / InstallSnapshotReq.
    portable_snapshot: Option<(LogIndex, Term, Bytes)>,
    curp_specs: FxHashMap<ProposeId, SpecEntry>,
}

impl SimDisk {
    fn apply_batch(&mut self, batch: PersistBatch) {
        if let Some(hs) = batch.hard_state {
            self.hard_state = Some(hs);
        }
        if let Some(keep) = batch.truncate_to {
            self.entries.split_off(&(keep + 1));
        }
        for e in batch.entries {
            self.entries.insert(e.index, e);
        }
        for s in batch.curp_inserts {
            self.curp_specs.insert(s.id, s);
        }
        for pid in batch.curp_removes {
            self.curp_specs.remove(&pid);
        }
        if let Some((idx, term, data)) = batch.snapshot {
            self.entries = self.entries.split_off(&(idx + 1));
            self.local_base_snapshot = Some((idx, term, data.clone()));
            self.local_deltas.clear();
            self.portable_snapshot = Some((idx, term, data));
        }
    }
}

struct PendingClientOp {
    op_id: u64,
    call_time: u64,
    kind: OpKind,
}

struct PendingCurpClient {
    op_id: u64,
    call_time: u64,
    kind: OpKind,
    leader_fast_ok: bool,
    leader_term: Option<Term>,
    witness_terms: Vec<Term>,
    saw_conflict: bool,
    completed: bool,
}

fn sim_mvcc_config() -> MvccConfig {
    MvccConfig {
        large_value_threshold: 48,
        hot_history_spill_len: 3,
        hot_rev_events_limit: 4,
        rev_event_block_size: 4,
    }
}

struct SimNode {
    id: NodeId,
    cfg: RaftConfig,
    core: RaftCore,
    cold: Arc<MemColdLog>,
    mvcc: MvccStore,
    disk: SimDisk,
    applied_index: LogIndex,
    crashed: bool,
    restart_at_ms: u64,
    /// Per-node clock rate in parts-per-million relative to 1_000_000 (e.g. ±25_000 = ±2.5%).
    clock_rate_ppm: u64,
    /// Pending WAL persistence batches queued on simulated slow disk.
    disk_queue: VecDeque<(u64, PersistBatch)>,
    /// Pending client writes indexed by assigned Raft log index.
    pending_writes: FxHashMap<LogIndex, PendingClientOp>,
    /// Pending linearizable reads waiting on ReadIndex confirmation.
    pending_read_index: FxHashMap<u64, PendingClientOp>,
    /// Pending linearizable reads waiting on `applied_index >= read_index`.
    pending_read_apply: Vec<(LogIndex, PendingClientOp)>,
    deltas_since_full: usize,
}

impl SimNode {
    fn new(cfg: RaftConfig, clock_rate_ppm: u64) -> Self {
        let core = RaftCore::new(cfg.clone(), 0, None, None, Vec::new(), Vec::new());
        let cold = Arc::new(MemColdLog::new(2048));
        let mvcc = MvccStore::with_cold_backend(Arc::clone(&cold) as _, sim_mvcc_config());
        Self {
            id: cfg.node_id,
            cfg,
            core,
            cold,
            mvcc,
            disk: SimDisk::default(),
            applied_index: 0,
            crashed: false,
            restart_at_ms: 0,
            clock_rate_ppm,
            disk_queue: VecDeque::new(),
            pending_writes: FxHashMap::default(),
            pending_read_index: FxHashMap::default(),
            pending_read_apply: Vec::new(),
            deltas_since_full: 0,
        }
    }

    #[inline]
    fn local_now_ms(&self, global_ms: u64) -> u64 {
        (global_ms.saturating_mul(self.clock_rate_ppm)) / 1_000_000
    }

    fn crash(&mut self, restart_at_ms: u64, history: &mut Vec<HistoryEvent>) {
        self.crashed = true;
        self.restart_at_ms = restart_at_ms;
        // All volatile un-fsynced WAL batches AND un-synced cold-tier writes are LOST on crash!
        self.disk_queue.clear();
        self.cold.simulate_crash_discard_unsynced();
        for (_, op) in self.pending_writes.drain() {
            history.push(HistoryEvent {
                op_id: op.op_id,
                call_time: op.call_time,
                return_time: u64::MAX,
                kind: op.kind,
                result: OpResult::Indeterminate,
            });
        }
        self.pending_read_index.clear();
        self.pending_read_apply.clear();
    }

    fn restart(&mut self, global_ms: u64) -> Result<(), String> {
        self.crashed = false;
        self.mvcc = MvccStore::with_cold_backend(Arc::clone(&self.cold) as _, sim_mvcc_config());

        let mut latest_snap_for_raft = self.disk.portable_snapshot.clone();
        if let Some((base_idx, base_term, ref base_env)) = self.disk.local_base_snapshot {
            let (_pids, base_app) = decode_snapshot_envelope(base_env);
            self.mvcc
                .restore_snapshot(&base_app)
                .map_err(|e| format!("node {} restore base snap failed: {e}", self.id))?;
            let mut cur_idx = base_idx;
            let mut cur_term = base_term;
            let mut cur_env = base_env.clone();
            for (d_idx, d_term, ref d_env) in &self.disk.local_deltas {
                let (_dpids, d_app) = decode_snapshot_envelope(d_env);
                self.mvcc
                    .apply_local_delta(&d_app)
                    .map_err(|e| format!("node {} apply delta snap failed: {e}", self.id))?;
                cur_idx = *d_idx;
                cur_term = *d_term;
                cur_env = d_env.clone();
            }
            self.applied_index = cur_idx;
            self.deltas_since_full = self.disk.local_deltas.len();
            // RaftCore needs a portable snapshot if it later sends InstallSnapshotReq,
            // so keep `portable_snapshot` index aligned with the latest restored index!
            let (curp_ids, _) = decode_snapshot_envelope(&cur_env);
            let portable = encode_snapshot_envelope(&curp_ids, &self.mvcc.snapshot_bytes());
            latest_snap_for_raft = Some((cur_idx, cur_term, portable));
        } else {
            self.applied_index = 0;
            self.deltas_since_full = 0;
        }

        let snap_idx = self.applied_index;
        let entries: Vec<LogEntry> = self
            .disk
            .entries
            .values()
            .filter(|e| e.index > snap_idx)
            .cloned()
            .collect();
        let curp_specs: Vec<SpecEntry> = self.disk.curp_specs.values().cloned().collect();
        let local_ms = self.local_now_ms(global_ms);
        self.core = RaftCore::new(
            self.cfg.clone(),
            local_ms,
            self.disk.hard_state,
            latest_snap_for_raft,
            entries,
            curp_specs,
        );
        Ok(())
    }
}

#[derive(Debug)]
struct InFlightNetMsg {
    deliver_at: u64,
    seq: u64,
    to: NodeId,
    msg: RaftMessage,
}

impl PartialEq for InFlightNetMsg {
    fn eq(&self, other: &Self) -> bool {
        self.deliver_at == other.deliver_at && self.seq == other.seq
    }
}
impl Eq for InFlightNetMsg {}
impl PartialOrd for InFlightNetMsg {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for InFlightNetMsg {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.deliver_at, self.seq).cmp(&(other.deliver_at, other.seq))
    }
}

#[derive(Debug, Clone)]
pub struct SimConfig {
    pub seed: u64,
    pub num_nodes: usize,
    pub duration_ms: u64,
    pub enable_partitions: bool,
    pub enable_crashes: bool,
    pub enable_clock_drift: bool,
    pub enable_curp_ops: bool,
    pub enable_snapshots: bool,
    pub enable_compaction_and_defrag: bool,
    pub enable_quota_alarm_checks: bool,
    pub quota_backend_bytes: i64,
    pub drop_rate_pct: u32,
    pub max_net_delay_ms: u64,
    pub max_disk_delay_ms: u64,
}

impl SimConfig {
    pub fn default_for_seed(seed: u64) -> Self {
        Self {
            seed,
            num_nodes: 3,
            duration_ms: 14_000,
            enable_partitions: true,
            enable_crashes: true,
            enable_clock_drift: true,
            enable_curp_ops: true,
            enable_snapshots: true,
            enable_compaction_and_defrag: true,
            enable_quota_alarm_checks: false,
            quota_backend_bytes: 0,
            drop_rate_pct: 4,
            max_net_delay_ms: 25,
            max_disk_delay_ms: 25,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SimReport {
    pub seed: u64,
    pub total_ops: usize,
    pub completed_ops: usize,
    pub curp_fast_commits: usize,
    pub lease_reads: usize,
    pub read_index_reads: usize,
    pub elections_observed: u64,
    pub partitions_injected: usize,
    pub crashes_injected: usize,
    pub snapshots_full: usize,
    pub snapshots_delta: usize,
    pub compactions_applied: usize,
    pub defrags_applied: usize,
    pub nospace_rejections: usize,
    pub historical_revs_verified: usize,
    pub final_commit_index: LogIndex,
    pub final_kv_hash: u32,
}

/// Runs a complete deterministic fault-injection simulation for `cfg.seed`, verifying:
/// 1. Raft Election Safety (≤ 1 Leader per Term)
/// 2. Raft Log Matching (identical entries at matching `(index, term)`)
/// 3. State Machine Convergence across ALL nodes (latest AND every uncompacted historical rev!)
/// 4. Cold/Hot Tier Consistency (64-shard hot point index == BTreeMap + ColdLog on every node,
///    even after crashes discard unsynced cold writes and recover via Full+Delta snapshot + WAL!)
/// 5. Strict MVCC Revision Monotonicity & Historical Read Consistency
/// 6. CURP Fast-Path Durability across Leader Crashes & Partitions
/// 7. `NOSPACE` Quota Alarm enforcement & Compact + Defragment recovery (when enabled)
/// 8. Strict Linearizability (0 Wing & Gong / Porcupine violations)
pub fn run_simulation(cfg: SimConfig) -> Result<SimReport, String> {
    let mut rng = SmallRng::seed_from_u64(cfg.seed);
    let peers: Vec<NodeId> = (1..=(cfg.num_nodes as u64)).collect();

    let mut nodes: Vec<SimNode> = peers
        .iter()
        .map(|&id| {
            let mut rcfg = RaftConfig::new(id, peers.clone());
            rcfg.rng_seed = cfg.seed.wrapping_mul(31).wrapping_add(id * 997);
            rcfg.election_timeout_min_ms = 250;
            rcfg.election_timeout_max_ms = 500;
            rcfg.heartbeat_interval_ms = 40;
            rcfg.max_clock_drift_pct = 5;
            rcfg.lease_safety_margin_ms = 35;
            rcfg.lease_read_enabled = true;
            let rate = if cfg.enable_clock_drift {
                rng.gen_range(975_000..=1_025_000)
            } else {
                1_000_000
            };
            SimNode::new(rcfg, rate)
        })
        .collect();

    let mut blocked: FxHashMap<(NodeId, NodeId), bool> = FxHashMap::default();
    let mut net_queue: BinaryHeap<Reverse<InFlightNetMsg>> = BinaryHeap::new();
    let mut net_seq: u64 = 0;

    let mut leaders_by_term: FxHashMap<Term, NodeId> = FxHashMap::default();
    let mut history: Vec<HistoryEvent> = Vec::new();
    let mut curp_clients: FxHashMap<ProposeId, PendingCurpClient> = FxHashMap::default();
    let mut next_op_id: u64 = 1;
    let mut next_curp_seq: u64 = 1;

    let mut curp_fast_commits = 0usize;
    let mut lease_reads = 0usize;
    let mut read_index_reads = 0usize;
    let mut partitions_injected = 0usize;
    let mut crashes_injected = 0usize;
    let mut snapshots_full = 0usize;
    let mut snapshots_delta = 0usize;
    let mut compactions_applied = 0usize;
    let mut defrags_applied = 0usize;
    let mut nospace_rejections = 0usize;
    let mut recorded_revs: BTreeMap<i64, (Bytes, Option<Bytes>)> = BTreeMap::new();

    let keys: [Bytes; 4] = [
        Bytes::from_static(b"k0"),
        Bytes::from_static(b"k1"),
        Bytes::from_static(b"k2"),
        Bytes::from_static(b"k3"),
    ];

    let mut partition_heal_at: u64 = 0;
    let fault_end_ms = cfg.duration_ms.saturating_sub(3_500);

    let mut now_ms = 0u64;
    while now_ms <= cfg.duration_ms {
        // 1. Heal partitions & restart crashed nodes when timers expire.
        if partition_heal_at > 0 && now_ms >= partition_heal_at {
            blocked.clear();
            partition_heal_at = 0;
        }
        if now_ms >= fault_end_ms {
            blocked.clear();
            partition_heal_at = 0;
            for n in &mut nodes {
                if n.crashed {
                    n.restart(now_ms)?;
                }
            }
        } else {
            for n in &mut nodes {
                if n.crashed && now_ms >= n.restart_at_ms {
                    n.restart(now_ms)?;
                }
            }
        }

        // 2. Inject random faults during active fault window.
        if now_ms >= 800 && now_ms < fault_end_ms && now_ms % 600 == 0 {
            let roll: u32 = rng.gen_range(0..100);
            if cfg.enable_partitions && roll < 30 && partition_heal_at == 0 {
                let victim = peers[rng.gen_range(0..peers.len())];
                let asymmetric = rng.gen_bool(0.5);
                if asymmetric {
                    let other = peers
                        .iter()
                        .copied()
                        .find(|&p| p != victim)
                        .unwrap_or(victim);
                    blocked.insert((victim, other), true);
                } else {
                    for &p in &peers {
                        if p != victim {
                            blocked.insert((victim, p), true);
                            blocked.insert((p, victim), true);
                        }
                    }
                }
                partition_heal_at = now_ms + rng.gen_range(600..1_400);
                partitions_injected += 1;
            } else if cfg.enable_crashes && (30..55).contains(&roll) {
                let crashed_count = nodes.iter().filter(|n| n.crashed).count();
                if crashed_count == 0 {
                    let target_idx = if rng.gen_bool(0.6) {
                        nodes
                            .iter()
                            .position(|n| !n.crashed && n.core.is_leader())
                            .unwrap_or_else(|| rng.gen_range(0..nodes.len()))
                    } else {
                        rng.gen_range(0..nodes.len())
                    };
                    let down_ms = rng.gen_range(500..1_200);
                    nodes[target_idx].crash(now_ms + down_ms, &mut history);
                    crashes_injected += 1;
                }
            }
        }

        // 3. Deliver due network messages.
        while let Some(Reverse(top)) = net_queue.peek() {
            if top.deliver_at > now_ms {
                break;
            }
            let Some(Reverse(pkt)) = net_queue.pop() else {
                break;
            };
            if let Some(target) = nodes.iter_mut().find(|n| n.id == pkt.to) {
                if !target.crashed {
                    let lnow = target.local_now_ms(now_ms);
                    target.core.step(pkt.msg, lnow);
                }
            }
        }

        // 4. Complete due simulated slow-disk WAL batches.
        for n in &mut nodes {
            if n.crashed {
                continue;
            }
            let lnow = n.local_now_ms(now_ms);
            while let Some((done_at, _)) = n.disk_queue.front() {
                if *done_at > now_ms {
                    break;
                }
                if let Some((_, batch)) = n.disk_queue.pop_front() {
                    let batch_id = batch.batch_id;
                    n.disk.apply_batch(batch);
                    n.core.on_persisted(batch_id, lnow);
                }
            }
        }

        // 5. Tick all live nodes.
        for n in &mut nodes {
            if !n.crashed {
                let lnow = n.local_now_ms(now_ms);
                n.core.tick(lnow);
            }
        }

        // 6. Issue concurrent client workload during active phase.
        if now_ms >= 350 && now_ms < cfg.duration_ms.saturating_sub(1_800) && now_ms % 55 == 0 {
            if let Some(leader_idx) = nodes.iter().position(|n| !n.crashed && n.core.is_leader()) {
                let key = keys[rng.gen_range(0..keys.len())].clone();
                let op_roll: u32 = rng.gen_range(0..100);
                let op_id = next_op_id;
                next_op_id += 1;

                // Optional NOSPACE quota enforcement + automatic Compact/Defrag recovery cycle!
                let quota_exceeded = cfg.enable_quota_alarm_checks
                    && cfg.quota_backend_bytes > 0
                    && (nodes[leader_idx].mvcc.has_nospace_alarm()
                        || nodes[leader_idx].mvcc.approx_db_size() >= cfg.quota_backend_bytes);

                if quota_exceeded {
                    if !nodes[leader_idx].mvcc.has_nospace_alarm() {
                        let lnow = nodes[leader_idx].local_now_ms(now_ms);
                        let alarm_cmd = StateMachineCommand::Alarm {
                            action: AlarmAction::Activate,
                            member_id: nodes[leader_idx].id,
                            alarm: AlarmType::NoSpace,
                        };
                        let _ = nodes[leader_idx]
                            .core
                            .propose_batch(vec![(None, alarm_cmd.encode())], lnow);
                    }
                    nospace_rejections += 1;
                    // Periodically recover via Compact + Defragment + Alarm Deactivate!
                    if nospace_rejections % 3 == 0 {
                        let cur_rev = nodes[leader_idx].mvcc.current_revision();
                        let comp_rev = nodes[leader_idx].mvcc.compacted_revision();
                        if cur_rev > comp_rev + 1 {
                            let lnow = nodes[leader_idx].local_now_ms(now_ms);
                            let ccmd = StateMachineCommand::Compact { revision: cur_rev };
                            let _ = nodes[leader_idx]
                                .core
                                .propose_batch(vec![(None, ccmd.encode())], lnow);
                        }
                        // Crash-atomic defragment on all live nodes: rewrite -> snapshot -> reclaim!
                        for nd in &mut nodes {
                            if !nd.crashed && nd.mvcc.defragment_rewrite().is_ok() {
                                defrags_applied += 1;
                                take_sim_local_snapshot(
                                    nd,
                                    true,
                                    &mut snapshots_full,
                                    &mut snapshots_delta,
                                )?;
                            }
                        }
                        if nodes[leader_idx].mvcc.approx_db_size() < cfg.quota_backend_bytes {
                            let lnow = nodes[leader_idx].local_now_ms(now_ms);
                            let disarm = StateMachineCommand::Alarm {
                                action: AlarmAction::Deactivate,
                                member_id: 0,
                                alarm: AlarmType::NoSpace,
                            };
                            let _ = nodes[leader_idx]
                                .core
                                .propose_batch(vec![(None, disarm.encode())], lnow);
                        }
                    }
                } else if cfg.enable_compaction_and_defrag && op_roll >= 95 {
                    // Periodic MVCC Compact (retaining some recent history for historical reads!).
                    let n = &mut nodes[leader_idx];
                    let cur_rev = n.mvcc.current_revision();
                    let comp_rev = n.mvcc.compacted_revision();
                    if cur_rev > comp_rev + 6 {
                        let target = cur_rev - 4;
                        let cmd = StateMachineCommand::Compact { revision: target };
                        let lnow = n.local_now_ms(now_ms);
                        let _ = n.core.propose_batch(vec![(None, cmd.encode())], lnow);
                    }
                } else if cfg.enable_curp_ops && op_roll < 18 {
                    // CURP 1-RTT Fast Path Put (mix small hot & large cold values!)
                    let val = make_sim_value("cv", op_id, rng.gen_bool(0.35));
                    let pid = ProposeId {
                        client_id: 77,
                        seq_num: next_curp_seq,
                    };
                    next_curp_seq += 1;
                    let cmd = StateMachineCommand::Put(PutCmd {
                        key: key.clone(),
                        value: val.clone(),
                        lease: 0,
                        prev_kv: false,
                        ignore_value: false,
                        ignore_lease: false,
                    });
                    let encoded = cmd.encode();
                    let spans: SmallVec<[KeySpan; 2]> =
                        smallvec::smallvec![KeySpan::Single(key.clone())];
                    let mut saw_conflict = false;
                    let mut any_sent = false;
                    for n in &mut nodes {
                        if n.crashed {
                            continue;
                        }
                        any_sent = true;
                        let lnow = n.local_now_ms(now_ms);
                        let outcome =
                            n.core
                                .propose_curp(pid, encoded.clone(), spans.clone(), lnow);
                        if matches!(outcome, CurpProposeOutcome::Conflict { .. }) {
                            saw_conflict = true;
                        }
                    }
                    if any_sent {
                        curp_clients.insert(
                            pid,
                            PendingCurpClient {
                                op_id,
                                call_time: now_ms,
                                kind: OpKind::Put { key, value: val },
                                leader_fast_ok: false,
                                leader_term: None,
                                witness_terms: Vec::new(),
                                saw_conflict,
                                completed: false,
                            },
                        );
                    }
                } else if op_roll < 52 {
                    // Linearizable Get (exercises 0-RTT LeaseRead, ReadIndex fallback, and Cold/Hot reads!)
                    let n = &mut nodes[leader_idx];
                    let lnow = n.local_now_ms(now_ms);
                    let span = [KeySpan::Single(key.clone())];
                    if !n.core.spec_pool_conflicts(&span) {
                        match n.core.request_linearizable_read(lnow) {
                            Ok(LinearizableReadDecision::LeaseImmediate { read_index }) => {
                                lease_reads += 1;
                                if n.applied_index >= read_index {
                                    let val = read_key_value(&n.mvcc, &key);
                                    history.push(HistoryEvent {
                                        op_id,
                                        call_time: now_ms,
                                        return_time: now_ms,
                                        kind: OpKind::Get { key },
                                        result: OpResult::GetOk(val),
                                    });
                                } else {
                                    n.pending_read_apply.push((
                                        read_index,
                                        PendingClientOp {
                                            op_id,
                                            call_time: now_ms,
                                            kind: OpKind::Get { key },
                                        },
                                    ));
                                }
                            }
                            Ok(LinearizableReadDecision::ReadIndexPending { read_id }) => {
                                read_index_reads += 1;
                                n.pending_read_index.insert(
                                    read_id,
                                    PendingClientOp {
                                        op_id,
                                        call_time: now_ms,
                                        kind: OpKind::Get { key },
                                    },
                                );
                            }
                            Err(_) => {}
                        }
                    }
                } else if op_roll < 78 {
                    // Standard Raft Put (mix small inline & >48B cold ValueLog payloads!)
                    let val = make_sim_value("v", op_id, rng.gen_bool(0.4));
                    let cmd = StateMachineCommand::Put(PutCmd {
                        key: key.clone(),
                        value: val.clone(),
                        lease: 0,
                        prev_kv: false,
                        ignore_value: false,
                        ignore_lease: false,
                    });
                    let n = &mut nodes[leader_idx];
                    let lnow = n.local_now_ms(now_ms);
                    if let Ok(idxs) = n.core.propose_batch(vec![(None, cmd.encode())], lnow) {
                        n.pending_writes.insert(
                            idxs[0],
                            PendingClientOp {
                                op_id,
                                call_time: now_ms,
                                kind: OpKind::Put { key, value: val },
                            },
                        );
                    }
                } else if op_roll < 87 {
                    // Raft Delete
                    let cmd = StateMachineCommand::DeleteRange(DeleteRangeCmd {
                        key: key.clone(),
                        range_end: Bytes::new(),
                        prev_kv: false,
                    });
                    let n = &mut nodes[leader_idx];
                    let lnow = n.local_now_ms(now_ms);
                    if let Ok(idxs) = n.core.propose_batch(vec![(None, cmd.encode())], lnow) {
                        n.pending_writes.insert(
                            idxs[0],
                            PendingClientOp {
                                op_id,
                                call_time: now_ms,
                                kind: OpKind::Delete { key },
                            },
                        );
                    }
                } else {
                    // Raft Txn CAS (compare current value against expected -> swap!)
                    let n = &mut nodes[leader_idx];
                    let cur_guess = read_key_value(&n.mvcc, &key);
                    let new_val = make_sim_value("cas", op_id, rng.gen_bool(0.3));
                    let compare = match &cur_guess {
                        Some(exp) => CompareCmd {
                            op: CompareOp::Equal,
                            key: key.clone(),
                            range_end: Bytes::new(),
                            target: CompareTargetValue::Value(exp.clone()),
                        },
                        None => CompareCmd {
                            op: CompareOp::Equal,
                            key: key.clone(),
                            range_end: Bytes::new(),
                            target: CompareTargetValue::Version(0),
                        },
                    };
                    let txn = StateMachineCommand::Txn(TxnCmd {
                        compare: vec![compare],
                        success: vec![TxnOp::Put(PutCmd {
                            key: key.clone(),
                            value: new_val.clone(),
                            lease: 0,
                            prev_kv: false,
                            ignore_value: false,
                            ignore_lease: false,
                        })],
                        failure: vec![],
                    });
                    let lnow = n.local_now_ms(now_ms);
                    if let Ok(idxs) = n.core.propose_batch(vec![(None, txn.encode())], lnow) {
                        n.pending_writes.insert(
                            idxs[0],
                            PendingClientOp {
                                op_id,
                                call_time: now_ms,
                                kind: OpKind::Cas {
                                    key,
                                    expected: cur_guess,
                                    new_value: new_val,
                                },
                            },
                        );
                    }
                }
            }
        }

        // 7. Drain `Ready` from every live node: schedule disk/network, apply committed entries!
        for n in &mut nodes {
            if n.crashed {
                continue;
            }
            let ready = n.core.take_ready();

            if let Some(batch) = ready.persist {
                let delay = if cfg.max_disk_delay_ms == 0 {
                    0
                } else {
                    rng.gen_range(1..=cfg.max_disk_delay_ms)
                };
                let min_done = n.disk_queue.back().map_or(now_ms, |(t, _)| *t);
                n.disk_queue
                    .push_back((min_done.max(now_ms + delay), batch));
            }

            for out in ready.messages {
                if *blocked.get(&(n.id, out.to)).unwrap_or(&false) {
                    continue;
                }
                if cfg.drop_rate_pct > 0 && rng.gen_range(0..100) < cfg.drop_rate_pct {
                    continue;
                }
                let delay = if cfg.max_net_delay_ms == 0 {
                    1
                } else {
                    rng.gen_range(1..=cfg.max_net_delay_ms)
                };
                net_seq += 1;
                net_queue.push(Reverse(InFlightNetMsg {
                    deliver_at: now_ms + delay,
                    seq: net_seq,
                    to: out.to,
                    msg: out.msg.clone(),
                }));
                if rng.gen_range(0..100) == 0 {
                    net_seq += 1;
                    net_queue.push(Reverse(InFlightNetMsg {
                        deliver_at: now_ms + delay + rng.gen_range(1..10),
                        seq: net_seq,
                        to: out.to,
                        msg: out.msg,
                    }));
                }
            }

            if let Some((snap_idx, _snap_term, snap_data)) = ready.installed_snapshot {
                n.mvcc
                    .restore_snapshot(&snap_data)
                    .map_err(|e| format!("seed {}: snapshot restore failed: {e}", cfg.seed))?;
                n.applied_index = snap_idx;
                n.deltas_since_full = 0;
            }

            for entry in ready.committed_entries {
                if entry.index <= n.applied_index {
                    continue;
                }
                let prev_rev = n.mvcc.current_revision();
                let apply_res = if entry.data.is_empty() {
                    None
                } else {
                    let cmd = StateMachineCommand::decode(entry.data.clone())
                        .map_err(|e| format!("seed {}: cmd decode error: {e}", cfg.seed))?;
                    let is_compact = matches!(cmd, StateMachineCommand::Compact { .. });
                    let out = match n.mvcc.apply(&cmd) {
                        Ok(o) => o,
                        Err(MvccError::Compacted(_) | MvccError::FutureRev(_)) if is_compact => {
                            // Redundant concurrent Compact proposal is valid no-op in Raft.
                            n.applied_index = entry.index;
                            continue;
                        }
                        Err(e) => {
                            return Err(format!("seed {}: mvcc apply error: {e}", cfg.seed));
                        }
                    };
                    if out.revision < prev_rev {
                        return Err(format!(
                            "seed {}: MVCC revision went backwards ({prev_rev} -> {})",
                            cfg.seed, out.revision
                        ));
                    }
                    if is_compact {
                        compactions_applied += 1;
                    }
                    // Record committed key value at `out.revision` for historical linearizability check!
                    if out.revision > prev_rev {
                        for ev in &out.events {
                            let val_opt = match ev.kind {
                                retcd_mvcc::EventKind::Put => Some(ev.kv.value.clone()),
                                retcd_mvcc::EventKind::Delete => None,
                            };
                            recorded_revs
                                .entry(out.revision)
                                .or_insert_with(|| (ev.kv.key.clone(), val_opt));
                        }
                    }
                    Some(out.result)
                };
                n.applied_index = entry.index;

                if let Some(op) = n.pending_writes.remove(&entry.index) {
                    let op_res = match (&op.kind, apply_res.as_ref()) {
                        (OpKind::Put { .. }, Some(CommandResult::Put(_))) => OpResult::PutOk,
                        (OpKind::Delete { .. }, Some(CommandResult::DeleteRange(d))) => {
                            OpResult::DeleteOk(d.deleted)
                        }
                        (OpKind::Cas { .. }, Some(CommandResult::Txn(t))) => {
                            OpResult::CasOk(t.succeeded)
                        }
                        _ => OpResult::Indeterminate,
                    };
                    history.push(HistoryEvent {
                        op_id: op.op_id,
                        call_time: op.call_time,
                        return_time: now_ms,
                        kind: op.kind,
                        result: op_res,
                    });
                }

                if let Some(pid) = entry.propose_id {
                    if let Some(cc) = curp_clients.get_mut(&pid) {
                        if !cc.completed {
                            cc.completed = true;
                            history.push(HistoryEvent {
                                op_id: cc.op_id,
                                call_time: cc.call_time,
                                return_time: now_ms,
                                kind: cc.kind.clone(),
                                result: OpResult::PutOk,
                            });
                        }
                    }
                }
            }

            // Resolve ReadIndex barriers
            for (read_id, read_idx) in ready.ready_reads {
                if let Some(op) = n.pending_read_index.remove(&read_id) {
                    n.pending_read_apply.push((read_idx, op));
                }
            }

            // Complete reads whose required applied_index has been reached
            let applied = n.applied_index;
            let mut still_waiting = Vec::new();
            for (req_idx, op) in n.pending_read_apply.drain(..) {
                if applied >= req_idx {
                    let val = read_key_value(&n.mvcc, op.kind.key());
                    history.push(HistoryEvent {
                        op_id: op.op_id,
                        call_time: op.call_time,
                        return_time: now_ms,
                        kind: op.kind,
                        result: OpResult::GetOk(val),
                    });
                } else {
                    still_waiting.push((req_idx, op));
                }
            }
            n.pending_read_apply = still_waiting;

            // Process CURP 1-RTT FastAcks
            let fast_quorum = (cfg.num_nodes - 1) / 2 + ((cfg.num_nodes - 1) / 4) + 1;
            for ack in ready.curp_fast_acks {
                if let Some(cc) = curp_clients.get_mut(&ack.id) {
                    if cc.completed || cc.saw_conflict {
                        continue;
                    }
                    if ack.is_leader {
                        cc.leader_fast_ok = true;
                        cc.leader_term = Some(ack.term);
                    } else {
                        cc.witness_terms.push(ack.term);
                    }
                    if cc.leader_fast_ok {
                        if let Some(lt) = cc.leader_term {
                            let w_ok = cc.witness_terms.iter().filter(|&&t| t == lt).count();
                            if 1 + w_ok >= fast_quorum {
                                cc.completed = true;
                                curp_fast_commits += 1;
                                history.push(HistoryEvent {
                                    op_id: cc.op_id,
                                    call_time: cc.call_time,
                                    return_time: now_ms,
                                    kind: cc.kind.clone(),
                                    result: OpResult::PutOk,
                                });
                            }
                        }
                    }
                }
            }

            if !n.core.is_leader() && !n.pending_writes.is_empty() {
                for (_, op) in n.pending_writes.drain() {
                    history.push(HistoryEvent {
                        op_id: op.op_id,
                        call_time: op.call_time,
                        return_time: u64::MAX,
                        kind: op.kind,
                        result: OpResult::Indeterminate,
                    });
                }
                n.pending_read_index.clear();
            }

            // Periodic staggered incremental local snapshots (Full + Delta chains!) + optional Defrag!
            if cfg.enable_snapshots
                && n.applied_index >= n.core.snapshot_index() + 18
                && rng.gen_range(0..140) == 0
            {
                let force_full = n.disk.local_base_snapshot.is_none() || n.deltas_since_full >= 3;
                take_sim_local_snapshot(n, force_full, &mut snapshots_full, &mut snapshots_delta)?;
            } else if cfg.enable_compaction_and_defrag
                && n.applied_index > n.core.snapshot_index()
                && rng.gen_range(0..600) == 0
                && n.mvcc.defragment_rewrite().is_ok()
            {
                defrags_applied += 1;
                take_sim_local_snapshot(n, true, &mut snapshots_full, &mut snapshots_delta)?;
            }
        }

        // 8. Check INVARIANT 1: Election Safety (<= 1 leader per term).
        for n in &nodes {
            if !n.crashed && n.core.role() == Role::Leader {
                let term = n.core.term();
                if let Some(&prev_leader) = leaders_by_term.get(&term) {
                    if prev_leader != n.id {
                        return Err(format!(
                            "seed {}: ELECTION SAFETY VIOLATION in term {term}: nodes {prev_leader} and {} both leaders!",
                            cfg.seed, n.id
                        ));
                    }
                } else {
                    leaders_by_term.insert(term, n.id);
                }
            }
        }

        // 9. Check INVARIANT 2: Log Matching across live nodes.
        for i in 0..nodes.len() {
            if nodes[i].crashed {
                continue;
            }
            for j in (i + 1)..nodes.len() {
                if nodes[j].crashed {
                    continue;
                }
                let start = nodes[i]
                    .core
                    .snapshot_index()
                    .max(nodes[j].core.snapshot_index())
                    + 1;
                let end = nodes[i]
                    .core
                    .last_log_index()
                    .min(nodes[j].core.last_log_index());
                for idx in start..=end {
                    if let (Some(e1), Some(e2)) = (
                        nodes[i].core.log_entry_at(idx),
                        nodes[j].core.log_entry_at(idx),
                    ) {
                        if e1.term == e2.term && e1.data != e2.data {
                            return Err(format!(
                                "seed {}: LOG MATCHING VIOLATION at index {idx} term {}",
                                cfg.seed, e1.term
                            ));
                        }
                    }
                }
            }
        }

        now_ms += 5;
    }

    for n in &mut nodes {
        for (_, op) in n.pending_writes.drain() {
            history.push(HistoryEvent {
                op_id: op.op_id,
                call_time: op.call_time,
                return_time: u64::MAX,
                kind: op.kind,
                result: OpResult::Indeterminate,
            });
        }
    }
    for (_, cc) in curp_clients {
        if !cc.completed {
            history.push(HistoryEvent {
                op_id: cc.op_id,
                call_time: cc.call_time,
                return_time: u64::MAX,
                kind: cc.kind,
                result: OpResult::Indeterminate,
            });
        }
    }

    // 10. Check INVARIANT 3: State Machine Convergence (latest + EVERY uncompacted historical rev!)
    let base_commit = nodes[0].core.commit_index();
    let (base_hash, base_rev, base_comp) = nodes[0]
        .mvcc
        .hash_kv(0)
        .map_err(|e| format!("seed {}: hash_kv failed: {e}", cfg.seed))?;
    for n in &nodes[1..] {
        if n.applied_index != nodes[0].applied_index {
            return Err(format!(
                "seed {}: nodes did not converge! node 1 applied={}, node {} applied={}",
                cfg.seed, nodes[0].applied_index, n.id, n.applied_index
            ));
        }
        let (h, rev, comp) = n
            .mvcc
            .hash_kv(0)
            .map_err(|e| format!("seed {}: hash_kv failed: {e}", cfg.seed))?;
        if h != base_hash || rev != base_rev || comp != base_comp {
            return Err(format!(
                "seed {}: STATE MACHINE DIVERGENCE! node 1 hash={base_hash} rev={base_rev} comp={base_comp}, node {} hash={h} rev={rev} comp={comp}",
                cfg.seed, n.id
            ));
        }
    }

    // Verify cold/hot consistency (64-shard fast point index == ordered BTreeMap+ColdLog) on EVERY node!
    for n in &nodes {
        for k in &keys {
            let (_, fast_val) = n
                .mvcc
                .fast_point_read_slice(k)
                .map_err(|e| format!("seed {}: fast_point_read error: {e}", cfg.seed))?;
            let btree_val = read_key_value(&n.mvcc, k);
            if fast_val.map(|kv| kv.value) != btree_val {
                return Err(format!(
                    "seed {}: COLD/HOT SHARD MISMATCH on node {} key {:?}",
                    cfg.seed, n.id, k
                ));
            }
        }
    }

    // Verify historical MVCC read consistency across ALL 3 nodes for every uncompacted revision!
    let mut historical_revs_verified = 0usize;
    let start_check_rev = base_comp.max(1);
    for rev in start_check_rev..=base_rev {
        let (h0, _, _) = nodes[0].mvcc.hash_kv(rev).map_err(|e| {
            format!(
                "seed {}: historical hash_kv({rev}) failed on node 1: {e}",
                cfg.seed
            )
        })?;
        for n in &nodes[1..] {
            let (hn, _, _) = n.mvcc.hash_kv(rev).map_err(|e| {
                format!(
                    "seed {}: historical hash_kv({rev}) failed on node {}: {e}",
                    cfg.seed, n.id
                )
            })?;
            if hn != h0 {
                return Err(format!(
                    "seed {}: HISTORICAL MVCC DIVERGENCE at rev={rev}! node 1 hash={h0}, node {} hash={hn}",
                    cfg.seed, n.id
                ));
            }
        }
        if let Some((ref k, ref expected_val)) = recorded_revs.get(&rev) {
            let got = read_key_value_at_rev(&nodes[0].mvcc, k, rev)?;
            if &got != expected_val {
                return Err(format!(
                    "seed {}: HISTORICAL READ MISMATCH at rev={rev} key={:?}: expected={:?}, got={:?}",
                    cfg.seed, k, expected_val, got
                ));
            }
        }
        historical_revs_verified += 1;
    }

    // 11. Check INVARIANT 4: Strict Linearizability over the entire concurrent fault history!
    if let Err(v) = check_linearizable(&history) {
        let mut diag = format!("seed {}: {}\n", cfg.seed, v.message);
        let mut key_ops: Vec<&HistoryEvent> =
            history.iter().filter(|e| e.kind.key() == &v.key).collect();
        key_ops.sort_by_key(|e| (e.call_time, e.return_time, e.op_id));
        for e in key_ops {
            diag.push_str(&format!(
                "  op={} [{}..={}] {:?} => {:?}\n",
                e.op_id, e.call_time, e.return_time, e.kind, e.result
            ));
        }
        return Err(diag);
    }

    let completed_ops = history
        .iter()
        .filter(|e| e.result != OpResult::Indeterminate)
        .count();

    Ok(SimReport {
        seed: cfg.seed,
        total_ops: history.len(),
        completed_ops,
        curp_fast_commits,
        lease_reads,
        read_index_reads,
        elections_observed: leaders_by_term.len() as u64,
        partitions_injected,
        crashes_injected,
        snapshots_full,
        snapshots_delta,
        compactions_applied,
        defrags_applied,
        nospace_rejections,
        historical_revs_verified,
        final_commit_index: base_commit,
        final_kv_hash: base_hash,
    })
}

fn take_sim_local_snapshot(
    n: &mut SimNode,
    force_full: bool,
    snapshots_full: &mut usize,
    snapshots_delta: &mut usize,
) -> Result<(), String> {
    let snap_idx = n.applied_index;
    if !force_full && snap_idx <= n.core.snapshot_index() {
        return Ok(());
    }
    let snap_term = n
        .core
        .log_entry_at(snap_idx)
        .map_or(n.core.term(), |e| e.term);
    let is_full =
        force_full || n.disk.local_base_snapshot.is_none() || n.mvcc.should_take_full_snapshot();
    let captured = if is_full {
        n.mvcc
            .snapshot_local_full()
            .map_err(|e| format!("node {} local full snap failed: {e}", n.id))?
    } else {
        n.mvcc
            .snapshot_local_delta()
            .map_err(|e| format!("node {} local delta snap failed: {e}", n.id))?
    };

    let curp_ids = n.core.committed_curp_snapshot_ids();
    let portable_app = n.mvcc.snapshot_bytes();
    let portable_env = if snap_idx > n.core.snapshot_index() {
        match n.core.install_local_snapshot(snap_idx, portable_app) {
            Some(env) => env,
            None => encode_snapshot_envelope(&curp_ids, &n.mvcc.snapshot_bytes()),
        }
    } else {
        let env = encode_snapshot_envelope(&curp_ids, &portable_app);
        n.core.set_snapshot_blob(snap_idx, snap_term, env.clone());
        env
    };
    let (env_pids, _) = decode_snapshot_envelope(&portable_env);
    let local_env = encode_snapshot_envelope(&env_pids, &captured.data);
    if is_full {
        n.disk.local_base_snapshot = Some((snap_idx, snap_term, local_env));
        n.disk.local_deltas.clear();
        n.deltas_since_full = 0;
        *snapshots_full += 1;
    } else {
        n.disk.local_deltas.push((snap_idx, snap_term, local_env));
        n.deltas_since_full += 1;
        *snapshots_delta += 1;
    }
    n.disk.portable_snapshot = Some((snap_idx, snap_term, portable_env));
    n.disk.entries = n.disk.entries.split_off(&(snap_idx + 1));
    // Updating pins triggers deferred GC of all obsolete pre-defrag/compacted cold segments!
    n.mvcc
        .set_pinned_snapshot_segs(captured.referenced_cold_segs);
    Ok(())
}

fn make_sim_value(prefix: &str, op_id: u64, large: bool) -> Bytes {
    if large {
        // Exceeds 48B threshold to exercise cold ValueLog spilling & CRC32C reads!
        Bytes::from(format!("{prefix}-cold-{op_id:06}-{}", "X".repeat(64)))
    } else {
        Bytes::from(format!("{prefix}-{op_id}"))
    }
}

fn read_key_value(mvcc: &MvccStore, key: &Bytes) -> Option<Bytes> {
    read_key_value_at_rev(mvcc, key, 0).ok().flatten()
}

fn read_key_value_at_rev(
    mvcc: &MvccStore,
    key: &Bytes,
    revision: i64,
) -> Result<Option<Bytes>, String> {
    let out = mvcc
        .range(&RangeCmd {
            key: key.clone(),
            range_end: Bytes::new(),
            limit: 0,
            revision,
            sort_order: 0,
            sort_target: 0,
            keys_only: false,
            count_only: false,
            min_mod_revision: 0,
            max_mod_revision: 0,
            min_create_revision: 0,
            max_create_revision: 0,
        })
        .map_err(|e| format!("range rev={revision} failed: {e}"))?;
    Ok(out.kvs.first().map(|kv| kv.value.clone()))
}

#[allow(dead_code)]
fn _ensure_key_range_linked(_r: KeyRange) {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Permanent regression test for DST seed 6: CURP spec_pool resurrection after
    /// snapshot compaction + witness crash/partition + re-election.
    #[test]
    fn regression_seed_6_curp_snapshot_no_resurrection() {
        let rep = run_simulation(SimConfig::default_for_seed(6))
            .unwrap_or_else(|err| panic!("regression seed 6 failed: {err}"));
        assert!(rep.completed_ops > 50);
    }

    /// Permanent regression test for DST seed 56: pipelined empty heartbeat on follower
    /// must never acknowledge `match_index > persisted_index` before WAL fsync completes.
    #[test]
    fn regression_seed_56_follower_heartbeat_never_acks_unpersisted() {
        let rep = run_simulation(SimConfig::default_for_seed(56))
            .unwrap_or_else(|err| panic!("regression seed 56 failed: {err}"));
        assert!(rep.completed_ops > 50);
    }

    /// Permanent regression test for DST seed 16: Compact landing inside an earlier cold
    /// history chunk while later cold chunks remain must preserve strict `cold_chunks < hot` order.
    #[test]
    fn regression_seed_16_compact_boundary_cold_chunk_ordering() {
        let rep = run_simulation(SimConfig::default_for_seed(16))
            .unwrap_or_else(|err| panic!("regression seed 16 failed: {err}"));
        assert!(rep.historical_revs_verified > 0);
    }

    /// Permanent regression test for DST seed 1009: crash-atomic Defragment must keep
    /// pre-defrag cold segments until post-defrag snapshot commits, even at unchanged applied_index.
    #[test]
    fn regression_seed_1009_defrag_crash_atomic_snapshot_pin() {
        let mut cfg = SimConfig::default_for_seed(1009);
        cfg.enable_quota_alarm_checks = true;
        cfg.quota_backend_bytes = 2500;
        cfg.duration_ms = 12_000;
        let rep =
            run_simulation(cfg).unwrap_or_else(|err| panic!("regression seed 1009 failed: {err}"));
        assert!(rep.defrags_applied > 0);
    }

    /// Deterministic test verifying `NOSPACE` quota alarm activation, write rejection,
    /// Compact + Defragment space reclamation, alarm disarm, and full cluster convergence!
    #[test]
    fn dst_nospace_quota_alarm_compact_defrag_recovery() {
        let mut total_rejections = 0usize;
        let mut total_defrags = 0usize;
        for seed in 1001..=1020u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.enable_quota_alarm_checks = true;
            cfg.quota_backend_bytes = 2500;
            cfg.duration_ms = 12_000;
            let rep = run_simulation(cfg)
                .unwrap_or_else(|err| panic!("quota DST seed {seed} failed: {err}"));
            total_rejections += rep.nospace_rejections;
            total_defrags += rep.defrags_applied;
        }
        println!(
            "QUOTA DST PASSED 20/20 seeds! nospace_rejections={total_rejections}, defrags={total_defrags}"
        );
        assert!(
            total_rejections > 0,
            "expected NOSPACE quota rejections across 20 quota seeds"
        );
        assert!(
            total_defrags > 0,
            "expected defragment recoveries across 20 quota seeds"
        );
    }

    #[test]
    fn dst_320_seeds_fault_injection_cold_tier_and_linearizability() {
        let mut total_ops = 0usize;
        let mut total_curp_fast = 0usize;
        let mut total_lease_reads = 0usize;
        let mut total_partitions = 0usize;
        let mut total_crashes = 0usize;
        let mut total_snaps_full = 0usize;
        let mut total_snaps_delta = 0usize;
        let mut total_compacts = 0usize;
        let mut total_defrags = 0usize;
        let mut total_hist_revs = 0usize;

        for seed in 1..=320u64 {
            let cfg = SimConfig::default_for_seed(seed);
            let rep = run_simulation(cfg).unwrap_or_else(|err| panic!("DST FAILED: {err}"));
            assert!(
                rep.completed_ops > 0,
                "seed {seed} made zero progress (completed_ops == 0)"
            );
            total_ops += rep.completed_ops;
            total_curp_fast += rep.curp_fast_commits;
            total_lease_reads += rep.lease_reads;
            total_partitions += rep.partitions_injected;
            total_crashes += rep.crashes_injected;
            total_snaps_full += rep.snapshots_full;
            total_snaps_delta += rep.snapshots_delta;
            total_compacts += rep.compactions_applied;
            total_defrags += rep.defrags_applied;
            total_hist_revs += rep.historical_revs_verified;
        }

        println!(
            "DST PASSED 320/320 seeds! completed_ops={total_ops}, curp_fast_commits={total_curp_fast}, \
             lease_reads={total_lease_reads}, partitions={total_partitions}, crashes={total_crashes}, \
             full_snaps={total_snaps_full}, delta_snaps={total_snaps_delta}, compacts={total_compacts}, \
             defrags={total_defrags}, hist_revs_verified={total_hist_revs}"
        );
        assert!(total_curp_fast > 100);
        assert!(total_lease_reads > 1000);
        assert!(total_partitions > 100);
        assert!(total_crashes > 80);
        assert!(total_snaps_full > 100);
        assert!(total_snaps_delta > 100);
        assert!(total_compacts > 100);
        assert!(total_defrags > 50);
        assert!(total_hist_revs > 1000);
    }
}
