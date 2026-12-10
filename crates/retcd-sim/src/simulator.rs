use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, VecDeque};

use bytes::Bytes;
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use retcd_consensus::{
    decode_snapshot_envelope, CurpProposeOutcome, HardState, KeySpan, LinearizableReadDecision,
    LogEntry, LogIndex, NodeId, PersistBatch, ProposeId, RaftConfig, RaftCore, RaftMessage, Role,
    SpecEntry, Term,
};
use retcd_mvcc::{
    CommandResult, CompareCmd, CompareOp, CompareTargetValue, DeleteRangeCmd, KeyRange, MvccStore,
    PutCmd, RangeCmd, StateMachineCommand, TxnCmd, TxnOp,
};
use rustc_hash::FxHashMap;
use smallvec::SmallVec;

use crate::linearizability::{check_linearizable, HistoryEvent, OpKind, OpResult};

/// Simulated durable disk for one node (survives node crash & restart).
#[derive(Debug, Default)]
struct SimDisk {
    hard_state: Option<HardState>,
    entries: BTreeMap<LogIndex, LogEntry>,
    snapshot: Option<(LogIndex, Term, Bytes)>,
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
            self.snapshot = Some((idx, term, data));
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

struct SimNode {
    id: NodeId,
    cfg: RaftConfig,
    core: RaftCore,
    mvcc: MvccStore,
    disk: SimDisk,
    applied_index: LogIndex,
    crashed: bool,
    restart_at_ms: u64,
    /// Per-node clock rate in parts-per-million relative to 1_000_000 (e.g. ±20_000 = ±2%).
    clock_rate_ppm: u64,
    /// Pending WAL persistence batches queued on simulated slow disk.
    disk_queue: VecDeque<(u64, PersistBatch)>,
    /// Pending client writes indexed by assigned Raft log index.
    pending_writes: FxHashMap<LogIndex, PendingClientOp>,
    /// Pending linearizable reads waiting on ReadIndex confirmation.
    pending_read_index: FxHashMap<u64, PendingClientOp>,
    /// Pending linearizable reads waiting on `applied_index >= read_index`.
    pending_read_apply: Vec<(LogIndex, PendingClientOp)>,
}

impl SimNode {
    fn new(cfg: RaftConfig, clock_rate_ppm: u64) -> Self {
        let core = RaftCore::new(cfg.clone(), 0, None, None, Vec::new(), Vec::new());
        Self {
            id: cfg.node_id,
            cfg,
            core,
            mvcc: MvccStore::new(),
            disk: SimDisk::default(),
            applied_index: 0,
            crashed: false,
            restart_at_ms: 0,
            clock_rate_ppm,
            disk_queue: VecDeque::new(),
            pending_writes: FxHashMap::default(),
            pending_read_index: FxHashMap::default(),
            pending_read_apply: Vec::new(),
        }
    }

    #[inline]
    fn local_now_ms(&self, global_ms: u64) -> u64 {
        (global_ms.saturating_mul(self.clock_rate_ppm)) / 1_000_000
    }

    fn crash(&mut self, restart_at_ms: u64, history: &mut Vec<HistoryEvent>) {
        self.crashed = true;
        self.restart_at_ms = restart_at_ms;
        // All volatile un-fsynced disk batches are LOST on crash!
        self.disk_queue.clear();
        // Any in-flight client ops on this node become Indeterminate.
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

    fn restart(&mut self, global_ms: u64) {
        self.crashed = false;
        self.mvcc = MvccStore::new();
        let snap = self.disk.snapshot.clone();
        if let Some((idx, _, ref blob)) = snap {
            let (_pids, app_data) = decode_snapshot_envelope(blob);
            self.mvcc
                .restore_snapshot(&app_data)
                .expect("restore sim snap");
            self.applied_index = idx;
        } else {
            self.applied_index = 0;
        }
        let entries: Vec<LogEntry> = self.disk.entries.values().cloned().collect();
        let curp_specs: Vec<SpecEntry> = self.disk.curp_specs.values().cloned().collect();
        let local_ms = self.local_now_ms(global_ms);
        self.core = RaftCore::new(
            self.cfg.clone(),
            local_ms,
            self.disk.hard_state,
            snap,
            entries,
            curp_specs,
        );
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
    pub snapshots_taken: usize,
    pub final_commit_index: LogIndex,
    pub final_kv_hash: u32,
}

/// Runs a complete deterministic fault-injection simulation for `cfg.seed`, verifying:
/// 1. Raft Election Safety (≤ 1 Leader per Term)
/// 2. Raft Log Matching (identical entries at matching `(index, term)`)
/// 3. State Machine Safety & Convergence (identical `MvccStore::hash_kv` on all nodes)
/// 4. Strict MVCC Revision Monotonicity
/// 5. CURP Fast-Path Durability across Leader Crashes & Partitions
/// 6. Strict Linearizability (0 Wing & Gong / Porcupine violations)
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
            // Inject per-node monotonic clock drift within ±2.5% (well inside 5% guard).
            let rate = if cfg.enable_clock_drift {
                rng.gen_range(975_000..=1_025_000)
            } else {
                1_000_000
            };
            SimNode::new(rcfg, rate)
        })
        .collect();

    // Directed link block matrix for symmetric & asymmetric partitions.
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
    let mut snapshots_taken = 0usize;

    let keys: [Bytes; 4] = [
        Bytes::from_static(b"k0"),
        Bytes::from_static(b"k1"),
        Bytes::from_static(b"k2"),
        Bytes::from_static(b"k3"),
    ];

    let mut partition_heal_at: u64 = 0;
    let fault_end_ms = cfg.duration_ms.saturating_sub(3_500);

    // Discrete virtual-time simulation loop (5ms ticks).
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
                    n.restart(now_ms);
                }
            }
        } else {
            for n in &mut nodes {
                if n.crashed && now_ms >= n.restart_at_ms {
                    n.restart(now_ms);
                }
            }
        }

        // 2. Inject random faults during active fault window.
        if now_ms >= 800 && now_ms < fault_end_ms && now_ms % 600 == 0 {
            let roll: u32 = rng.gen_range(0..100);
            if cfg.enable_partitions && roll < 30 && partition_heal_at == 0 {
                // Inject either symmetric isolate-1 or asymmetric 1-way drop!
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
                // Crash at most 1 node at a time in a 3-node cluster so quorum remains possible.
                let crashed_count = nodes.iter().filter(|n| n.crashed).count();
                if crashed_count == 0 {
                    // Prefer crashing the current leader 60% of the time!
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

        // 6. Issue concurrent client workload during active phase (up to fault_end_ms + 1500ms).
        if now_ms >= 350 && now_ms < cfg.duration_ms.saturating_sub(1_800) && now_ms % 55 == 0 {
            if let Some(leader_idx) = nodes.iter().position(|n| !n.crashed && n.core.is_leader()) {
                let key = keys[rng.gen_range(0..keys.len())].clone();
                let op_roll: u32 = rng.gen_range(0..100);
                let op_id = next_op_id;
                next_op_id += 1;

                if cfg.enable_curp_ops && op_roll < 20 {
                    // CURP 1-RTT Fast Path Put broadcasted to ALL live reachable nodes!
                    let val = Bytes::from(format!("cv-{op_id}"));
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
                } else if op_roll < 55 {
                    // Linearizable Get (tests 0-RTT LeaseRead AND ReadIndex fallback!)
                    let n = &mut nodes[leader_idx];
                    let lnow = n.local_now_ms(now_ms);
                    // Only serve read when no conflicting uncommitted CURP entry sits in spec_pool
                    // (matching RetcdNode's read-your-writes guard!).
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
                } else if op_roll < 80 {
                    // Standard Raft Put
                    let val = Bytes::from(format!("v-{op_id}"));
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
                } else if op_roll < 90 {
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
                    let new_val = Bytes::from(format!("cas-{op_id}"));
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
                // FIFO disk queue (never completes earlier than previous batch)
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
                // Occasional duplicate packet (1%)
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
                    let out = n
                        .mvcc
                        .apply(&cmd)
                        .map_err(|e| format!("seed {}: mvcc apply error: {e}", cfg.seed))?;
                    if out.revision < prev_rev {
                        return Err(format!(
                            "seed {}: MVCC revision went backwards ({prev_rev} -> {})",
                            cfg.seed, out.revision
                        ));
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

                // If a CURP slow-path op just committed via Raft and wasn't fast-acked yet, complete it!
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

            // Process CURP 1-RTT FastAcks (local WAL fsync finished on Leader or Witness!)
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

            // If node stepped down, convert stale pending writes to Indeterminate.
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

            // Occasional local snapshot to exercise InstallSnapshot recovery!
            if cfg.enable_snapshots
                && n.applied_index >= n.core.snapshot_index() + 25
                && rng.gen_range(0..200) == 0
            {
                let snap_idx = n.applied_index;
                let snap_term = n
                    .core
                    .log_entry_at(snap_idx)
                    .map_or(n.core.term(), |e| e.term);
                let app_data = n.mvcc.snapshot_bytes();
                if let Some(enveloped) = n.core.install_local_snapshot(snap_idx, app_data) {
                    n.disk.snapshot = Some((snap_idx, snap_term, enveloped));
                    n.disk.entries = n.disk.entries.split_off(&(snap_idx + 1));
                    snapshots_taken += 1;
                }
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

    // Any remaining uncompleted in-flight ops at end of simulation become Indeterminate.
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

    // 10. Check INVARIANT 3: State Machine Convergence after healing!
    let base_commit = nodes[0].core.commit_index();
    let (base_hash, base_rev, _) = nodes[0]
        .mvcc
        .hash_kv(0)
        .map_err(|e| format!("seed {}: hash_kv failed: {e}", cfg.seed))?;
    for n in &nodes[1..] {
        if n.applied_index != nodes[0].applied_index {
            let mut info = format!(
                "seed {}: nodes did not converge! node 1 applied={}, node {} applied={}\n",
                cfg.seed, nodes[0].applied_index, n.id, n.applied_index
            );
            for nd in &nodes {
                info.push_str(&format!(
                    "  node {} role={:?} term={} leader={:?} commit={} applied={} snap={} last_log={} persisted={} crashed={} disk_q={} prog={:?}\n",
                    nd.id,
                    nd.core.role(),
                    nd.core.term(),
                    nd.core.leader_id(),
                    nd.core.commit_index(),
                    nd.applied_index,
                    nd.core.snapshot_index(),
                    nd.core.last_log_index(),
                    nd.core.persisted_index(),
                    nd.crashed,
                    nd.disk_queue.len(),
                    nd.core.debug_progress(),
                ));
            }
            return Err(info);
        }
        let (h, rev, _) = n
            .mvcc
            .hash_kv(0)
            .map_err(|e| format!("seed {}: hash_kv failed: {e}", cfg.seed))?;
        if h != base_hash || rev != base_rev {
            return Err(format!(
                "seed {}: STATE MACHINE DIVERGENCE! node 1 hash={base_hash} rev={base_rev}, node {} hash={h} rev={rev}",
                cfg.seed, n.id
            ));
        }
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
        snapshots_taken,
        final_commit_index: base_commit,
        final_kv_hash: base_hash,
    })
}

fn read_key_value(mvcc: &MvccStore, key: &Bytes) -> Option<Bytes> {
    let out = mvcc
        .range(&RangeCmd {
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
        .ok()?;
    out.kvs.first().map(|kv| kv.value.clone())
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

    #[test]
    fn dst_120_seeds_fault_injection_and_linearizability() {
        let mut total_ops = 0usize;
        let mut total_curp_fast = 0usize;
        let mut total_lease_reads = 0usize;
        let mut total_partitions = 0usize;
        let mut total_crashes = 0usize;
        let mut total_snapshots = 0usize;

        for seed in 1..=120u64 {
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
            total_snapshots += rep.snapshots_taken;
        }

        println!(
            "DST PASSED 120/120 seeds! completed_ops={total_ops}, curp_fast_commits={total_curp_fast}, \
             lease_reads={total_lease_reads}, partitions={total_partitions}, crashes={total_crashes}, \
             snapshots={total_snapshots}"
        );
        assert!(
            total_curp_fast > 50,
            "expected CURP fast commits across 120 seeds"
        );
        assert!(
            total_lease_reads > 500,
            "expected LeaseRead hits across 120 seeds"
        );
        assert!(
            total_partitions > 50,
            "expected partitions injected across 120 seeds"
        );
        assert!(
            total_crashes > 30,
            "expected node crashes injected across 120 seeds"
        );
    }
}
