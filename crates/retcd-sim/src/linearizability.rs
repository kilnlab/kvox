use bytes::Bytes;
use rustc_hash::{FxHashMap, FxHashSet};

/// Single-key KV operation recorded in a concurrent execution history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpKind {
    Put {
        key: Bytes,
        value: Bytes,
    },
    Get {
        key: Bytes,
    },
    Delete {
        key: Bytes,
    },
    Cas {
        key: Bytes,
        expected: Option<Bytes>,
        new_value: Bytes,
    },
}

impl OpKind {
    pub fn key(&self) -> &Bytes {
        match self {
            Self::Put { key, .. }
            | Self::Get { key }
            | Self::Delete { key }
            | Self::Cas { key, .. } => key,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpResult {
    PutOk,
    GetOk(Option<Bytes>),
    DeleteOk(i64),
    CasOk(bool),
    /// Request timed out or crashed in-flight: may or may not have taken effect
    /// at any linearization point at or after `call_time`.
    Indeterminate,
}

#[derive(Debug, Clone)]
pub struct HistoryEvent {
    pub op_id: u64,
    pub call_time: u64,
    pub return_time: u64,
    pub kind: OpKind,
    pub result: OpResult,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinearizabilityViolation {
    pub key: Bytes,
    pub message: String,
}

/// Wing & Gong / Porcupine-style exact linearizability checker.
///
/// Exploits single-key commutativity to partition histories by key, then performs
/// memoized DFS over minimal-return-time active intervals (respecting strict
/// real-time precedence `e1.return_time < e2.call_time => e1 < e2`).
pub fn check_linearizable(events: &[HistoryEvent]) -> Result<(), LinearizabilityViolation> {
    let mut by_key: FxHashMap<Bytes, Vec<HistoryEvent>> = FxHashMap::default();
    for ev in events {
        by_key
            .entry(ev.kind.key().clone())
            .or_default()
            .push(ev.clone());
    }

    for (key, mut key_events) in by_key {
        key_events.sort_by_key(|e| (e.call_time, e.return_time, e.op_id));
        let (ok, explored, max_done, req_cnt) = check_single_key(&key_events);
        if !ok {
            let reason = if explored > 500_000 {
                format!(
                    "search budget exceeded ({explored} states, reached {max_done}/{req_cnt} ops)"
                )
            } else {
                format!(
                    "NOT linearizable (explored {explored} states, reached {max_done}/{req_cnt} ops)"
                )
            };
            return Err(LinearizabilityViolation {
                key: key.clone(),
                message: format!(
                    "history of {} operations on key {:?}: {reason}",
                    key_events.len(),
                    String::from_utf8_lossy(&key)
                ),
            });
        }
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct BitSet {
    words: Vec<u64>,
}

impl BitSet {
    fn new(bits: usize) -> Self {
        Self {
            words: vec![0u64; bits.div_ceil(64)],
        }
    }

    #[inline]
    fn get(&self, i: usize) -> bool {
        (self.words[i / 64] & (1u64 << (i % 64))) != 0
    }

    #[inline]
    fn set(&mut self, i: usize) {
        self.words[i / 64] |= 1u64 << (i % 64);
    }

    #[inline]
    fn clear(&mut self, i: usize) {
        self.words[i / 64] &= !(1u64 << (i % 64));
    }
}

fn step_model(state: &Option<Bytes>, kind: &OpKind) -> (Option<Bytes>, OpResult) {
    match kind {
        OpKind::Put { value, .. } => (Some(value.clone()), OpResult::PutOk),
        OpKind::Get { .. } => (state.clone(), OpResult::GetOk(state.clone())),
        OpKind::Delete { .. } => {
            let deleted = i64::from(state.is_some());
            (None, OpResult::DeleteOk(deleted))
        }
        OpKind::Cas {
            expected,
            new_value,
            ..
        } => {
            if state == expected {
                (Some(new_value.clone()), OpResult::CasOk(true))
            } else {
                (state.clone(), OpResult::CasOk(false))
            }
        }
    }
}

fn check_single_key(ops: &[HistoryEvent]) -> (bool, usize, usize, usize) {
    let n = ops.len();
    if n == 0 {
        return (true, 0, 0, 0);
    }

    let mut required_count = 0usize;
    for op in ops {
        if op.result != OpResult::Indeterminate {
            required_count += 1;
        }
    }

    let mut done = BitSet::new(n);
    let mut visited: FxHashSet<(BitSet, Option<Bytes>)> = FxHashSet::default();
    let mut nodes_explored = 0usize;
    let mut max_done = 0usize;

    let ok = dfs(
        ops,
        &mut done,
        0,
        required_count,
        None,
        false,
        &mut visited,
        &mut nodes_explored,
        &mut max_done,
    );
    (ok, nodes_explored, max_done, required_count)
}

#[allow(clippy::too_many_arguments)]
fn dfs(
    ops: &[HistoryEvent],
    done: &mut BitSet,
    done_required: usize,
    required_count: usize,
    state: Option<Bytes>,
    prev_was_indeterminate: bool,
    visited: &mut FxHashSet<(BitSet, Option<Bytes>)>,
    nodes_explored: &mut usize,
    max_done: &mut usize,
) -> bool {
    if done_required > *max_done {
        *max_done = done_required;
    }
    if done_required == required_count {
        return true;
    }
    if !visited.insert((done.clone(), state.clone())) {
        return false;
    }
    *nodes_explored += 1;
    // Safety bound against pathological huge ambiguous concurrency explosions
    if *nodes_explored > 500_000 {
        return false;
    }

    // Minimal return_time among all un-linearized COMPLETED operations.
    // By Wing & Gong, any valid next op MUST have call_time <= min_ret.
    let mut min_ret = u64::MAX;
    for (i, op) in ops.iter().enumerate() {
        if !done.get(i) && op.result != OpResult::Indeterminate && op.return_time < min_ret {
            min_ret = op.return_time;
        }
    }

    // Collect eligible completed operations (`call_time <= min_ret`) and try them first.
    let mut eligible_completed: Vec<usize> = Vec::new();
    for (i, op) in ops.iter().enumerate() {
        if done.get(i) || op.result == OpResult::Indeterminate {
            continue;
        }
        if op.call_time > min_ret {
            // Since ops are sorted by call_time, no later op can satisfy call_time <= min_ret.
            break;
        }
        eligible_completed.push(i);
        let (next_state, expected_res) = step_model(&state, &op.kind);
        if expected_res == op.result {
            done.set(i);
            if dfs(
                ops,
                done,
                done_required + 1,
                required_count,
                next_state,
                false,
                visited,
                nodes_explored,
                max_done,
            ) {
                return true;
            }
            done.clear(i);
        }
    }

    // Try indeterminate operations that may have taken effect before `min_ret`.
    // Exact Indeterminate Overwrite Pruning (preserves 100% soundness & completeness):
    // - An indeterminate `Put` or `Delete` immediately after another indeterminate op (with
    //   no completed op linearized in between) overwrites state unconditionally, so the same
    //   post-state is already reachable by skipping the earlier indeterminate op. Only an
    //   indeterminate `Cas` depends on a prior indeterminate op's output state.
    // - Prioritize indeterminate ops whose `next_state` immediately enables an eligible
    //   completed op so bursts of failed writes during leader failover resolve in O(k).
    let mut direct_match: Vec<(usize, Option<Bytes>)> = Vec::new();
    let mut other_indet: Vec<(usize, Option<Bytes>)> = Vec::new();
    for (i, op) in ops.iter().enumerate() {
        if done.get(i) || op.result != OpResult::Indeterminate {
            continue;
        }
        if op.call_time > min_ret {
            break;
        }
        if matches!(op.kind, OpKind::Get { .. }) {
            continue;
        }
        if prev_was_indeterminate && matches!(op.kind, OpKind::Put { .. } | OpKind::Delete { .. }) {
            continue;
        }
        let (next_state, _) = step_model(&state, &op.kind);
        if next_state == state {
            continue;
        }
        let unlocks_completed = eligible_completed
            .iter()
            .any(|&ci| step_model(&next_state, &ops[ci].kind).1 == ops[ci].result);
        if unlocks_completed {
            direct_match.push((i, next_state));
        } else {
            other_indet.push((i, next_state));
        }
    }

    for (i, next_state) in direct_match.into_iter().chain(other_indet) {
        done.set(i);
        if dfs(
            ops,
            done,
            done_required,
            required_count,
            next_state,
            true,
            visited,
            nodes_explored,
            max_done,
        ) {
            return true;
        }
        done.clear(i);
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_linearizable_concurrent_history_passes() {
        let k = Bytes::from_static(b"k");
        let events = vec![
            HistoryEvent {
                op_id: 1,
                call_time: 0,
                return_time: 10,
                kind: OpKind::Put {
                    key: k.clone(),
                    value: Bytes::from_static(b"v1"),
                },
                result: OpResult::PutOk,
            },
            // Overlapping get may read None or v1
            HistoryEvent {
                op_id: 2,
                call_time: 5,
                return_time: 12,
                kind: OpKind::Get { key: k.clone() },
                result: OpResult::GetOk(None),
            },
            // Subsequent get after Put returned MUST see v1
            HistoryEvent {
                op_id: 3,
                call_time: 11,
                return_time: 15,
                kind: OpKind::Get { key: k },
                result: OpResult::GetOk(Some(Bytes::from_static(b"v1"))),
            },
        ];
        assert!(check_linearizable(&events).is_ok());
    }

    #[test]
    fn test_stale_read_is_detected_as_violation() {
        let k = Bytes::from_static(b"k");
        let events = vec![
            HistoryEvent {
                op_id: 1,
                call_time: 0,
                return_time: 10,
                kind: OpKind::Put {
                    key: k.clone(),
                    value: Bytes::from_static(b"v1"),
                },
                result: OpResult::PutOk,
            },
            // Called strictly AFTER Put returned, yet read None -> stale read!
            HistoryEvent {
                op_id: 2,
                call_time: 15,
                return_time: 20,
                kind: OpKind::Get { key: k },
                result: OpResult::GetOk(None),
            },
        ];
        assert!(check_linearizable(&events).is_err());
    }

    #[test]
    fn test_double_winning_cas_is_detected_as_violation() {
        let k = Bytes::from_static(b"lock");
        let events = vec![
            HistoryEvent {
                op_id: 1,
                call_time: 0,
                return_time: 10,
                kind: OpKind::Cas {
                    key: k.clone(),
                    expected: None,
                    new_value: Bytes::from_static(b"a"),
                },
                result: OpResult::CasOk(true),
            },
            HistoryEvent {
                op_id: 2,
                call_time: 2,
                return_time: 12,
                kind: OpKind::Cas {
                    key: k,
                    expected: None,
                    new_value: Bytes::from_static(b"b"),
                },
                result: OpResult::CasOk(true),
            },
        ];
        assert!(check_linearizable(&events).is_err());
    }
}
