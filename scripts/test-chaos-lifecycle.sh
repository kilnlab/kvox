#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KVOX="$ROOT/target/release/kvox"
KVOXUTL="$ROOT/target/release/kvoxutl"
KVOX_BENCH="$ROOT/target/release/kvox-bench"
ETCDCTL="$ROOT/.tools/etcd/etcdctl"

if [[ ! -x "$KVOX" || ! -x "$KVOXUTL" || ! -x "$KVOX_BENCH" ]]; then
  echo "ERROR: release binaries missing; run 'make build-release' first" >&2
  exit 1
fi

TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/kvox-chaos.XXXXXX")"
declare -a NODE_PIDS=()

cleanup() {
  for p in "${NODE_PIDS[@]:-}"; do
    [[ -n "$p" ]] && kill -9 "$p" 2>/dev/null || true
  done
  # Kill any stray background jobs
  local bg
  bg="$(jobs -p 2>/dev/null || true)"
  if [[ -n "$bg" ]]; then
    # shellcheck disable=SC2086
    kill -9 $bg 2>/dev/null || true
  fi
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

# Helper: port layout for node id N (1..6):
#   peer   = 28100 + N
#   client = 28200 + N
peer_addr()   { echo "127.0.0.1:$((28100 + $1))"; }
client_addr() { echo "127.0.0.1:$((28200 + $1))"; }

start_node() {
  local id="$1"
  local name="$2"
  local peers_arg="$3"
  local state="${4:-new}"
  local paddr caddr ddir logf
  paddr="$(peer_addr "$id")"
  caddr="$(client_addr "$id")"
  ddir="$TMPDIR/node${id}"
  logf="$TMPDIR/node${id}.log"

  "$KVOX" \
    --id "$id" \
    --name "$name" \
    --listen-peer-addr "$paddr" \
    --listen-client-addr "$caddr" \
    --data-dir "$ddir" \
    --peers "$peers_arg" \
    --initial-cluster-state "$state" \
    --wal-sync-mode full \
    --snapshot-entries 120 \
    >>"$logf" 2>&1 &
  NODE_PIDS[$id]=$!
}

kill_node() {
  local id="$1"
  local pid="${NODE_PIDS[$id]:-}"
  if [[ -n "$pid" ]]; then
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    NODE_PIDS[$id]=""
  fi
}

wait_healthy() {
  local eps="$1"
  for _ in $(seq 1 80); do
    if "$ETCDCTL" --endpoints="$eps" endpoint health >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "ERROR: endpoints '$eps' did not become healthy" >&2
  exit 1
}

# Returns the numeric decimal node ID of the current Raft leader among comma-separated IDs.
find_leader_id() {
  local ids_csv="$1"
  local id ep line
  for id in ${ids_csv//,/ }; do
    ep="$(client_addr "$id")"
    line=$("$ETCDCTL" --endpoints="$ep" endpoint status --write-out=simple 2>/dev/null || true)
    if echo "$line" | grep -q ", true,"; then
      echo "$id"
      return 0
    fi
  done
  return 1
}

wait_leader_id() {
  local ids_csv="$1"
  local lid
  for _ in $(seq 1 60); do
    if lid="$(find_leader_id "$ids_csv")"; then
      echo "$lid"
      return 0
    fi
    sleep 0.2
  done
  echo "ERROR: no leader elected among nodes [$ids_csv]" >&2
  exit 1
}

# Wait until all nodes in comma-separated IDs report identical HashKV at current revision.
verify_cluster_hash_convergence() {
  local ids_csv="$1"
  local first_hash="" first_rev=""
  local id ep json h rev
  # Wait up to 8s for applied_index/revision convergence across all active nodes.
  for attempt in $(seq 1 40); do
    first_hash=""
    first_rev=""
    local all_match=1
    for id in ${ids_csv//,/ }; do
      ep="$(client_addr "$id")"
      json=$("$ETCDCTL" --endpoints="$ep" endpoint hashkv --write-out=json 2>/dev/null || true)
      if [[ -z "$json" ]]; then
        all_match=0
        break
      fi
      read -r h rev <<<"$(python3 -c 'import sys,json; d=json.loads(sys.stdin.read())[0]["HashKV"]; print(d["hash"], d["header"]["revision"])' <<<"$json")"
      if [[ -z "$first_hash" ]]; then
        first_hash="$h"
        first_rev="$rev"
      elif [[ "$h" != "$first_hash" || "$rev" != "$first_rev" ]]; then
        all_match=0
        break
      fi
    done
    if [[ "$all_match" == "1" && -n "$first_hash" ]]; then
      echo "    [converged] nodes=[$ids_csv] identical HashKV=$first_hash at rev=$first_rev"
      return 0
    fi
    sleep 0.2
  done
  echo "ERROR: HashKV did not converge across nodes [$ids_csv]" >&2
  for id in ${ids_csv//,/ }; do
    ep="$(client_addr "$id")"
    echo "  node $id: $("$ETCDCTL" --endpoints="$ep" endpoint hashkv --write-out=json 2>/dev/null || echo unavailable)" >&2
  done
  exit 1
}

# Wait until learner node ID has caught up via InstallSnapshot + log replication, then promote.
wait_and_promote_learner() {
  local leader_ep="$1"
  local learner_id="$2"
  local learner_ep
  learner_ep="$(client_addr "$learner_id")"
  local learner_hex
  learner_hex="$(printf '%x' "$learner_id")"

  for attempt in $(seq 1 80); do
    if "$ETCDCTL" --endpoints="$leader_ep" member promote "$learner_hex" >/dev/null 2>&1; then
      echo "    [promoted] learner id=$learner_id (hex=$learner_hex) promoted to voting member!"
      return 0
    fi
    sleep 0.25
  done
  echo "ERROR: failed to promote learner $learner_id after snapshot sync" >&2
  "$ETCDCTL" --endpoints="$leader_ep" member list -w table || true
  "$ETCDCTL" --endpoints="$learner_ep" endpoint status -w table || true
  exit 1
}

echo "======================================================================"
echo " kvox v0.6.0 Multi-Process Chaos & Production Lifecycle Verification"
echo "======================================================================"

INIT_PEERS="1=$(peer_addr 1)|$(client_addr 1),2=$(peer_addr 2)|$(client_addr 2),3=$(peer_addr 3)|$(client_addr 3)"
for id in 1 2 3; do
  start_node "$id" "node${id}" "$INIT_PEERS" "new"
done
wait_healthy "$(client_addr 1),$(client_addr 2),$(client_addr 3)"

LEADER_ID="$(wait_leader_id "1,2,3")"
echo ">>> Initial 3-node cluster healthy (leader=node${LEADER_ID}, F_FULLFSYNC, snapshot-entries=120)"

echo ">>> [Prep] Writing 220 seed keys to force local log compaction & real InstallSnapshot sync..."
LEADER_EP="$(client_addr "$LEADER_ID")"
for i in $(seq 1 220); do
  "$ETCDCTL" --endpoints="$LEADER_EP" put "seed/k/${i}" "seed-val-${i}-$(printf '%040d' "$i")" >/dev/null
done
sleep 0.8

# Pick a follower to destroy during Phase A.
FOLLOWER_VICTIM=""
SURVIVING_IDS=()
for id in 1 2 3; do
  if [[ "$id" != "$LEADER_ID" && -z "$FOLLOWER_VICTIM" ]]; then
    FOLLOWER_VICTIM="$id"
  else
    SURVIVING_IDS+=("$id")
  fi
done
SURVIVING_EPS="$(client_addr "${SURVIVING_IDS[0]}"),$(client_addr "${SURVIVING_IDS[1]}")"
VICTIM_EP="$(client_addr "$FOLLOWER_VICTIM")"
VICTIM_HEX="$(printf '%x' "$FOLLOWER_VICTIM")"

echo ""
echo ">>> [Phase A] ZERO-ERROR Online Fault Replacement Under Concurrent Read/Write Load"
echo "    leader=node${LEADER_ID}, destroying follower=node${FOLLOWER_VICTIM}, surviving=[${SURVIVING_IDS[*]}]"

STOP_A="$TMPDIR/stopA"
"$KVOX_BENCH" \
  --endpoints="$SURVIVING_EPS" \
  chaos-verify \
  --workers 8 \
  --keys 8 \
  --key-prefix "phaseA/" \
  --op-interval-ms 12 \
  --discover-members \
  --exclude-endpoint "$VICTIM_EP" \
  --stop-file "$STOP_A" \
  --max-duration-secs 45 \
  >"$TMPDIR/chaosA.out" 2>&1 &
CHAOS_A_PID=$!

sleep 1.0

echo "    1. kill -9 node${FOLLOWER_VICTIM} & rm -rf data-dir"
kill_node "$FOLLOWER_VICTIM"
rm -rf "$TMPDIR/node${FOLLOWER_VICTIM}"

echo "    2. etcdctl member remove ${VICTIM_HEX}"
"$ETCDCTL" --endpoints="$SURVIVING_EPS" member remove "$VICTIM_HEX" >/dev/null

echo "    3. etcdctl member add node4 --peer-urls=http://$(peer_addr 4) --learner"
ADD_OUT="$("$ETCDCTL" --endpoints="$SURVIVING_EPS" member add node4 --peer-urls="http://$(peer_addr 4)" --learner)"
echo "       $ADD_OUT" | head -n 1

echo "    4. Starting fresh empty node4 (--initial-cluster-state existing) for automatic InstallSnapshot catch-up..."
PEERS_4="${SURVIVING_IDS[0]}=$(peer_addr "${SURVIVING_IDS[0]}")|$(client_addr "${SURVIVING_IDS[0]}"),${SURVIVING_IDS[1]}=$(peer_addr "${SURVIVING_IDS[1]}")|$(client_addr "${SURVIVING_IDS[1]}"),4=$(peer_addr 4)|$(client_addr 4)"
start_node 4 "node4" "$PEERS_4" "existing"

echo "    5. Waiting for snapshot sync & promoting learner node4..."
wait_and_promote_learner "$LEADER_EP" 4

# Let concurrent traffic exercise all 3 voters (including newly promoted node4!)
sleep 1.5
touch "$STOP_A"
if ! wait "$CHAOS_A_PID"; then
  echo "ERROR: Phase A chaos-verify failed!" >&2
  cat "$TMPDIR/chaosA.out" >&2
  exit 1
fi
cat "$TMPDIR/chaosA.out"

ACTIVE_IDS_A="${SURVIVING_IDS[0]},${SURVIVING_IDS[1]},4"
ACTIVE_EPS_A="$(client_addr "${SURVIVING_IDS[0]}"),$(client_addr "${SURVIVING_IDS[1]}"),$(client_addr 4)"
wait_healthy "$ACTIVE_EPS_A"

# Verify 3 voting members and 0 learners in member list!
MEMBER_JSON="$("$ETCDCTL" --endpoints="$ACTIVE_EPS_A" member list -w json)"
python3 - "$MEMBER_JSON" <<'PY'
import sys, json
m = json.loads(sys.argv[1])["members"]
assert len(m) == 3, f"expected 3 members, got {len(m)}"
assert all(not x.get("isLearner", False) for x in m), f"unexpected learner remaining: {m}"
print("    [member-list] verified 3 started voting members:", [(x["ID"], x["name"]) for x in m])
PY

verify_cluster_hash_convergence "$ACTIVE_IDS_A"
echo "    [Phase A PASS] 0 client errors, 0 linearizability violations, 3-node redundancy restored!"

echo ""
echo ">>> [Phase B] Full Multi-Process Chaos Lifecycle (MoveLeader x3, Kill Leader, Replace Node, Compact, Snapshot)"

STOP_B="$TMPDIR/stopB"
"$KVOX_BENCH" \
  --endpoints="$ACTIVE_EPS_A" \
  chaos-verify \
  --workers 8 \
  --keys 8 \
  --key-prefix "phaseB/" \
  --op-interval-ms 12 \
  --discover-members \
  --allow-transient-errors \
  --stop-file "$STOP_B" \
  --max-duration-secs 60 \
  >"$TMPDIR/chaosB.out" 2>&1 &
CHAOS_B_PID=$!

sleep 0.8

# B1. Repeated MoveLeader across all 3 active voters!
echo "    B1. Executing 3 consecutive MoveLeader handoffs across [${ACTIVE_IDS_A}]..."
IFS=',' read -r -a ACTIVE_ARR <<<"$ACTIVE_IDS_A"
for round in 1 2 3; do
  CUR_L="$(wait_leader_id "$ACTIVE_IDS_A")"
  # Pick next voter in ring
  TARGET=""
  for cand in "${ACTIVE_ARR[@]}"; do
    if [[ "$cand" != "$CUR_L" ]]; then
      TARGET="$cand"
      if [[ $((round % 2)) -eq 0 ]]; then
        continue
      fi
      break
    fi
  done
  TARGET_HEX="$(printf '%x' "$TARGET")"
  CUR_L_EP="$(client_addr "$CUR_L")"
  "$ETCDCTL" --endpoints="$CUR_L_EP" move-leader "$TARGET_HEX" >/dev/null
  # Wait briefly for new leader to settle
  sleep 0.4
  NEW_L="$(wait_leader_id "$ACTIVE_IDS_A")"
  echo "        round ${round}: leader moved node${CUR_L} -> node${NEW_L} (requested node${TARGET})"
  if [[ "$NEW_L" != "$TARGET" ]]; then
    echo "ERROR: MoveLeader target mismatch (expected node${TARGET}, got node${NEW_L})" >&2
    exit 1
  fi
done

# B2. Kill -9 active Leader under continuous concurrent load, wait for failover, then restart!
CUR_L="$(wait_leader_id "$ACTIVE_IDS_A")"
echo "    B2. kill -9 active leader node${CUR_L} under continuous load..."
kill_node "$CUR_L"
sleep 1.2
REMAINING_CSV=""
for id in "${ACTIVE_ARR[@]}"; do
  [[ "$id" != "$CUR_L" ]] && REMAINING_CSV="${REMAINING_CSV:+${REMAINING_CSV},}${id}"
done
NEW_L="$(wait_leader_id "$REMAINING_CSV")"
echo "        failover succeeded: new leader = node${NEW_L}"
echo "        restarting killed node${CUR_L}..."
start_node "$CUR_L" "node${CUR_L}" "$PEERS_4" "existing"
wait_healthy "$ACTIVE_EPS_A"

# B3. Destroy a follower & replace online with node5 (Add Learner -> Snapshot Sync -> Promote)!
CUR_L="$(wait_leader_id "$ACTIVE_IDS_A")"
VICTIM_B=""
KEEP_B=()
for id in "${ACTIVE_ARR[@]}"; do
  if [[ "$id" != "$CUR_L" && -z "$VICTIM_B" ]]; then
    VICTIM_B="$id"
  else
    KEEP_B+=("$id")
  fi
done
KEEP_B_EPS="$(client_addr "${KEEP_B[0]}"),$(client_addr "${KEEP_B[1]}")"
VICTIM_B_HEX="$(printf '%x' "$VICTIM_B")"
echo "    B3. Destroying follower node${VICTIM_B} & online replacing with fresh node5..."
kill_node "$VICTIM_B"
rm -rf "$TMPDIR/node${VICTIM_B}"
"$ETCDCTL" --endpoints="$KEEP_B_EPS" member remove "$VICTIM_B_HEX" >/dev/null
"$ETCDCTL" --endpoints="$KEEP_B_EPS" member add node5 --peer-urls="http://$(peer_addr 5)" --learner >/dev/null
PEERS_5="${KEEP_B[0]}=$(peer_addr "${KEEP_B[0]}")|$(client_addr "${KEEP_B[0]}"),${KEEP_B[1]}=$(peer_addr "${KEEP_B[1]}")|$(client_addr "${KEEP_B[1]}"),5=$(peer_addr 5)|$(client_addr 5)"
start_node 5 "node5" "$PEERS_5" "existing"
wait_and_promote_learner "$(client_addr "$CUR_L")" 5

ACTIVE_IDS_B="${KEEP_B[0]},${KEEP_B[1]},5"
ACTIVE_EPS_B="$(client_addr "${KEEP_B[0]}"),$(client_addr "${KEEP_B[1]}"),$(client_addr 5)"
wait_healthy "$ACTIVE_EPS_B"

# B4. Online Compact + Streaming Snapshot Save under active concurrent traffic!
CUR_L="$(wait_leader_id "$ACTIVE_IDS_B")"
CUR_L_EP="$(client_addr "$CUR_L")"
CUR_REV="$("$ETCDCTL" --endpoints="$CUR_L_EP" endpoint status -w json | python3 -c 'import sys,json; print(json.load(sys.stdin)[0]["Status"]["header"]["revision"])')"
COMPACT_TARGET=$((CUR_REV > 20 ? CUR_REV - 10 : 1))
echo "    B4. Triggering Compact(rev=${COMPACT_TARGET}) & etcdctl snapshot save under load..."
"$ETCDCTL" --endpoints="$CUR_L_EP" compact --physical "$COMPACT_TARGET" >/dev/null
SNAP_FILE="$TMPDIR/chaos-live.snap"
"$ETCDCTL" --endpoints="$CUR_L_EP" snapshot save "$SNAP_FILE" >/dev/null
"$KVOXUTL" snapshot status "$SNAP_FILE"

sleep 1.0
touch "$STOP_B"
if ! wait "$CHAOS_B_PID"; then
  echo "ERROR: Phase B chaos-verify detected linearizability violation or error!" >&2
  cat "$TMPDIR/chaosB.out" >&2
  exit 1
fi
cat "$TMPDIR/chaosB.out"

verify_cluster_hash_convergence "$ACTIVE_IDS_B"

echo ""
echo ">>> [Phase C] ZERO-ERROR Node-by-Node SIGTERM Rolling Hot Upgrade (Follower 1 -> Follower 2 -> Leader)"
echo "    Active 3-node cluster: [${ACTIVE_IDS_B}] (strict 0 client errors, 0 linearizability violations)"

IFS=',' read -r -a ROLL_ARR <<<"$ACTIVE_IDS_B"
ROLL_LEADER="$(wait_leader_id "$ACTIVE_IDS_B")"
ROLL_FOLLOWERS=()
for id in "${ROLL_ARR[@]}"; do
  if [[ "$id" != "$ROLL_LEADER" ]]; then
    ROLL_FOLLOWERS+=("$id")
  fi
done
ROLL_ORDER=("${ROLL_FOLLOWERS[0]}" "${ROLL_FOLLOWERS[1]}" "$ROLL_LEADER")
echo "    Rolling upgrade sequence: Follower node${ROLL_ORDER[0]} -> Follower node${ROLL_ORDER[1]} -> Leader node${ROLL_ORDER[2]}"

STOP_C="$TMPDIR/stopC"
"$KVOX_BENCH" \
  --endpoints="$ACTIVE_EPS_B" \
  chaos-verify \
  --workers 8 \
  --keys 8 \
  --key-prefix "phaseC/" \
  --op-interval-ms 12 \
  --rolling-failover \
  --stop-file "$STOP_C" \
  --max-duration-secs 60 \
  >"$TMPDIR/chaosC.out" 2>&1 &
CHAOS_C_PID=$!

sleep 0.8

for target_id in "${ROLL_ORDER[@]}"; do
  target_pid="${NODE_PIDS[$target_id]}"
  is_leader_tag="follower"
  if [[ "$target_id" == "$ROLL_LEADER" ]]; then
    is_leader_tag="LEADER"
  fi
  echo "    -> Sending SIGTERM to ${is_leader_tag} node${target_id} (pid=${target_pid})..."
  kill -TERM "$target_pid"
  if ! wait "$target_pid"; then
    echo "ERROR: node${target_id} did not exit cleanly on SIGTERM" >&2
    cat "$TMPDIR/node${target_id}.log" >&2
    exit 1
  fi
  NODE_PIDS[$target_id]=""

  if [[ "$target_id" == "$ROLL_LEADER" ]]; then
    if ! grep -q "automatic MoveLeader handoff completed cleanly before exit" "$TMPDIR/node${target_id}.log"; then
      echo "ERROR: Leader node${target_id} did not perform automatic MoveLeader on SIGTERM!" >&2
      tail -n 30 "$TMPDIR/node${target_id}.log" >&2
      exit 1
    fi
    echo "       [verified] automatic MoveLeader handoff succeeded cleanly before Leader exit!"
  fi

  # Restart the upgraded node and wait for /readyz == 200 & endpoint health before next node!
  start_node "$target_id" "node${target_id}" "$PEERS_5" "existing"
  wait_healthy "$(client_addr "$target_id")"
  READY_OK=0
  for _ in $(seq 1 40); do
    if curl -sf "http://$(client_addr "$target_id")/readyz" | grep -q "ok"; then
      READY_OK=1
      break
    fi
    sleep 0.15
  done
  [[ "$READY_OK" == "1" ]] || { echo "ERROR: restarted node${target_id} /readyz did not return 200" >&2; exit 1; }
  echo "       [healthy] restarted node${target_id} rejoined cluster (/readyz=200)"
  sleep 0.5
done

sleep 1.0
touch "$STOP_C"
if ! wait "$CHAOS_C_PID"; then
  echo "ERROR: Phase C rolling hot upgrade chaos-verify failed!" >&2
  cat "$TMPDIR/chaosC.out" >&2
  exit 1
fi
cat "$TMPDIR/chaosC.out"
verify_cluster_hash_convergence "$ACTIVE_IDS_B"
echo "    [Phase C PASS] 0 client errors, 0 linearizability violations across full 3-node SIGTERM rolling hot upgrade!"

echo ""
echo ">>> [Phase D] Network Blackhole (SIGSTOP/SIGCONT) Recovery + Real Low-Quota NOSPACE Defragment Self-Healing"

# D1. Simulate a silent network blackhole on the active Leader via SIGSTOP (zero TCP FIN/RST!)
# while concurrent clients write; remaining 2 nodes elect a new leader, and after SIGCONT heals
# the blackhole, the old leader steps down cleanly and converges to identical HashKV!
BH_LEADER="$(wait_leader_id "$ACTIVE_IDS_B")"
BH_PID="${NODE_PIDS[$BH_LEADER]}"
BH_SURV_CSV=""
BH_SURV_EPS=""
for id in "${ROLL_ARR[@]}"; do
  if [[ "$id" != "$BH_LEADER" ]]; then
    BH_SURV_CSV="${BH_SURV_CSV:+${BH_SURV_CSV},}${id}"
    BH_SURV_EPS="${BH_SURV_EPS:+${BH_SURV_EPS},}$(client_addr "$id")"
  fi
done
echo "    D1. Freezing active leader node${BH_LEADER} (SIGSTOP blackhole) for 3s under concurrent writes..."
kill -STOP "$BH_PID"
NEW_BH_LEADER="$(wait_leader_id "$BH_SURV_CSV")"
echo "        new leader elected during blackhole: node${NEW_BH_LEADER}"
for i in $(seq 1 30); do
  "$ETCDCTL" --endpoints="$BH_SURV_EPS" put "blackhole/k-${i}" "bh-val-${i}" >/dev/null
done
sleep 1.5
echo "        healing blackhole on old leader node${BH_LEADER} (SIGCONT)..."
kill -CONT "$BH_PID"
wait_healthy "$ACTIVE_EPS_B"
verify_cluster_hash_convergence "$ACTIVE_IDS_B"
[[ "$("$ETCDCTL" --endpoints="$(client_addr "$BH_LEADER")" get blackhole/k-30 --print-value-only)" == "bh-val-30" ]]
echo "    [D1 PASS] Silent blackhole failover + old-leader step-down + full HashKV convergence verified!"

# D2. Dedicated 3-node low-quota cluster (2 MiB backend quota): verify real NOSPACE alarm ->
# write rejection -> Compact + Defragment -> Disarm -> write recovery!
echo "    D2. Testing real low-quota (2 MiB) NOSPACE -> Compact + Defragment self-healing..."
for id in "${ROLL_ARR[@]}"; do
  kill_node "$id"
done
Q_PEERS="1=127.0.0.1:28401|127.0.0.1:28501,2=127.0.0.1:28402|127.0.0.1:28502,3=127.0.0.1:28403|127.0.0.1:28503"
Q_EPS="127.0.0.1:28501,127.0.0.1:28502,127.0.0.1:28503"
for id in 1 2 3; do
  "$KVOX" \
    --id "$id" --name "qnode${id}" \
    --listen-peer-addr "127.0.0.1:$((28400 + id))" \
    --listen-client-addr "127.0.0.1:$((28500 + id))" \
    --data-dir "$TMPDIR/qnode${id}" \
    --peers "$Q_PEERS" \
    --wal-sync-mode full \
    --quota-backend-bytes 2097152 \
    >"$TMPDIR/qnode${id}.log" 2>&1 &
  NODE_PIDS[$((10 + id))]=$!
done
wait_healthy "$Q_EPS"

# Keep per-arg payload <= 64 KiB (strictly below Linux MAX_ARG_STRLEN = 128 KiB).
Q_PAYLOAD="$(python3 -c 'import os, base64; print(base64.b64encode(os.urandom(50000)).decode()[:65536], end="")')"
HIT_NOSPACE=0
LAST_ERR=""
for i in $(seq 1 60); do
  if ! OUT=$("$ETCDCTL" --endpoints="$Q_EPS" put "qfill/k-${i}" "$Q_PAYLOAD" 2>&1); then
    LAST_ERR="$OUT"
    if echo "$OUT" | grep -qi "space exceeded"; then
      HIT_NOSPACE=1
      break
    fi
  fi
done
if [[ "$HIT_NOSPACE" != "1" ]]; then
  echo "ERROR: low-quota cluster did not trigger NOSPACE! last_err=$LAST_ERR" >&2
  exit 1
fi
"$ETCDCTL" --endpoints="$Q_EPS" alarm list | grep -q "NOSPACE"
echo "        NOSPACE alarm triggered cleanly; deleting keys + compacting + defragmenting..."
"$ETCDCTL" --endpoints="$Q_EPS" del qfill/ --prefix >/dev/null
Q_REV="$("$ETCDCTL" --endpoints="127.0.0.1:28501" endpoint status -w json | python3 -c 'import sys,json; print(json.load(sys.stdin)[0]["Status"]["header"]["revision"])')"
"$ETCDCTL" --endpoints="127.0.0.1:28501" compact --physical "$Q_REV" >/dev/null
"$ETCDCTL" --endpoints="$Q_EPS" defrag >/dev/null
"$ETCDCTL" --endpoints="$Q_EPS" alarm disarm >/dev/null
"$ETCDCTL" --endpoints="$Q_EPS" put qfill/after-heal "healed-ok" >/dev/null
[[ "$("$ETCDCTL" --endpoints="$Q_EPS" get qfill/after-heal --print-value-only)" == "healed-ok" ]]
echo "    [D2 PASS] Real low-quota NOSPACE -> Compact -> Defrag -> Disarm -> Write recovery verified!"

echo ""
echo "======================================================================"
echo " ALL MULTI-PROCESS CHAOS, BLACKHOLE & QUOTA LIFECYCLE TESTS PASSED 100%!"
echo "======================================================================"
