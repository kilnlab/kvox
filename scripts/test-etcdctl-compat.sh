#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RETCD="$ROOT/target/release/retcd"
ETCDCTL="$ROOT/.tools/etcd/etcdctl"
TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/retcd-compat.XXXXXX")"
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do
    kill -9 "$p" 2>/dev/null || true
  done
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

if [[ ! -x "$RETCD" ]]; then
  echo "Building retcd release binary..."
  cargo build --release --bin retcd
fi
if [[ ! -x "$ETCDCTL" ]]; then
  echo "ERROR: $ETCDCTL not found" >&2
  exit 1
fi

PEERS="1=127.0.0.1:24101|127.0.0.1:24201,2=127.0.0.1:24102|127.0.0.1:24202,3=127.0.0.1:24103|127.0.0.1:24203"
EPS="127.0.0.1:24201,127.0.0.1:24202,127.0.0.1:24203"

start_node() {
  local id="$1"
  local peer_port=$((24100 + id))
  local client_port=$((24200 + id))
  local metrics_port=$((24300 + id))
  "$RETCD" \
    --id "$id" \
    --listen-peer-addr "127.0.0.1:${peer_port}" \
    --listen-client-addr "127.0.0.1:${client_port}" \
    --metrics-addr "127.0.0.1:${metrics_port}" \
    --data-dir "$TMPDIR/node${id}" \
    --peers "$PEERS" \
    --wal-sync-mode full \
    >"$TMPDIR/node${id}.log" 2>&1 &
  PIDS[$id]=$!
}

echo "=== Starting 3-node retcd cluster (wal-sync-mode=full) ==="
start_node 1
start_node 2
start_node 3

# Wait for cluster leader election
for i in $(seq 1 50); do
  if "$ETCDCTL" --endpoints="$EPS" endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

echo "=== 1. Endpoint Health, Status & Member List ==="
"$ETCDCTL" --endpoints="$EPS" endpoint health
"$ETCDCTL" --endpoints="$EPS" endpoint status --write-out=table
"$ETCDCTL" --endpoints="$EPS" member list --write-out=table
curl -sf http://127.0.0.1:24301/health | grep -q "true"
curl -sf http://127.0.0.1:24301/metrics | grep -q "retcd_wal_fsync_total"

echo "=== 2. KV Put / Range / Prefix / Limit / MVCC History / Serializable ==="
# Write via node 1, read via node 2 & node 3 (exercises transparent follower forwarding + linearizable read)
"$ETCDCTL" --endpoints=127.0.0.1:24201 put foo/1 val1
"$ETCDCTL" --endpoints=127.0.0.1:24202 put foo/2 val2
"$ETCDCTL" --endpoints=127.0.0.1:24203 put foo/3 val3
"$ETCDCTL" --endpoints=127.0.0.1:24201 put foo/1 val1-updated

V1=$("$ETCDCTL" --endpoints=127.0.0.1:24202 get foo/1 --print-value-only)
[[ "$V1" == "val1-updated" ]] || { echo "FAIL: expected val1-updated, got '$V1'"; exit 1; }

# Prefix scan + limit + count-only + keys-only
PREF_CNT=$("$ETCDCTL" --endpoints=127.0.0.1:24203 get foo/ --prefix --keys-only | grep -c "^foo/")
[[ "$PREF_CNT" == "3" ]] || { echo "FAIL: expected 3 prefix keys, got $PREF_CNT"; exit 1; }

LIM_CNT=$("$ETCDCTL" --endpoints=127.0.0.1:24201 get foo/ --prefix --limit=2 --keys-only | grep -c "^foo/")
[[ "$LIM_CNT" == "2" ]] || { echo "FAIL: expected 2 limited keys, got $LIM_CNT"; exit 1; }

# Historical MVCC read at revision 2 (initial put of foo/1 -> val1)
V1_HIST=$("$ETCDCTL" --endpoints=127.0.0.1:24201 get foo/1 --rev=2 --print-value-only)
[[ "$V1_HIST" == "val1" ]] || { echo "FAIL: expected historical val1 at rev 2, got '$V1_HIST'"; exit 1; }

# Serializable local read on follower
V1_SER=$("$ETCDCTL" --endpoints=127.0.0.1:24203 get foo/1 --consistency=s --print-value-only)
[[ "$V1_SER" == "val1-updated" ]] || { echo "FAIL: expected serializable val1-updated, got '$V1_SER'"; exit 1; }

echo "=== 3. Txn CAS (Success & Failure Branches) ==="
TXN_OUT=$("$ETCDCTL" --endpoints="$EPS" txn <<'EOF'
value("foo/1") = "val1-updated"

put txn/a "ok-a"
put txn/b "ok-b"

put txn/fail "nope"

EOF
)
echo "$TXN_OUT" | grep -q "SUCCESS" || { echo "FAIL: expected Txn SUCCESS, got: $TXN_OUT"; exit 1; }
[[ "$("$ETCDCTL" --endpoints="$EPS" get txn/a --print-value-only)" == "ok-a" ]]
[[ "$("$ETCDCTL" --endpoints="$EPS" get txn/b --print-value-only)" == "ok-b" ]]

TXN_FAIL=$("$ETCDCTL" --endpoints="$EPS" txn <<'EOF'
value("foo/1") = "wrong-value"

put txn/nope "bad"

put txn/fallback "fallback-ok"

EOF
)
echo "$TXN_FAIL" | grep -q "FAILURE" || { echo "FAIL: expected Txn FAILURE, got: $TXN_FAIL"; exit 1; }
[[ "$("$ETCDCTL" --endpoints="$EPS" get txn/fallback --print-value-only)" == "fallback-ok" ]]

echo "=== 4. DeleteRange (Single + Prefix + prev-kv) ==="
DEL_OUT=$("$ETCDCTL" --endpoints="$EPS" del foo/ --prefix --prev-kv)
echo "$DEL_OUT" | grep -q "3"
[[ -z "$("$ETCDCTL" --endpoints="$EPS" get foo/1 --print-value-only)" ]]

echo "=== 5. Compact & Compacted Revision Error ==="
"$ETCDCTL" --endpoints="$EPS" compact 4
if "$ETCDCTL" --endpoints="$EPS" get foo/1 --rev=2 >/dev/null 2>&1; then
  echo "FAIL: reading compacted rev 2 should have failed"
  exit 1
fi

echo "=== 6. Watch (Live + Historical start_revision Replay) ==="
WATCH_LOG="$TMPDIR/watch.out"
"$ETCDCTL" --endpoints=127.0.0.1:24202 watch wkey/ --prefix --prev-kv >"$WATCH_LOG" 2>&1 &
WPID=$!
sleep 0.3
"$ETCDCTL" --endpoints=127.0.0.1:24201 put wkey/1 wv1
"$ETCDCTL" --endpoints=127.0.0.1:24201 put wkey/1 wv2
"$ETCDCTL" --endpoints=127.0.0.1:24201 del wkey/1
sleep 0.4
kill "$WPID" 2>/dev/null || true
wait "$WPID" 2>/dev/null || true
grep -q "wv1" "$WATCH_LOG" || { echo "FAIL: watch missed wv1"; cat "$WATCH_LOG"; exit 1; }
grep -q "wv2" "$WATCH_LOG" || { echo "FAIL: watch missed wv2"; cat "$WATCH_LOG"; exit 1; }
grep -q "DELETE" "$WATCH_LOG" || { echo "FAIL: watch missed DELETE"; cat "$WATCH_LOG"; exit 1; }

# Historical replay from rev 5
REPLAY_LOG="$TMPDIR/watch-replay.out"
"$ETCDCTL" --endpoints=127.0.0.1:24201 watch wkey/ --prefix --rev=5 >"$REPLAY_LOG" 2>&1 &
RPID=$!
sleep 0.4
kill "$RPID" 2>/dev/null || true
wait "$RPID" 2>/dev/null || true
grep -q "wv1" "$REPLAY_LOG" || { echo "FAIL: watch replay missed wv1"; cat "$REPLAY_LOG"; exit 1; }
grep -q "DELETE" "$REPLAY_LOG" || { echo "FAIL: watch replay missed DELETE"; cat "$REPLAY_LOG"; exit 1; }

echo "=== 7. Lease Grant / Attach / KeepAlive / TTL / Revoke / Auto-Expiry + Watch ==="
LEASE_OUT=$("$ETCDCTL" --endpoints="$EPS" lease grant 30)
LEASE_ID=$(echo "$LEASE_OUT" | awk '{print $2}')
"$ETCDCTL" --endpoints="$EPS" put leased/k1 lv1 --lease="$LEASE_ID"
TTL_OUT=$("$ETCDCTL" --endpoints="$EPS" lease timetolive "$LEASE_ID" --keys)
echo "$TTL_OUT" | grep -q "leased/k1" || { echo "FAIL: lease ttl missing key"; echo "$TTL_OUT"; exit 1; }
"$ETCDCTL" --endpoints="$EPS" lease keep-alive --once "$LEASE_ID" >/dev/null
"$ETCDCTL" --endpoints="$EPS" lease revoke "$LEASE_ID"
[[ -z "$("$ETCDCTL" --endpoints="$EPS" get leased/k1 --print-value-only)" ]]

# Short 2s lease automatic expiration + Watch DELETE event!
SHORT_LEASE=$("$ETCDCTL" --endpoints="$EPS" lease grant 2 | awk '{print $2}')
EXP_WATCH="$TMPDIR/exp-watch.out"
"$ETCDCTL" --endpoints="$EPS" watch expire/k --prev-kv >"$EXP_WATCH" 2>&1 &
EPID=$!
sleep 0.2
"$ETCDCTL" --endpoints="$EPS" put expire/k gone-soon --lease="$SHORT_LEASE"
sleep 3.0
kill "$EPID" 2>/dev/null || true
wait "$EPID" 2>/dev/null || true
[[ -z "$("$ETCDCTL" --endpoints="$EPS" get expire/k --print-value-only)" ]] || { echo "FAIL: expired lease key still present"; exit 1; }
grep -q "DELETE" "$EXP_WATCH" || { echo "FAIL: lease expiry did not emit Watch DELETE"; cat "$EXP_WATCH"; exit 1; }

echo "=== 8. Crash & Restart WAL Durability Recovery ==="
kill -9 "${PIDS[3]}" 2>/dev/null || true
wait "${PIDS[3]}" 2>/dev/null || true
# Wait briefly in case node 3 was leader so surviving nodes 1 & 2 complete Raft failover election.
for _ in $(seq 1 20); do
  if "$ETCDCTL" --endpoints=127.0.0.1:24201,127.0.0.1:24202 put durable/after-crash "survived" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
[[ "$("$ETCDCTL" --endpoints=127.0.0.1:24201,127.0.0.1:24202 get durable/after-crash --print-value-only)" == "survived" ]]
start_node 3
sleep 1.2
RECOVERED=$("$ETCDCTL" --endpoints=127.0.0.1:24203 get durable/after-crash --consistency=s --print-value-only)
[[ "$RECOVERED" == "survived" ]] || { echo "FAIL: node 3 did not recover durable key, got '$RECOVERED'"; exit 1; }

echo "=== ALL REAL etcdctl COMPATIBILITY TESTS PASSED 100%! ==="
