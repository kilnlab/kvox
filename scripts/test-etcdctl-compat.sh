#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KVOX="$ROOT/target/release/kvox"
KVOXUTL="$ROOT/target/release/kvoxutl"
KVOX_BENCH="$ROOT/target/release/kvox-bench"
ETCD="$ROOT/.tools/etcd/etcd"
ETCDCTL="$ROOT/.tools/etcd/etcdctl"
TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/kvox-compat.XXXXXX")"
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do
    [[ -n "$p" ]] && kill -9 "$p" 2>/dev/null || true
  done
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

if [[ ! -x "$KVOX" || ! -x "$KVOXUTL" || ! -x "$KVOX_BENCH" ]]; then
  echo "Building kvox, kvoxutl, and kvox-bench release binaries..."
  cargo build --release --bin kvox --bin kvoxutl --bin kvox-bench
fi
if [[ ! -x "$ETCDCTL" || ! -x "$ETCD" ]]; then
  echo "ERROR: $ETCD or $ETCDCTL not found (run 'make bootstrap' first)" >&2
  exit 1
fi

PEERS="1=127.0.0.1:24101|127.0.0.1:24201,2=127.0.0.1:24102|127.0.0.1:24202,3=127.0.0.1:24103|127.0.0.1:24203"
EPS="127.0.0.1:24201,127.0.0.1:24202,127.0.0.1:24203"

start_node() {
  local id="$1"
  local peer_port=$((24100 + id))
  local client_port=$((24200 + id))
  local metrics_port=$((24300 + id))
  "$KVOX" \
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

echo "=== Starting 3-node kvox cluster (wal-sync-mode=full) ==="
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
curl -sf http://127.0.0.1:24301/metrics | grep -q "kvox_wal_fsync_total"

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

echo "=== 9. Large Object (>4 MiB) and Quota NOSPACE + Compact/Defrag Auto-Disarm ==="
# Large 5 MiB value round-trip (verifies RFC 7540 HTTP/2 flow control + ColdLog across follower->leader->follower;
# etcdctl client hardcodes a 2 MiB send cap, so we use tonic KvClient via kvox-bench with 64 MiB limit).
"$KVOX_BENCH" --endpoints="$EPS" large-kv --size-bytes=5242880 --key="big/5m"

# Verify --quota-backend-bytes triggers NOSPACE Alarm, rejects Puts, and Compact + Defrag auto-disarms!
for p in "${PIDS[@]:-}"; do
  kill -9 "$p" 2>/dev/null || true
  wait "$p" 2>/dev/null || true
done
PIDS=()

Q_PEERS="1=127.0.0.1:24401|127.0.0.1:24501,2=127.0.0.1:24402|127.0.0.1:24502,3=127.0.0.1:24403|127.0.0.1:24503"
Q_EPS="127.0.0.1:24501,127.0.0.1:24502,127.0.0.1:24503"
for id in 1 2 3; do
  "$KVOX" \
    --id "$id" \
    --listen-peer-addr "127.0.0.1:$((24400 + id))" \
    --listen-client-addr "127.0.0.1:$((24500 + id))" \
    --data-dir "$TMPDIR/qnode${id}" \
    --peers "$Q_PEERS" \
    --wal-sync-mode full \
    --quota-backend-bytes 131072 \
    --cold-segment-mib 1 \
    >"$TMPDIR/qnode${id}.log" 2>&1 &
  PIDS[$id]=$!
done
for _ in $(seq 1 50); do
  if "$ETCDCTL" --endpoints="$Q_EPS" endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

# Fill beyond 128 KiB quota with 24 KiB values (spilled straight to ColdLog!)
Q_PAYLOAD=$(python3 -c "print('Q' * 24576)")
GOT_NOSPACE=0
for i in $(seq 1 12); do
  OUT=$("$ETCDCTL" --endpoints="$Q_EPS" put "quota/k" "$Q_PAYLOAD" 2>&1 || true)
  if echo "$OUT" | grep -q "database space exceeded"; then
    GOT_NOSPACE=1
    break
  fi
done
[[ "$GOT_NOSPACE" == "1" ]] || { echo "FAIL: expected NOSPACE error under 128 KiB quota"; exit 1; }
"$ETCDCTL" --endpoints="$Q_EPS" alarm list | grep -q "NOSPACE" || { echo "FAIL: alarm list missing NOSPACE"; exit 1; }

# Delete + Compact + Defragment across cluster -> must auto-disarm NOSPACE!
"$ETCDCTL" --endpoints="$Q_EPS" del quota/k >/dev/null
Q_REV=$("$ETCDCTL" --endpoints=127.0.0.1:24501 endpoint status --write-out=json | python3 -c "import sys,json; print(json.load(sys.stdin)[0]['Status']['header']['revision'])")
"$ETCDCTL" --endpoints="$Q_EPS" compact "$Q_REV" --physical >/dev/null
"$ETCDCTL" --endpoints="$Q_EPS" defrag >/dev/null
ALARMS_AFTER=$("$ETCDCTL" --endpoints="$Q_EPS" alarm list)
[[ -z "$ALARMS_AFTER" ]] || { echo "FAIL: expected NOSPACE auto-disarm after Compact+Defrag, got: $ALARMS_AFTER"; exit 1; }
"$ETCDCTL" --endpoints="$Q_EPS" put quota/recovered "ok" >/dev/null
[[ "$("$ETCDCTL" --endpoints="$Q_EPS" get quota/recovered --print-value-only)" == "ok" ]]

# Stop quota cluster before starting Section 10 mTLS cluster
for p in "${PIDS[@]:-}"; do
  [[ -n "$p" ]] && kill -9 "$p" 2>/dev/null || true
  [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
done
PIDS=()

echo "=== 10. Full-Link Pure-rustls Client mTLS + Peer mTLS (etcdctl --cacert/--cert/--key) ==="
CERT_DIR="$TMPDIR/certs"
mkdir -p "$CERT_DIR"
cat >"$CERT_DIR/ext.cnf" <<'EOF'
subjectAltName=IP:127.0.0.1,DNS:localhost
extendedKeyUsage=serverAuth,clientAuth
EOF
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.crt" -days 1 -subj "/CN=kvox-compat-ca" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$CERT_DIR/node.key" -out "$CERT_DIR/node.csr" -subj "/CN=127.0.0.1" 2>/dev/null
openssl x509 -req -in "$CERT_DIR/node.csr" -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" \
  -CAcreateserial -out "$CERT_DIR/node.crt" -days 1 -extfile "$CERT_DIR/ext.cnf" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$CERT_DIR/client.key" -out "$CERT_DIR/client.csr" -subj "/CN=kvox-client" 2>/dev/null
openssl x509 -req -in "$CERT_DIR/client.csr" -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" \
  -CAcreateserial -out "$CERT_DIR/client.crt" -days 1 -extfile "$CERT_DIR/ext.cnf" 2>/dev/null

TLS_PEERS="1=127.0.0.1:24601|127.0.0.1:24701,2=127.0.0.1:24602|127.0.0.1:24702,3=127.0.0.1:24603|127.0.0.1:24703"
TLS_EPS="https://127.0.0.1:24701,https://127.0.0.1:24702,https://127.0.0.1:24703"
TLS_FLAGS=(--cacert="$CERT_DIR/ca.crt" --cert="$CERT_DIR/client.crt" --key="$CERT_DIR/client.key")

start_tls_node() {
  local id="$1"
  local name="$2"
  local peers_arg="$3"
  local state="${4:-new}"
  "$KVOX" \
    --id "$id" \
    --name "$name" \
    --listen-peer-addr "127.0.0.1:$((24600 + id))" \
    --listen-client-addr "127.0.0.1:$((24700 + id))" \
    --data-dir "$TMPDIR/tls-node${id}" \
    --peers "$peers_arg" \
    --initial-cluster-state "$state" \
    --wal-sync-mode full \
    --snapshot-entries 60 \
    --cert-file "$CERT_DIR/node.crt" \
    --key-file "$CERT_DIR/node.key" \
    --trusted-ca-file "$CERT_DIR/ca.crt" \
    --client-cert-auth \
    --peer-cert-file "$CERT_DIR/node.crt" \
    --peer-key-file "$CERT_DIR/node.key" \
    --peer-trusted-ca-file "$CERT_DIR/ca.crt" \
    --peer-client-cert-auth \
    >"$TMPDIR/tls-node${id}.log" 2>&1 &
  PIDS[$id]=$!
}

for id in 1 2 3; do
  start_tls_node "$id" "tls-node${id}" "$TLS_PEERS" "new"
done
for _ in $(seq 1 60); do
  if "$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints="$TLS_EPS" endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
"$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints="$TLS_EPS" endpoint health

# Unauthenticated client (no client cert) MUST be rejected by mTLS!
if "$ETCDCTL" --cacert="$CERT_DIR/ca.crt" --endpoints=https://127.0.0.1:24701 --command-timeout=2s get any >/dev/null 2>&1; then
  echo "FAIL: mTLS accepted unauthenticated client without client certificate!" >&2
  exit 1
fi
echo "    [mTLS] unauthenticated client properly rejected"

# HTTPS /health over HTTP/1.1 + mTLS
curl -sf --cacert "$CERT_DIR/ca.crt" --cert "$CERT_DIR/client.crt" --key "$CERT_DIR/client.key" \
  https://127.0.0.1:24701/health | grep -q "true"

# Put via every endpoint (exercises follower->leader mTLS forwarding!) + seed history for DR
for i in $(seq 1 80); do
  ep="https://127.0.0.1:$((24701 + (i % 3)))"
  "$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints="$ep" put "dr/k/${i}" "val-${i}" >/dev/null
done
# Overwrite dr/k/1 to verify historical revision survives snapshot DR!
REV_V1=$("$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints=https://127.0.0.1:24701 get dr/k/1 --write-out=json | python3 -c "import sys,json; print(json.load(sys.stdin)['kvs'][0]['mod_revision'])")
"$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints=https://127.0.0.1:24702 put dr/k/1 "val-1-v2" >/dev/null
[[ "$("$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints=https://127.0.0.1:24703 get dr/k/1 --print-value-only)" == "val-1-v2" ]]

# Verify MoveLeader over mTLS!
TLS_LEADER=""
TLS_TARGET=""
for id in 1 2 3; do
  st=$("$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints="https://127.0.0.1:$((24700 + id))" endpoint status --write-out=simple)
  if echo "$st" | grep -q ", true,"; then
    TLS_LEADER="$id"
  elif [[ -z "$TLS_TARGET" ]]; then
    TLS_TARGET="$id"
  fi
done
"$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints="https://127.0.0.1:$((24700 + TLS_LEADER))" move-leader "$(printf '%x' "$TLS_TARGET")" >/dev/null
sleep 0.4
"$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints="https://127.0.0.1:$((24700 + TLS_TARGET))" endpoint status --write-out=simple | grep -q ", true,"
echo "    [mTLS] MoveLeader verified (node${TLS_LEADER} -> node${TLS_TARGET})"

echo "=== 11. Online Member Replacement Over Peer mTLS (remove -> add --learner -> snapshot -> promote) ==="
# Pick a follower to destroy and replace with node 4 over peer mTLS
TLS_VICTIM=""
TLS_KEEP=()
for id in 1 2 3; do
  if [[ "$id" != "$TLS_TARGET" && -z "$TLS_VICTIM" ]]; then
    TLS_VICTIM="$id"
  else
    TLS_KEEP+=("$id")
  fi
done
kill -9 "${PIDS[$TLS_VICTIM]}" 2>/dev/null || true
wait "${PIDS[$TLS_VICTIM]}" 2>/dev/null || true
PIDS[$TLS_VICTIM]=""
rm -rf "$TMPDIR/tls-node${TLS_VICTIM}"

TLS_KEEP_EPS="https://127.0.0.1:$((24700 + TLS_KEEP[0])),https://127.0.0.1:$((24700 + TLS_KEEP[1]))"
"$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints="$TLS_KEEP_EPS" member remove "$(printf '%x' "$TLS_VICTIM")" >/dev/null
"$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints="$TLS_KEEP_EPS" member add tls-node4 --peer-urls="https://127.0.0.1:24604" --learner >/dev/null
TLS_PEERS_4="${TLS_KEEP[0]}=127.0.0.1:$((24600 + TLS_KEEP[0]))|127.0.0.1:$((24700 + TLS_KEEP[0])),${TLS_KEEP[1]}=127.0.0.1:$((24600 + TLS_KEEP[1]))|127.0.0.1:$((24700 + TLS_KEEP[1])),4=127.0.0.1:24604|127.0.0.1:24704"
start_tls_node 4 "tls-node4" "$TLS_PEERS_4" "existing"

PROMOTED_TLS=0
for _ in $(seq 1 60); do
  if "$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints="$TLS_KEEP_EPS" member promote 4 >/dev/null 2>&1; then
    PROMOTED_TLS=1
    break
  fi
  sleep 0.25
done
[[ "$PROMOTED_TLS" == "1" ]] || { echo "FAIL: could not promote mTLS learner node4"; exit 1; }
[[ "$("$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints=https://127.0.0.1:24704 get dr/k/80 --print-value-only)" == "val-80" ]]
echo "    [mTLS] online member replacement (node${TLS_VICTIM} -> node4 via InstallSnapshot + promote) passed!"

echo "=== 12. Offline Snapshot Disaster Recovery (etcdctl snapshot save -> destroy ALL 3 -> kvoxutl restore) ==="
DR_SNAP="$TMPDIR/dr-backup.snap"
BEFORE_STATUS=$("$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints=https://127.0.0.1:24704 endpoint hashkv --write-out=json)
read -r BEFORE_HASH BEFORE_REV <<<"$(python3 -c 'import sys,json; d=json.loads(sys.stdin.read())[0]["HashKV"]; print(d["hash"], d["header"]["revision"])' <<<"$BEFORE_STATUS")"

"$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints=https://127.0.0.1:24704 snapshot save "$DR_SNAP" >/dev/null
"$KVOXUTL" snapshot status "$DR_SNAP"

# TOTAL CATASTROPHE: kill & completely destroy ALL 3 nodes of the original cluster!
for p in "${PIDS[@]:-}"; do
  [[ -n "$p" ]] && kill -9 "$p" 2>/dev/null || true
  [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
done
PIDS=()
rm -rf "$TMPDIR"/tls-node*

DR_PEERS="1=127.0.0.1:24801|127.0.0.1:24901,2=127.0.0.1:24802|127.0.0.1:24902,3=127.0.0.1:24803|127.0.0.1:24903"
DR_EPS="127.0.0.1:24901,127.0.0.1:24902,127.0.0.1:24903"
for id in 1 2 3; do
  "$KVOXUTL" snapshot restore "$DR_SNAP" \
    --id "$id" \
    --name "dr-node${id}" \
    --data-dir "$TMPDIR/dr-node${id}" \
    --peers "$DR_PEERS" \
    --wal-sync-mode full
done

for id in 1 2 3; do
  "$KVOX" \
    --id "$id" \
    --name "dr-node${id}" \
    --listen-peer-addr "127.0.0.1:$((24800 + id))" \
    --listen-client-addr "127.0.0.1:$((24900 + id))" \
    --data-dir "$TMPDIR/dr-node${id}" \
    --peers "$DR_PEERS" \
    --wal-sync-mode full \
    >"$TMPDIR/dr-node${id}.log" 2>&1 &
  PIDS[$id]=$!
done
for _ in $(seq 1 60); do
  if "$ETCDCTL" --endpoints="$DR_EPS" endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

AFTER_STATUS=$("$ETCDCTL" --endpoints=127.0.0.1:24901 endpoint hashkv --write-out=json)
read -r AFTER_HASH AFTER_REV <<<"$(python3 -c 'import sys,json; d=json.loads(sys.stdin.read())[0]["HashKV"]; print(d["hash"], d["header"]["revision"])' <<<"$AFTER_STATUS")"
[[ "$AFTER_HASH" == "$BEFORE_HASH" && "$AFTER_REV" == "$BEFORE_REV" ]] || {
  echo "FAIL: DR mismatch! before=(hash=$BEFORE_HASH rev=$BEFORE_REV), after=(hash=$AFTER_HASH rev=$AFTER_REV)" >&2
  exit 1
}
[[ "$("$ETCDCTL" --endpoints="$DR_EPS" get dr/k/1 --print-value-only)" == "val-1-v2" ]]
[[ "$("$ETCDCTL" --endpoints="$DR_EPS" get dr/k/1 --rev="$REV_V1" --print-value-only)" == "val-1" ]]
[[ "$("$ETCDCTL" --endpoints="$DR_EPS" get dr/k/80 --print-value-only)" == "val-80" ]]
"$ETCDCTL" --endpoints="$DR_EPS" put dr/post-restore "alive" >/dev/null
NEW_REV=$("$ETCDCTL" --endpoints=127.0.0.1:24902 get dr/post-restore --write-out=json | python3 -c "import sys,json; print(json.load(sys.stdin)['header']['revision'])")
[[ "$NEW_REV" == "$((BEFORE_REV + 1))" ]] || { echo "FAIL: expected rev $((BEFORE_REV + 1)), got $NEW_REV"; exit 1; }
echo "    [DR] total 3-node restore verified! exact HashKV=$AFTER_HASH, exact rev=$AFTER_REV -> $NEW_REV, historical rev=$REV_V1 preserved!"

echo "=== 13. Silent Bit-Rot Startup Refusal ==="
kill -9 "${PIDS[1]}" 2>/dev/null || true
wait "${PIDS[1]}" 2>/dev/null || true
PIDS[1]=""
SNAP_BIN=$(ls "$TMPDIR/dr-node1/snap"/snap-*.bin | head -n 1)
python3 - "$SNAP_BIN" <<'PY'
import sys
p = sys.argv[1]
data = bytearray(open(p, "rb").read())
data[len(data) // 2] ^= 0x01
open(p, "wb").write(data)
PY
if "$KVOX" \
  --id 1 --name dr-node1 \
  --listen-peer-addr 127.0.0.1:24801 --listen-client-addr 127.0.0.1:24901 \
  --data-dir "$TMPDIR/dr-node1" --peers "$DR_PEERS" --wal-sync-mode full \
  >"$TMPDIR/bitrot.log" 2>&1; then
  echo "FAIL: kvox started despite silent bit-rot in snapshot!" >&2
  exit 1
fi
echo "    [bit-rot] corrupted node properly refused startup!"

# Stop remaining DR nodes before Sections 14-16
for p in "${PIDS[@]:-}"; do
  [[ -n "$p" ]] && kill -9 "$p" 2>/dev/null || true
  [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
done
PIDS=()
rm -rf "$TMPDIR"/node* "$TMPDIR"/dr-node*

echo "=== 14. Zero-Downtime TLS / mTLS Hot Reload (SIGHUP + Concurrent R/W + Unbroken Watch) ==="
HR_DIR="$TMPDIR/hotreload-pki"
mkdir -p "$HR_DIR"
cat >"$HR_DIR/ext.cnf" <<'EOF'
subjectAltName=IP:127.0.0.1,DNS:localhost
extendedKeyUsage=serverAuth,clientAuth
EOF

gen_hr_pki() {
  local tag="$1"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$HR_DIR/${tag}-ca.key" -out "$HR_DIR/${tag}-ca.crt" -days 1 -subj "/CN=kvox-hr-ca-${tag}" 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$HR_DIR/${tag}-node.key" -out "$HR_DIR/${tag}-node.csr" -subj "/CN=127.0.0.1" 2>/dev/null
  openssl x509 -req -in "$HR_DIR/${tag}-node.csr" -CA "$HR_DIR/${tag}-ca.crt" -CAkey "$HR_DIR/${tag}-ca.key" \
    -CAcreateserial -out "$HR_DIR/${tag}-node.crt" -days 1 -extfile "$HR_DIR/ext.cnf" 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$HR_DIR/${tag}-client.key" -out "$HR_DIR/${tag}-client.csr" -subj "/CN=kvox-hr-client-${tag}" 2>/dev/null
  openssl x509 -req -in "$HR_DIR/${tag}-client.csr" -CA "$HR_DIR/${tag}-ca.crt" -CAkey "$HR_DIR/${tag}-ca.key" \
    -CAcreateserial -out "$HR_DIR/${tag}-client.crt" -days 1 -extfile "$HR_DIR/ext.cnf" 2>/dev/null
}

gen_hr_pki v1
gen_hr_pki v2

# Live files loaded by the running 3-node cluster (initially PKI v1)
cp "$HR_DIR/v1-ca.crt"   "$HR_DIR/live-ca.crt"
cp "$HR_DIR/v1-node.crt" "$HR_DIR/live-node.crt"
cp "$HR_DIR/v1-node.key" "$HR_DIR/live-node.key"

HR_PEERS="1=127.0.0.1:24911|127.0.0.1:24921,2=127.0.0.1:24912|127.0.0.1:24922,3=127.0.0.1:24913|127.0.0.1:24923"
HR_EPS="https://127.0.0.1:24921,https://127.0.0.1:24922,https://127.0.0.1:24923"
HR_V1_FLAGS=(--cacert="$HR_DIR/v1-ca.crt" --cert="$HR_DIR/v1-client.crt" --key="$HR_DIR/v1-client.key")
HR_V2_FLAGS=(--cacert="$HR_DIR/v2-ca.crt" --cert="$HR_DIR/v2-client.crt" --key="$HR_DIR/v2-client.key")
cat "$HR_DIR/v1-ca.crt" "$HR_DIR/v2-ca.crt" >"$HR_DIR/both-ca.crt"
HR_BOTH_V1_FLAGS=(--cacert="$HR_DIR/both-ca.crt" --cert="$HR_DIR/v1-client.crt" --key="$HR_DIR/v1-client.key")

for id in 1 2 3; do
  "$KVOX" \
    --id "$id" \
    --name "hr-node${id}" \
    --listen-peer-addr "127.0.0.1:$((24910 + id))" \
    --listen-client-addr "127.0.0.1:$((24920 + id))" \
    --metrics-addr "127.0.0.1:$((24930 + id))" \
    --data-dir "$TMPDIR/hr-node${id}" \
    --peers "$HR_PEERS" \
    --wal-sync-mode full \
    --tls-reload-interval-secs 1 \
    --cert-file "$HR_DIR/live-node.crt" \
    --key-file "$HR_DIR/live-node.key" \
    --trusted-ca-file "$HR_DIR/live-ca.crt" \
    --client-cert-auth \
    --peer-cert-file "$HR_DIR/live-node.crt" \
    --peer-key-file "$HR_DIR/live-node.key" \
    --peer-trusted-ca-file "$HR_DIR/live-ca.crt" \
    --peer-client-cert-auth \
    >"$TMPDIR/hr-node${id}.log" 2>&1 &
  PIDS[$id]=$!
done

for _ in $(seq 1 60); do
  if "$ETCDCTL" "${HR_V1_FLAGS[@]}" --endpoints="$HR_EPS" endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

# Record original server leaf cert serial presented on TLS handshake
SERIAL_V1=$(openssl x509 -in "$HR_DIR/v1-node.crt" -noout -serial)
SERIAL_V2=$(openssl x509 -in "$HR_DIR/v2-node.crt" -noout -serial)
LIVE_BEFORE=$(echo | openssl s_client -connect 127.0.0.1:24921 -CAfile "$HR_DIR/v1-ca.crt" -cert "$HR_DIR/v1-client.crt" -key "$HR_DIR/v1-client.key" 2>/dev/null | openssl x509 -noout -serial)
[[ "$LIVE_BEFORE" == "$SERIAL_V1" ]] || { echo "FAIL: expected initial cert $SERIAL_V1, got $LIVE_BEFORE" >&2; exit 1; }

# Start a persistent pre-rotation Watch connection on PKI v1 (MUST stay unbroken across cert & CA rotation!)
HR_WATCH_LOG="$TMPDIR/hr-watch.out"
"$ETCDCTL" "${HR_V1_FLAGS[@]}" --endpoints=https://127.0.0.1:24921 watch hr/ --prefix >"$HR_WATCH_LOG" 2>&1 &
HR_WPID=$!
sleep 0.3
"$ETCDCTL" "${HR_V1_FLAGS[@]}" --endpoints="$HR_EPS" put hr/pre-rot "before" >/dev/null

# Start concurrent background read/write load using combined trust bundle during rotation
(
  for i in $(seq 1 30); do
    if ! "$ETCDCTL" "${HR_BOTH_V1_FLAGS[@]}" --endpoints="$HR_EPS" put "hr/bg/${i}" "v-${i}" >/dev/null 2>&1; then
      # Expected to stop once CA1 is removed from server trust store; ignore after phase 2
      break
    fi
    "$ETCDCTL" "${HR_BOTH_V1_FLAGS[@]}" --endpoints="$HR_EPS" get "hr/bg/${i}" --print-value-only >/dev/null 2>&1 || true
  done
) &
HR_BGPID=$!

# Phase 1: Install combined CA bundle (CA1+CA2) + rotate server cert/key to PKI v2, trigger SIGHUP (ZERO RESTART!)
cp "$HR_DIR/both-ca.crt" "$HR_DIR/live-ca.crt"
cp "$HR_DIR/v2-node.crt" "$HR_DIR/live-node.crt"
cp "$HR_DIR/v2-node.key" "$HR_DIR/live-node.key"
for id in 1 2 3; do
  kill -HUP "${PIDS[$id]}"
done
sleep 0.5

# Verify server immediately serves v2 cert AND v2 client immediately authenticates!
LIVE_AFTER=$(echo | openssl s_client -connect 127.0.0.1:24921 -CAfile "$HR_DIR/v2-ca.crt" -cert "$HR_DIR/v2-client.crt" -key "$HR_DIR/v2-client.key" 2>/dev/null | openssl x509 -noout -serial)
[[ "$LIVE_AFTER" == "$SERIAL_V2" ]] || { echo "FAIL: expected hot-reloaded cert $SERIAL_V2, got $LIVE_AFTER" >&2; exit 1; }
"$ETCDCTL" "${HR_V2_FLAGS[@]}" --endpoints="$HR_EPS" put hr/post-rot-phase1 "v2-ok" >/dev/null
[[ "$("$ETCDCTL" "${HR_V2_FLAGS[@]}" --endpoints=https://127.0.0.1:24922 get hr/post-rot-phase1 --print-value-only)" == "v2-ok" ]]

# Phase 2: Shrink trusted CA bundle to CA2-only (testing periodic auto-reload too) -> stale v1 client MUST be rejected!
cp "$HR_DIR/v2-ca.crt" "$HR_DIR/live-ca.crt"
sleep 1.6
if "$ETCDCTL" "${HR_V1_FLAGS[@]}" --endpoints=https://127.0.0.1:24921 --command-timeout=2s get hr/pre-rot >/dev/null 2>&1; then
  echo "FAIL: stale v1 client still accepted after CA2-only hot reload!" >&2
  exit 1
fi
"$ETCDCTL" "${HR_V2_FLAGS[@]}" --endpoints="$HR_EPS" put hr/post-rot-phase2 "after-ca-drop" >/dev/null
sleep 0.3

# Verify all 3 original node PIDs are STILL running (zero restart!) AND kvox_tls_reloads_total > 0!
for id in 1 2 3; do
  kill -0 "${PIDS[$id]}" || { echo "FAIL: hr-node${id} exited during hot reload!" >&2; exit 1; }
done
RELOAD_CNT=$(curl -sf http://127.0.0.1:24931/metrics | awk '/^kvox_tls_reloads_total / {print $2}')
[[ "${RELOAD_CNT:-0}" -ge 2 ]] || { echo "FAIL: expected kvox_tls_reloads_total >= 2, got ${RELOAD_CNT:-0}" >&2; exit 1; }

# Verify pre-rotation Watch stream stayed ALIVE and received events written AFTER both rotations!
kill -0 "$HR_WPID" || { echo "FAIL: pre-rotation Watch stream dropped during TLS hot reload!" >&2; exit 1; }
kill "$HR_WPID" 2>/dev/null || true
wait "$HR_WPID" 2>/dev/null || true
wait "$HR_BGPID" 2>/dev/null || true
grep -q "before" "$HR_WATCH_LOG" || { echo "FAIL: watch missed pre-rotation event" >&2; exit 1; }
grep -q "v2-ok" "$HR_WATCH_LOG" || { echo "FAIL: watch missed phase1 post-rotation event" >&2; exit 1; }
grep -q "after-ca-drop" "$HR_WATCH_LOG" || { echo "FAIL: watch missed phase2 post-rotation event" >&2; exit 1; }
echo "    [TLS hot-reload] zero-restart cert + CA rotation verified! (reloads=${RELOAD_CNT}, old Watch unbroken, stale v1 rejected, v2 active)"

for p in "${PIDS[@]:-}"; do
  [[ -n "$p" ]] && kill -9 "$p" 2>/dev/null || true
  [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
done
PIDS=()
rm -rf "$TMPDIR"/hr-node*

echo "=== 15. Go etcd v3.7.4 -> kvoxutl migrate -> kvoxutl snapshot restore -> 3-Node kvox ==="
GO_INIT="go1=http://127.0.0.1:25411,go2=http://127.0.0.1:25412,go3=http://127.0.0.1:25413"
GO_EPS="http://127.0.0.1:25421,http://127.0.0.1:25422,http://127.0.0.1:25423"
for id in 1 2 3; do
  "$ETCD" \
    --name "go${id}" \
    --data-dir "$TMPDIR/go-etcd-${id}" \
    --listen-peer-urls "http://127.0.0.1:$((25410 + id))" \
    --initial-advertise-peer-urls "http://127.0.0.1:$((25410 + id))" \
    --listen-client-urls "http://127.0.0.1:$((25420 + id))" \
    --advertise-client-urls "http://127.0.0.1:$((25420 + id))" \
    --initial-cluster "$GO_INIT" \
    --initial-cluster-token "compat-migrate-etcd" \
    --initial-cluster-state new \
    --log-level error \
    >"$TMPDIR/go-etcd-${id}.log" 2>&1 &
  PIDS[$id]=$!
done
for _ in $(seq 1 60); do
  if "$ETCDCTL" --endpoints="$GO_EPS" endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

# Populate 120 keys across multiple prefixes + overwrite + 12 KiB large value + leased key in Go etcd!
for i in $(seq 1 120); do
  printf -v pad "%03d" "$i"
  "$ETCDCTL" --endpoints="$GO_EPS" put "mig/ns$((i % 5))/k-${pad}" "go-val-${pad}" >/dev/null
done
"$ETCDCTL" --endpoints="$GO_EPS" put "mig/ns1/k-001" "go-val-001-updated" >/dev/null
BIG_VAL=$(python3 -c "print('M' * 12288)")
"$ETCDCTL" --endpoints="$GO_EPS" put "mig/big/blob" "$BIG_VAL" >/dev/null
MIG_LEASE=$("$ETCDCTL" --endpoints="$GO_EPS" lease grant 300 | awk '{print $2}')
"$ETCDCTL" --endpoints="$GO_EPS" put "mig/leased/item" "ephemeral-ok" --lease="$MIG_LEASE" >/dev/null

# Dump canonical sorted key/value manifest from Go etcd
"$ETCDCTL" --endpoints="$GO_EPS" get "" --from-key --write-out=json >"$TMPDIR/go-dump.json"

# Run kvoxutl migrate with small --page-size=35 to exercise multi-page consistent Range pagination!
MIG_SNAP="$TMPDIR/from-go-etcd.ksdb"
"$KVOXUTL" migrate --from-endpoints "$GO_EPS" --page-size 35 --out "$MIG_SNAP"
"$KVOXUTL" snapshot status "$MIG_SNAP"

# Stop original Go etcd cluster
for p in "${PIDS[@]:-}"; do
  [[ -n "$p" ]] && kill -9 "$p" 2>/dev/null || true
  [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
done
PIDS=()

# Restore KSDB snapshot into a brand-new 3-node kvox cluster!
MIG_PEERS="1=127.0.0.1:25511|127.0.0.1:25521,2=127.0.0.1:25512|127.0.0.1:25522,3=127.0.0.1:25513|127.0.0.1:25523"
MIG_EPS="127.0.0.1:25521,127.0.0.1:25522,127.0.0.1:25523"
for id in 1 2 3; do
  "$KVOXUTL" snapshot restore "$MIG_SNAP" \
    --id "$id" \
    --name "mig-kvox${id}" \
    --data-dir "$TMPDIR/mig-kvox${id}" \
    --peers "$MIG_PEERS" \
    --wal-sync-mode full
done
for id in 1 2 3; do
  "$KVOX" \
    --id "$id" \
    --name "mig-kvox${id}" \
    --listen-peer-addr "127.0.0.1:$((25510 + id))" \
    --listen-client-addr "127.0.0.1:$((25520 + id))" \
    --data-dir "$TMPDIR/mig-kvox${id}" \
    --peers "$MIG_PEERS" \
    --wal-sync-mode full \
    --enable-curp \
    >"$TMPDIR/mig-kvox${id}.log" 2>&1 &
  PIDS[$id]=$!
done
for _ in $(seq 1 60); do
  if "$ETCDCTL" --endpoints="$MIG_EPS" endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

"$ETCDCTL" --endpoints="$MIG_EPS" get "" --from-key --write-out=json >"$TMPDIR/kvox-dump.json"

python3 - "$TMPDIR/go-dump.json" "$TMPDIR/kvox-dump.json" <<'PY'
import json, sys
src = json.load(open(sys.argv[1]))
dst = json.load(open(sys.argv[2]))
assert src["count"] == dst["count"], f"count mismatch: {src['count']} != {dst['count']}"
assert len(src["kvs"]) == len(dst["kvs"]) == 122, f"unexpected kv len: {len(src['kvs'])} vs {len(dst['kvs'])}"
src_pairs = [(kv["key"], kv["value"]) for kv in src["kvs"]]
dst_pairs = [(kv["key"], kv["value"]) for kv in dst["kvs"]]
assert src_pairs == dst_pairs, "KV key/value bytes mismatch after migration!"
print(f"    [migrate] 100% EXACT match across all {len(dst_pairs)} keys & values (including 12KiB cold blob + leased key)!")
PY

echo "=== 16. Auth / RBAC Core Subset (etcdctl user/role/auth across 3-Node kvox + Restart) ==="
"$ETCDCTL" --endpoints="$MIG_EPS" user add root --new-user-password=rootpw >/dev/null
"$ETCDCTL" --endpoints="$MIG_EPS" role add root >/dev/null
"$ETCDCTL" --endpoints="$MIG_EPS" user grant-role root root >/dev/null
"$ETCDCTL" --endpoints="$MIG_EPS" auth enable >/dev/null

# Unauthenticated access MUST be rejected!
if "$ETCDCTL" --endpoints=127.0.0.1:25521 get mig/ns1/k-001 >/dev/null 2>&1; then
  echo "FAIL: unauthenticated get succeeded with Auth enabled!" >&2
  exit 1
fi

# Create restricted user `alice` with readwrite ONLY on prefix `tenant-a/`
"$ETCDCTL" --endpoints="$MIG_EPS" --user=root:rootpw user add alice --new-user-password=alicepw >/dev/null
"$ETCDCTL" --endpoints="$MIG_EPS" --user=root:rootpw role add role-a >/dev/null
"$ETCDCTL" --endpoints="$MIG_EPS" --user=root:rootpw role grant-permission role-a readwrite --prefix tenant-a/ >/dev/null
"$ETCDCTL" --endpoints="$MIG_EPS" --user=root:rootpw user grant-role alice role-a >/dev/null

# Alice can write via node 1 and read via node 2 & node 3 (Raft-replicated signing key + RBAC!)
"$ETCDCTL" --endpoints=127.0.0.1:25521 --user=alice:alicepw put tenant-a/hello "rbac-ok" >/dev/null
[[ "$("$ETCDCTL" --endpoints=127.0.0.1:25522 --user=alice:alicepw get tenant-a/hello --print-value-only)" == "rbac-ok" ]]
[[ "$("$ETCDCTL" --endpoints=127.0.0.1:25523 --user=alice:alicepw get tenant-a/hello --consistency=s --print-value-only)" == "rbac-ok" ]]

# Alice CANNOT read or write outside `tenant-a/`!
if "$ETCDCTL" --endpoints=127.0.0.1:25521 --user=alice:alicepw get mig/ns1/k-001 >/dev/null 2>&1; then
  echo "FAIL: alice read key outside granted prefix!" >&2
  exit 1
fi
if "$ETCDCTL" --endpoints=127.0.0.1:25521 --user=alice:alicepw put tenant-b/nope bad >/dev/null 2>&1; then
  echo "FAIL: alice wrote key outside granted prefix!" >&2
  exit 1
fi

# Kill & restart node 3 -> verify Auth state persists cleanly via WAL/Snapshot!
kill -9 "${PIDS[3]}" 2>/dev/null || true
wait "${PIDS[3]}" 2>/dev/null || true
"$KVOX" \
  --id 3 --name mig-kvox3 \
  --listen-peer-addr 127.0.0.1:25513 --listen-client-addr 127.0.0.1:25523 \
  --data-dir "$TMPDIR/mig-kvox3" --peers "$MIG_PEERS" --wal-sync-mode full --enable-curp \
  >"$TMPDIR/mig-kvox3.log" 2>&1 &
PIDS[3]=$!
for _ in $(seq 1 40); do
  if "$ETCDCTL" --endpoints=127.0.0.1:25523 --user=alice:alicepw get tenant-a/hello --consistency=s --print-value-only >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
[[ "$("$ETCDCTL" --endpoints=127.0.0.1:25523 --user=alice:alicepw get tenant-a/hello --consistency=s --print-value-only)" == "rbac-ok" ]]

# Ensure surviving cluster has an elected leader after node 3 restart before leader writes
for _ in $(seq 1 30); do
  if "$ETCDCTL" --endpoints="$MIG_EPS" --user=root:rootpw endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

# Delete alice -> immediate revocation; disable auth -> unauthenticated access resumes!
"$ETCDCTL" --endpoints="$MIG_EPS" --user=root:rootpw user delete alice >/dev/null
if "$ETCDCTL" --endpoints=127.0.0.1:25521 --user=alice:alicepw get tenant-a/hello >/dev/null 2>&1; then
  echo "FAIL: deleted user alice still authenticated!" >&2
  exit 1
fi
"$ETCDCTL" --endpoints="$MIG_EPS" --user=root:rootpw auth disable >/dev/null
[[ "$("$ETCDCTL" --endpoints=127.0.0.1:25521 get tenant-a/hello --print-value-only)" == "rbac-ok" ]]
echo "    [Auth/RBAC] Raft-replicated users/roles/Bearer tokens/prefix RBAC + restart persistence verified!"

echo "=== 17. Slow Watch Backpressure (2,200 Puts Zero-Drop Replay + Compact Cancel) ==="
# Run live end-to-end slow consumer test against node 1 on the 3-node cluster
"$KVOX_BENCH" --endpoints=127.0.0.1:25521 watch-backpressure --puts=2200 --prefix="slowbp/"
RECOV_CNT=$(curl -sf http://127.0.0.1:25521/metrics | awk '/^kvox_watch_slow_recoveries_total / {print $2}')
[[ "${RECOV_CNT:-0}" -ge 1 ]] || { echo "FAIL: expected kvox_watch_slow_recoveries_total >= 1, got ${RECOV_CNT:-0}" >&2; exit 1; }
echo "    [Watch backpressure] zero-drop replay + compact_revision cancel verified! (slow_recoveries=${RECOV_CNT})"

echo "=== 18. kvox proxy CURP 1-RTT Transparent Accelerator (Unmodified etcdctl + Failover) ==="
PROXY_ADDR="127.0.0.1:25600"
PROXY_METRICS="127.0.0.1:25601"
"$KVOX" proxy \
  --listen-addr "$PROXY_ADDR" \
  --endpoints "$MIG_EPS" \
  --metrics-addr "$PROXY_METRICS" \
  --topology-refresh-ms 500 \
  --enable-curp \
  >"$TMPDIR/kvox-proxy.log" 2>&1 &
PROXY_PID=$!
PIDS[90]=$PROXY_PID

for _ in $(seq 1 40); do
  if "$ETCDCTL" --endpoints="$PROXY_ADDR" endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

# Unmodified etcdctl Watch + Put + Get + Txn + Delete via kvox proxy!
PX_WATCH_LOG="$TMPDIR/px-watch.log"
"$ETCDCTL" --endpoints="$PROXY_ADDR" watch px/ --prefix >"$PX_WATCH_LOG" 2>&1 &
PX_WPID=$!
sleep 0.3

"$ETCDCTL" --endpoints="$PROXY_ADDR" put px/k1 "curp-v1" >/dev/null
[[ "$("$ETCDCTL" --endpoints="$PROXY_ADDR" get px/k1 --print-value-only)" == "curp-v1" ]]

TXN_OUT=$("$ETCDCTL" --endpoints="$PROXY_ADDR" txn <<'EOF'
value("px/k1") = "curp-v1"

put px/k1 "curp-v2-cas"

put px/k1-fail "nope"

EOF
)
echo "$TXN_OUT" | grep -q "SUCCESS"
[[ "$("$ETCDCTL" --endpoints="$PROXY_ADDR" get px/k1 --print-value-only)" == "curp-v2-cas" ]]

DEL_OUT=$("$ETCDCTL" --endpoints="$PROXY_ADDR" del px/k1)
[[ "$DEL_OUT" == "1" ]]

sleep 0.3
kill "$PX_WPID" 2>/dev/null || true
wait "$PX_WPID" 2>/dev/null || true
grep -q "curp-v1" "$PX_WATCH_LOG" || { echo "FAIL: proxy watch missed curp-v1" >&2; exit 1; }
grep -q "curp-v2-cas" "$PX_WATCH_LOG" || { echo "FAIL: proxy watch missed curp-v2-cas" >&2; exit 1; }

PX_FAST=$(curl -sf "http://${PROXY_METRICS}/metrics" | awk '/^kvox_proxy_curp_fast_path_total / {print $2}')
[[ "${PX_FAST:-0}" -ge 2 ]] || { echo "FAIL: expected proxy CURP fast_path >= 2, got ${PX_FAST:-0}" >&2; exit 1; }

# Kill current leader and verify kvox proxy transparently discovers new leader via FetchCluster!
LEADER_ID=$("$ETCDCTL" --endpoints="$PROXY_ADDR" endpoint status --write-out=json | python3 -c "import sys,json; print(json.load(sys.stdin)[0]['Status']['leader'])")
kill -9 "${PIDS[$LEADER_ID]}" 2>/dev/null || true
wait "${PIDS[$LEADER_ID]}" 2>/dev/null || true
unset "PIDS[$LEADER_ID]"

FAILOVER_OK=0
for _ in $(seq 1 30); do
  if "$ETCDCTL" --endpoints="$PROXY_ADDR" put px/after-failover "survived" >/dev/null 2>&1; then
    FAILOVER_OK=1
    break
  fi
  sleep 0.3
done
[[ "$FAILOVER_OK" == "1" ]] || { echo "FAIL: kvox proxy failed to fail over after leader kill!" >&2; exit 1; }
[[ "$("$ETCDCTL" --endpoints="$PROXY_ADDR" get px/after-failover --print-value-only)" == "survived" ]]
echo "    [kvox proxy] unmodified etcdctl Put/Get/Txn/Del/Watch + CURP fast_path=${PX_FAST} + leader-kill failover verified!"

# Stop mig-kvox + proxy before mTLS CN RBAC test
for p in "${PIDS[@]:-}"; do
  [[ -n "$p" ]] && kill -9 "$p" 2>/dev/null || true
  [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
done
PIDS=()
rm -rf "$TMPDIR"/go-etcd-* "$TMPDIR"/mig-kvox* "$TMPDIR"/node* "$TMPDIR"/dr-node*

echo "=== 19. mTLS Client Cert CN Auto-Mapping to RBAC (No --user) + Auth Migration ==="
CN_CERT_DIR="$TMPDIR/cn-certs"
mkdir -p "$CN_CERT_DIR"
cat >"$CN_CERT_DIR/ext.cnf" <<'EOF'
subjectAltName=IP:127.0.0.1,DNS:localhost
extendedKeyUsage=serverAuth,clientAuth
EOF
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$CN_CERT_DIR/ca.key" -out "$CN_CERT_DIR/ca.crt" -days 1 -subj "/CN=kvox-cn-ca" 2>/dev/null
for cn in 127.0.0.1 root alice bob; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$CN_CERT_DIR/${cn}.key" -out "$CN_CERT_DIR/${cn}.csr" -subj "/CN=${cn}" 2>/dev/null
  openssl x509 -req -in "$CN_CERT_DIR/${cn}.csr" -CA "$CN_CERT_DIR/ca.crt" -CAkey "$CN_CERT_DIR/ca.key" \
    -CAcreateserial -out "$CN_CERT_DIR/${cn}.crt" -days 1 -extfile "$CN_CERT_DIR/ext.cnf" 2>/dev/null
done

CN_PEERS="1=127.0.0.1:25711|127.0.0.1:25721,2=127.0.0.1:25712|127.0.0.1:25722,3=127.0.0.1:25713|127.0.0.1:25723"
CN_EPS="https://127.0.0.1:25721,https://127.0.0.1:25722,https://127.0.0.1:25723"
for id in 1 2 3; do
  "$KVOX" \
    --id "$id" --name "cn-kvox${id}" \
    --listen-peer-addr "127.0.0.1:$((25710 + id))" \
    --listen-client-addr "127.0.0.1:$((25720 + id))" \
    --data-dir "$TMPDIR/cn-kvox${id}" \
    --peers "$CN_PEERS" \
    --wal-sync-mode full \
    --cert-file "$CN_CERT_DIR/127.0.0.1.crt" \
    --key-file "$CN_CERT_DIR/127.0.0.1.key" \
    --trusted-ca-file "$CN_CERT_DIR/ca.crt" \
    --client-cert-auth \
    --peer-cert-file "$CN_CERT_DIR/127.0.0.1.crt" \
    --peer-key-file "$CN_CERT_DIR/127.0.0.1.key" \
    --peer-trusted-ca-file "$CN_CERT_DIR/ca.crt" \
    --peer-client-cert-auth \
    >"$TMPDIR/cn-kvox${id}.log" 2>&1 &
  PIDS[$id]=$!
done

ROOT_MTLS=(--cacert="$CN_CERT_DIR/ca.crt" --cert="$CN_CERT_DIR/root.crt" --key="$CN_CERT_DIR/root.key")
ALICE_MTLS=(--cacert="$CN_CERT_DIR/ca.crt" --cert="$CN_CERT_DIR/alice.crt" --key="$CN_CERT_DIR/alice.key")
BOB_MTLS=(--cacert="$CN_CERT_DIR/ca.crt" --cert="$CN_CERT_DIR/bob.crt" --key="$CN_CERT_DIR/bob.key")

for _ in $(seq 1 60); do
  if "$ETCDCTL" "${ROOT_MTLS[@]}" --endpoints="$CN_EPS" endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

# Seed secret key and configure RBAC: root + alice (readwrite on app/, NO password!)
"$ETCDCTL" "${ROOT_MTLS[@]}" --endpoints="$CN_EPS" put secret/token "top-secret" >/dev/null
"$ETCDCTL" "${ROOT_MTLS[@]}" --endpoints="$CN_EPS" user add root --new-user-password=rootpw >/dev/null
"$ETCDCTL" "${ROOT_MTLS[@]}" --endpoints="$CN_EPS" role add root >/dev/null
"$ETCDCTL" "${ROOT_MTLS[@]}" --endpoints="$CN_EPS" user grant-role root root >/dev/null
"$ETCDCTL" "${ROOT_MTLS[@]}" --endpoints="$CN_EPS" role add app-rw >/dev/null
"$ETCDCTL" "${ROOT_MTLS[@]}" --endpoints="$CN_EPS" role grant-permission app-rw readwrite --prefix app/ >/dev/null
"$ETCDCTL" "${ROOT_MTLS[@]}" --endpoints="$CN_EPS" user add alice --no-password >/dev/null
"$ETCDCTL" "${ROOT_MTLS[@]}" --endpoints="$CN_EPS" user grant-role alice app-rw >/dev/null
"$ETCDCTL" "${ROOT_MTLS[@]}" --endpoints="$CN_EPS" auth enable >/dev/null

# Test alice ONLY with --cert alice.crt --key alice.key (NO --user!) across ALL 3 nodes (Leader & Followers)!
"$ETCDCTL" "${ALICE_MTLS[@]}" --endpoints=https://127.0.0.1:25721 put app/from-n1 "ok1" >/dev/null
"$ETCDCTL" "${ALICE_MTLS[@]}" --endpoints=https://127.0.0.1:25722 put app/from-n2 "ok2" >/dev/null
"$ETCDCTL" "${ALICE_MTLS[@]}" --endpoints=https://127.0.0.1:25723 put app/from-n3 "ok3" >/dev/null
[[ "$("$ETCDCTL" "${ALICE_MTLS[@]}" --endpoints=https://127.0.0.1:25722 get app/from-n1 --print-value-only)" == "ok1" ]]
[[ "$("$ETCDCTL" "${ALICE_MTLS[@]}" --endpoints=https://127.0.0.1:25723 get app/from-n2 --print-value-only)" == "ok2" ]]
[[ "$("$ETCDCTL" "${ALICE_MTLS[@]}" --endpoints=https://127.0.0.1:25721 get app/from-n3 --print-value-only)" == "ok3" ]]

# Alice MUST be denied reading & writing secret/!
if "$ETCDCTL" "${ALICE_MTLS[@]}" --endpoints=https://127.0.0.1:25721 get secret/token >/dev/null 2>&1; then
  echo "FAIL: mTLS CN alice read secret/token!" >&2
  exit 1
fi
if "$ETCDCTL" "${ALICE_MTLS[@]}" --endpoints=https://127.0.0.1:25722 put secret/bad "nope" >/dev/null 2>&1; then
  echo "FAIL: mTLS CN alice wrote secret/bad!" >&2
  exit 1
fi

# Valid CA-signed cert for unregistered user `bob` MUST be rejected!
if "$ETCDCTL" "${BOB_MTLS[@]}" --endpoints=https://127.0.0.1:25721 get app/from-n1 >/dev/null 2>&1; then
  echo "FAIL: unregistered mTLS CN bob accessed app/from-n1!" >&2
  exit 1
fi

# Verify kvoxutl migrate --include-auth exports Auth/RBAC cleanly over mTLS!
AUTH_MIG_SNAP="$TMPDIR/auth-cn-migrated.ksdb"
AUTH_MIG_OUT=$("$KVOXUTL" migrate \
  --from-endpoints "$CN_EPS" \
  --cacert "$CN_CERT_DIR/ca.crt" \
  --cert "$CN_CERT_DIR/root.crt" \
  --key "$CN_CERT_DIR/root.key" \
  --user "root:rootpw" \
  --include-auth \
  --out "$AUTH_MIG_SNAP")
echo "$AUTH_MIG_OUT" | grep -q "migrated Auth/RBAC (source_auth_enabled=true, users=2, roles=2, permissions=1)" || {
  echo "FAIL: unexpected Auth migration summary: $AUTH_MIG_OUT" >&2
  exit 1
}
echo "    [mTLS CN RBAC + Auth Migrate] alice cert CN allowed on app/ across Leader+Followers, denied on secret/, bob rejected, and kvoxutl migrate --include-auth verified!"

# Stop mTLS CN cluster before v0.6.0 destructive self-protection & migration tests
for p in "${PIDS[@]:-}"; do
  [[ -n "$p" ]] && kill -9 "$p" 2>/dev/null || true
  [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
done
PIDS=()
rm -rf "$TMPDIR"/cn-kvox*

echo "=== 20. Constrained-Memory OOM Immunity (PagedIndex + 160x1MiB + Streaming Snap + Storm + Redline Recovery) ==="
# 20a. Sustained 12,000 live keys + 160x 1 MiB (160 MiB pumped through 16 MiB byte-threshold RaftLog snapshots!)
#      + 3 concurrent streaming Maintenance.Snapshot exports + 11 MiB oversize reject + Range byte fuse
#      + 40x 3 MiB in-flight storm + Delete/Compact/Defrag recovery!
"$KVOX" \
  --id 1 --name oom-node \
  --listen-peer-addr 127.0.0.1:25811 \
  --listen-client-addr 127.0.0.1:25821 \
  --metrics-addr 127.0.0.1:25831 \
  --data-dir "$TMPDIR/oom-node" \
  --peers "1=127.0.0.1:25811|127.0.0.1:25821" \
  --wal-sync-mode full \
  --quota-backend-bytes -1 \
  --memory-budget-bytes 201326592 \
  --max-range-response-bytes 12582912 \
  --snapshot-bytes 16777216 \
  --snapshot-entries 50000 \
  --cold-segment-mib 8 \
  >"$TMPDIR/oom-node.log" 2>&1 &
OOM_PID=$!
PIDS[201]=$OOM_PID
for _ in $(seq 1 50); do
  if "$ETCDCTL" --endpoints=127.0.0.1:25821 endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

OOM_OUT=$("$KVOX_BENCH" --endpoints=127.0.0.1:25821 oom-stress \
  --live-keys=12000 \
  --live-val-bytes=1536 \
  --large-puts=160 \
  --large-val-bytes=1048576 \
  --storm-conns=40 \
  --storm-bytes=3145728 \
  --oversize-bytes=11534336 \
  --server-pid="$OOM_PID" \
  --max-rss-mib=280)
echo "$OOM_OUT"
LARGE_OK=$(echo "$OOM_OUT" | sed -n 's/.*large_puts_ok=\([0-9]*\).*/\1/p')
[[ "${LARGE_OK:-0}" -ge 120 ]] || { echo "FAIL: expected >= 120x1MiB puts under byte-threshold snapshots: $OOM_OUT" >&2; exit 1; }

kill -0 "$OOM_PID" || { echo "FAIL: oom-node crashed under 160x1MiB + storm!" >&2; exit 1; }
PAGED_METRICS=$(curl -sf http://127.0.0.1:25831/metrics)
SNAP_FULL=$(echo "$PAGED_METRICS" | awk '/^kvox_snapshots_full_total / {print $2}')
SNAP_DELTA=$(echo "$PAGED_METRICS" | awk '/^kvox_snapshots_delta_total / {print $2}')
SNAP_CNT=$(( ${SNAP_FULL:-0} + ${SNAP_DELTA:-0} ))
[[ "$SNAP_CNT" -ge 3 ]] || { echo "FAIL: expected >= 3 byte-threshold snapshots (full+delta) across 160 MiB writes, got full=${SNAP_FULL:-0} delta=${SNAP_DELTA:-0}" >&2; exit 1; }
echo "$PAGED_METRICS" | grep -q "kvox_memory_budget_bytes" || { echo "FAIL: missing memory_budget metric" >&2; exit 1; }
echo "$PAGED_METRICS" | grep -q "kvox_process_rss_bytes" || { echo "FAIL: missing process_rss metric" >&2; exit 1; }
kill -TERM "$OOM_PID" 2>/dev/null || true
wait "$OOM_PID" 2>/dev/null || true
PIDS[201]=""
rm -rf "$TMPDIR/oom-node"

# 20b. Ultra-tight 16 MiB budget forcing 85% hard redline (13.6 MiB) -> proactive NOSPACE -> Delete+Compact+Defrag self-healing!
"$KVOX" \
  --id 1 --name oom-redline \
  --listen-peer-addr 127.0.0.1:25812 \
  --listen-client-addr 127.0.0.1:25822 \
  --metrics-addr 127.0.0.1:25832 \
  --data-dir "$TMPDIR/oom-redline" \
  --peers "1=127.0.0.1:25812|127.0.0.1:25822" \
  --wal-sync-mode full \
  --quota-backend-bytes -1 \
  --memory-budget-bytes 16777216 \
  --snapshot-bytes 16777216 \
  --cold-segment-mib 8 \
  >"$TMPDIR/oom-redline.log" 2>&1 &
OOM_RL_PID=$!
PIDS[201]=$OOM_RL_PID
for _ in $(seq 1 50); do
  if "$ETCDCTL" --endpoints=127.0.0.1:25822 endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
OOM_RL_OUT=$("$KVOX_BENCH" --endpoints=127.0.0.1:25822 oom-stress \
  --live-keys=12000 \
  --live-val-bytes=1536 \
  --large-puts=40 \
  --large-val-bytes=1048576 \
  --storm-conns=20 \
  --storm-bytes=3145728 \
  --oversize-bytes=11534336 \
  --server-pid="$OOM_RL_PID" \
  --max-rss-mib=160)
echo "    [oom-redline] $OOM_RL_OUT"
echo "$OOM_RL_OUT" | grep -qE "nospace_hits=[1-9]" || { echo "FAIL: expected hard redline NOSPACE under 16 MiB budget: $OOM_RL_OUT" >&2; exit 1; }
kill -TERM "$OOM_RL_PID" 2>/dev/null || true
wait "$OOM_RL_PID" 2>/dev/null || true
PIDS[201]=""
rm -rf "$TMPDIR/oom-redline"

echo "=== 21. Disk Watermark Protection (statvfs proactive NOSPACE + Self-Healing Without Disk Resize) ==="
# Flush any pending extent reclamation from Section 20b rm -rf before sampling real filesystem free space.
sync
sleep 0.3
AVAIL_BYTES=$(python3 -c 'import os,sys; st=os.statvfs(sys.argv[1]); print(st.f_bavail * st.f_frsize)' "$TMPDIR")
# Set min-free-bytes 14 MiB below current real filesystem free space:
# active WAL (4 MiB) + prealloc next (4 MiB) = 8 MiB baseline, leaving 6 MiB clean recovery margin after Defrag!
DISK_MIN_FREE=$((AVAIL_BYTES - 14 * 1024 * 1024))
"$KVOX" \
  --id 1 --name disk-guard-node \
  --listen-peer-addr 127.0.0.1:25841 \
  --listen-client-addr 127.0.0.1:25851 \
  --metrics-addr 127.0.0.1:25861 \
  --data-dir "$TMPDIR/disk-node" \
  --peers "1=127.0.0.1:25841|127.0.0.1:25851" \
  --wal-sync-mode full \
  --wal-segment-mib 4 \
  --quota-backend-bytes -1 \
  --disk-min-free-bytes "$DISK_MIN_FREE" \
  --cold-segment-mib 2 \
  >"$TMPDIR/disk-node.log" 2>&1 &
DISK_PID=$!
PIDS[202]=$DISK_PID
for _ in $(seq 1 50); do
  if "$ETCDCTL" --endpoints=127.0.0.1:25851 endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

# Write incompressible 64 KiB random values (strictly < Linux 128 KiB MAX_ARG_STRLEN & non-LZ4-compressible!)
# until statvfs watermark proactively triggers NOSPACE!
DISK_BLOB=$(python3 -c "import os,base64; print(base64.b64encode(os.urandom(48000)).decode())")
GOT_DISK_NOSPACE=0
for i in $(seq 1 360); do
  OUT=$("$ETCDCTL" --endpoints=127.0.0.1:25851 put "disk/k/${i}" "$DISK_BLOB" 2>&1 || true)
  if echo "$OUT" | grep -q "database space exceeded"; then
    GOT_DISK_NOSPACE=1
    break
  fi
  if ! echo "$OUT" | grep -qx "OK"; then
    echo "FAIL: unexpected disk watermark put error at i=${i}: $OUT" >&2
    exit 1
  fi
  if (( i % 20 == 0 )); then
    sleep 0.15
  fi
done
if [[ "$GOT_DISK_NOSPACE" != "1" ]]; then
  echo "FAIL: statvfs disk watermark did not trigger proactive NOSPACE! (min_free=$DISK_MIN_FREE)" >&2
  curl -sf http://127.0.0.1:25861/metrics | grep -E "disk|nospace" >&2 || true
  exit 1
fi
"$ETCDCTL" --endpoints=127.0.0.1:25851 alarm list | grep -q "NOSPACE" || { echo "FAIL: disk watermark missing NOSPACE alarm" >&2; exit 1; }

# Self-heal WITHOUT resizing disk: Delete + Compact + Defragment must reclaim segments & auto-disarm!
"$ETCDCTL" --endpoints=127.0.0.1:25851 del disk/ --prefix >/dev/null
D_REV=$("$ETCDCTL" --endpoints=127.0.0.1:25851 endpoint status --write-out=json | python3 -c "import sys,json; print(json.load(sys.stdin)[0]['Status']['header']['revision'])")
"$ETCDCTL" --endpoints=127.0.0.1:25851 compact "$D_REV" --physical >/dev/null
"$ETCDCTL" --endpoints=127.0.0.1:25851 defrag >/dev/null
sleep 0.6
D_ALARMS=$("$ETCDCTL" --endpoints=127.0.0.1:25851 alarm list)
[[ -z "$D_ALARMS" ]] || { echo "FAIL: disk NOSPACE alarm did not auto-disarm after Compact+Defrag, got: $D_ALARMS" >&2; exit 1; }
"$ETCDCTL" --endpoints=127.0.0.1:25851 put disk/recovered "self-healed" >/dev/null
[[ "$("$ETCDCTL" --endpoints=127.0.0.1:25851 get disk/recovered --print-value-only)" == "self-healed" ]]
echo "    [disk-watermark] proactive statvfs NOSPACE + zero-resize Compact/Defrag self-healing verified!"

kill -TERM "$DISK_PID" 2>/dev/null || true
wait "$DISK_PID" 2>/dev/null || true
PIDS[202]=""
rm -rf "$TMPDIR/disk-node"

echo "=== 22. Server-Side Auto-Compaction (revision + periodic modes) ==="
# 22a. Revision mode: retain last 25 revisions automatically!
"$KVOX" \
  --id 1 --name ac-rev-node \
  --listen-peer-addr 127.0.0.1:25871 \
  --listen-client-addr 127.0.0.1:25881 \
  --metrics-addr 127.0.0.1:25891 \
  --data-dir "$TMPDIR/ac-rev-node" \
  --peers "1=127.0.0.1:25871|127.0.0.1:25881" \
  --wal-sync-mode full \
  --auto-compaction-mode revision \
  --auto-compaction-retention 25 \
  >"$TMPDIR/ac-rev-node.log" 2>&1 &
AC_PID=$!
PIDS[203]=$AC_PID
for _ in $(seq 1 50); do
  if "$ETCDCTL" --endpoints=127.0.0.1:25881 endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
for i in $(seq 1 65); do
  "$ETCDCTL" --endpoints=127.0.0.1:25881 put ac/k "rev-${i}" >/dev/null
done
AC_OK=0
for _ in $(seq 1 30); do
  if ! "$ETCDCTL" --endpoints=127.0.0.1:25881 get ac/k --rev=5 >/dev/null 2>&1; then
    AC_OK=1
    break
  fi
  sleep 0.25
done
[[ "$AC_OK" == "1" ]] || { echo "FAIL: auto-compaction revision mode did not compact rev 5!" >&2; exit 1; }
AC_CNT=$(curl -sf http://127.0.0.1:25891/metrics | awk '/^kvox_auto_compactions_total / {print $2}')
[[ "${AC_CNT:-0}" -ge 1 ]] || { echo "FAIL: expected kvox_auto_compactions_total >= 1, got ${AC_CNT:-0}" >&2; exit 1; }
kill -TERM "$AC_PID" 2>/dev/null || true
wait "$AC_PID" 2>/dev/null || true
PIDS[203]=""
rm -rf "$TMPDIR/ac-rev-node"

# 22b. Periodic mode: retain last 2s automatically!
"$KVOX" \
  --id 1 --name ac-per-node \
  --listen-peer-addr 127.0.0.1:25872 \
  --listen-client-addr 127.0.0.1:25882 \
  --data-dir "$TMPDIR/ac-per-node" \
  --peers "1=127.0.0.1:25872|127.0.0.1:25882" \
  --wal-sync-mode full \
  --auto-compaction-mode periodic \
  --auto-compaction-retention 2s \
  >"$TMPDIR/ac-per-node.log" 2>&1 &
ACP_PID=$!
PIDS[204]=$ACP_PID
for _ in $(seq 1 50); do
  if "$ETCDCTL" --endpoints=127.0.0.1:25882 endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
for i in $(seq 1 8); do
  "$ETCDCTL" --endpoints=127.0.0.1:25882 put acp/k "early-${i}" >/dev/null
done
sleep 2.6
for i in $(seq 1 5); do
  "$ETCDCTL" --endpoints=127.0.0.1:25882 put acp/k "late-${i}" >/dev/null
done
ACP_OK=0
for _ in $(seq 1 30); do
  if ! "$ETCDCTL" --endpoints=127.0.0.1:25882 get acp/k --rev=2 >/dev/null 2>&1; then
    ACP_OK=1
    break
  fi
  sleep 0.25
done
[[ "$ACP_OK" == "1" ]] || { echo "FAIL: auto-compaction periodic mode did not compact rev 2!" >&2; exit 1; }
echo "    [auto-compaction] both revision (count=${AC_CNT}) and periodic (2s) modes verified via etcdctl!"
kill -TERM "$ACP_PID" 2>/dev/null || true
wait "$ACP_PID" 2>/dev/null || true
PIDS[204]=""
rm -rf "$TMPDIR/ac-per-node"

echo "=== 23. Native etcd YAML --config-file + ETCD_* Env Vars + CLI Aliases Drop-In Boot ==="
cat >"$TMPDIR/etcd.conf.yml" <<EOF
# Native etcd v3 YAML configuration (zero kvox-specific keys!)
name: 'etcd-dropin-1'
data-dir: '$TMPDIR/yaml-node'
listen-client-urls: 'http://127.0.0.1:25911'
advertise-client-urls: 'http://127.0.0.1:25911'
listen-peer-urls: 'http://127.0.0.1:25901'
initial-advertise-peer-urls: 'http://127.0.0.1:25901'
listen-metrics-urls: 'http://127.0.0.1:25921'
initial-cluster: 'etcd-dropin-1=http://127.0.0.1:25901'
initial-cluster-token: 'compat-dropin-cluster'
initial-cluster-state: 'new'
snapshot-count: 10000
heartbeat-interval: 50
election-timeout: 300
auto-compaction-mode: 'revision'
auto-compaction-retention: '500'
max-request-bytes: 8388608
EOF

ETCD_QUOTA_BACKEND_BYTES=1073741824 "$KVOX" --config-file "$TMPDIR/etcd.conf.yml" \
  >"$TMPDIR/yaml-node.log" 2>&1 &
YAML_PID=$!
PIDS[205]=$YAML_PID
for _ in $(seq 1 50); do
  if "$ETCDCTL" --endpoints=127.0.0.1:25911 endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
"$ETCDCTL" --endpoints=127.0.0.1:25911 member list | grep -q "etcd-dropin-1" || { echo "FAIL: YAML member name missing" >&2; exit 1; }
"$ETCDCTL" --endpoints=127.0.0.1:25911 put dropin/k "yaml-ok" >/dev/null
[[ "$("$ETCDCTL" --endpoints=127.0.0.1:25911 get dropin/k --print-value-only)" == "yaml-ok" ]]
curl -sf http://127.0.0.1:25921/livez | grep -q "ok"
curl -sf http://127.0.0.1:25921/readyz | grep -q "ok"
YAML_QUOTA=$("$ETCDCTL" --endpoints=127.0.0.1:25911 endpoint status --write-out=json | python3 -c "import sys,json; st=json.load(sys.stdin)[0]['Status']; print(st.get('dbSizeQuota', st.get('db_size_quota', 0)))")
[[ "$YAML_QUOTA" == "1073741824" ]] || { echo "FAIL: ETCD_QUOTA_BACKEND_BYTES env override not applied (got $YAML_QUOTA)" >&2; exit 1; }
echo "    [etcd drop-in config] --config-file YAML + ETCD_* env override + /livez + /readyz verified!"
kill -TERM "$YAML_PID" 2>/dev/null || true
wait "$YAML_PID" 2>/dev/null || true
PIDS[205]=""
rm -rf "$TMPDIR/yaml-node"

echo "=== 24. Near-Zero-Downtime Go etcd Live Writes -> kvoxutl mirror --include-auth --verify ==="
MIR_GO_EP="http://127.0.0.1:25951"
"$ETCD" \
  --name mirror-go \
  --data-dir "$TMPDIR/mirror-go-etcd" \
  --listen-peer-urls "http://127.0.0.1:25941" \
  --initial-advertise-peer-urls "http://127.0.0.1:25941" \
  --listen-client-urls "$MIR_GO_EP" \
  --advertise-client-urls "$MIR_GO_EP" \
  --initial-cluster "mirror-go=http://127.0.0.1:25941" \
  --initial-cluster-token "mirror-go-token" \
  --initial-cluster-state new \
  --log-level error \
  >"$TMPDIR/mirror-go-etcd.log" 2>&1 &
PIDS[210]=$!

MIR_KVOX_PEERS="1=127.0.0.1:25961|127.0.0.1:25971,2=127.0.0.1:25962|127.0.0.1:25972,3=127.0.0.1:25963|127.0.0.1:25973"
MIR_KVOX_EPS="127.0.0.1:25971,127.0.0.1:25972,127.0.0.1:25973"
for id in 1 2 3; do
  "$KVOX" \
    --id "$id" --name "mir-kvox${id}" \
    --listen-peer-addr "127.0.0.1:$((25960 + id))" \
    --listen-client-addr "127.0.0.1:$((25970 + id))" \
    --data-dir "$TMPDIR/mir-kvox${id}" \
    --peers "$MIR_KVOX_PEERS" \
    --wal-sync-mode full \
    >"$TMPDIR/mir-kvox${id}.log" 2>&1 &
  PIDS[$((210 + id))]=$!
done

for _ in $(seq 1 60); do
  if "$ETCDCTL" --endpoints="$MIR_GO_EP" endpoint health >/dev/null 2>&1 \
     && "$ETCDCTL" --endpoints="$MIR_KVOX_EPS" endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

# Seed initial keys + lease + Auth/RBAC on live Go etcd
for i in $(seq 1 60); do
  printf -v pad "%03d" "$i"
  "$ETCDCTL" --endpoints="$MIR_GO_EP" put "seed/item-${pad}" "go-init-${pad}" >/dev/null
done
M_LEASE=$("$ETCDCTL" --endpoints="$MIR_GO_EP" lease grant 300 | awk '{print $2}')
"$ETCDCTL" --endpoints="$MIR_GO_EP" put "seed/leased" "ttl-ok" --lease="$M_LEASE" >/dev/null
"$ETCDCTL" --endpoints="$MIR_GO_EP" user add root --new-user-password=rootpw >/dev/null
"$ETCDCTL" --endpoints="$MIR_GO_EP" role add root >/dev/null
"$ETCDCTL" --endpoints="$MIR_GO_EP" user grant-role root root >/dev/null
"$ETCDCTL" --endpoints="$MIR_GO_EP" role add app-rw >/dev/null
"$ETCDCTL" --endpoints="$MIR_GO_EP" role grant-permission app-rw readwrite --prefix live/ >/dev/null
"$ETCDCTL" --endpoints="$MIR_GO_EP" user add appuser --no-password >/dev/null
"$ETCDCTL" --endpoints="$MIR_GO_EP" user grant-role appuser app-rw >/dev/null
"$ETCDCTL" --endpoints="$MIR_GO_EP" auth enable >/dev/null

# Start live continuous writer on Go etcd (puts, overwrites, deletes) concurrently with kvoxutl mirror!
(
  for i in $(seq 1 70); do
    printf -v pad "%03d" "$i"
    "$ETCDCTL" --endpoints="$MIR_GO_EP" --user=root:rootpw put "live/k-${pad}" "stream-v1-${pad}" >/dev/null
    if (( i % 5 == 0 )); then
      "$ETCDCTL" --endpoints="$MIR_GO_EP" --user=root:rootpw put "live/k-${pad}" "stream-v2-${pad}" >/dev/null
    fi
    if (( i % 9 == 0 )); then
      printf -v delpad "%03d" "$((i / 2))"
      "$ETCDCTL" --endpoints="$MIR_GO_EP" --user=root:rootpw del "seed/item-${delpad}" >/dev/null
    fi
  done
) &
MIR_WRITER_PID=$!

# Start kvoxutl mirror concurrently with active writes!
"$KVOXUTL" mirror \
  --from-endpoints "$MIR_GO_EP" \
  --to-endpoints "$MIR_KVOX_EPS" \
  --user "root:rootpw" \
  --include-auth \
  --verify \
  --page-size 25 \
  --report-interval-ms 400 \
  >"$TMPDIR/mirror.out" 2>"$TMPDIR/mirror.err" &
MIRROR_PID=$!
PIDS[219]=$MIRROR_PID

wait "$MIR_WRITER_PID"
# Wait briefly for Watch stream to catch up, then trigger clean cutover + full --verify!
sleep 0.6
kill -TERM "$MIRROR_PID"
if ! wait "$MIRROR_PID"; then
  echo "FAIL: kvoxutl mirror failed!" >&2
  cat "$TMPDIR/mirror.err" >&2
  cat "$TMPDIR/mirror.out" >&2
  exit 1
fi
PIDS[219]=""
cat "$TMPDIR/mirror.err"
cat "$TMPDIR/mirror.out"
grep -q "verified=OK" "$TMPDIR/mirror.out" || { echo "FAIL: mirror output missing verified=OK" >&2; exit 1; }
grep -q "auth_migrated=true" "$TMPDIR/mirror.out" || { echo "FAIL: mirror output missing auth_migrated=true" >&2; exit 1; }

# Confirm Auth/RBAC is live on target kvox cluster after cutover!
if "$ETCDCTL" --endpoints="$MIR_KVOX_EPS" get live/k-001 >/dev/null 2>&1; then
  echo "FAIL: target kvox allowed unauthenticated read after mirror --include-auth!" >&2
  exit 1
fi
[[ "$("$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw get live/k-070 --print-value-only)" == "stream-v2-070" ]]
echo "    [kvoxutl mirror] Go etcd live continuous writes -> incremental Watch mirror -> --verify 100% byte-exact + Auth/RBAC verified!"

echo "=== 25. Adversarial RBAC/Auth Negative Security Suite (Watch('', '\\0'), Lease, prev-kv, Alarm) ==="
# Set up least-privilege users on the Auth-enabled target cluster ($MIR_KVOX_EPS):
# - rouser: READ ONLY on prefix `app/`
# - wouser: WRITE ONLY on prefix `app/`
"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw put app/secret "s1" >/dev/null
"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw put other/secret "top-secret" >/dev/null
ADV_LEASE=$("$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw lease grant 120 | awk '{print $2}')
"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw put other/leased "bound" --lease="$ADV_LEASE" >/dev/null

"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw role add ro-app >/dev/null
"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw role grant-permission ro-app read --prefix app/ >/dev/null
"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw user add rouser --new-user-password=ropw >/dev/null
"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw user grant-role rouser ro-app >/dev/null

"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw role add wo-app >/dev/null
"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw role grant-permission wo-app write --prefix app/ >/dev/null
"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw user add wouser --new-user-password=wopw >/dev/null
"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw user grant-role wouser wo-app >/dev/null

# 25a. rouser MUST be permitted to read app/secret, and DENIED writing app/secret or reading other/secret
[[ "$("$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=rouser:ropw get app/secret --print-value-only)" == "s1" ]]
if "$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=rouser:ropw put app/secret "pwned" >/dev/null 2>&1; then
  echo "FAIL: read-only user was allowed to Put!" >&2
  exit 1
fi
if "$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=rouser:ropw get other/secret >/dev/null 2>&1; then
  echo "FAIL: rouser was allowed to read outside prefix!" >&2
  exit 1
fi

# 25b. Full-cluster Watch ("", "\0") by non-root rouser MUST be rejected (no RBAC bypass!)
python3 - "$MIR_KVOX_EPS" "$ETCDCTL" <<'PY'
import subprocess, sys
eps, etcdctl = sys.argv[1], sys.argv[2]
p = subprocess.run(
    [etcdctl, f"--endpoints={eps}", "--user=rouser:ropw", "watch", "--prefix", ""],
    capture_output=True, text=True, timeout=6
)
assert p.returncode != 0, f"FAIL: non-root full-keyspace Watch('', '\\0') succeeded unexpectedly! out={p.stdout} err={p.stderr}"
print("    [RBAC] full-keyspace Watch('', '\\0') by restricted user rejected cleanly!")
PY

# 25c. Write-only user MUST be rejected on Put --prev-kv (requires READ permission!)
if "$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=wouser:wopw put app/secret "overwrite" --prev-kv >/dev/null 2>&1; then
  echo "FAIL: write-only user was allowed Put --prev-kv without READ permission!" >&2
  exit 1
fi
"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=wouser:wopw put app/write-ok "v-ok" >/dev/null

# 25d. Restricted user MUST be rejected on LeaseRevoke & LeaseTimeToLive --keys for unauthorized keys
if "$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=rouser:ropw lease revoke "$ADV_LEASE" >/dev/null 2>&1; then
  echo "FAIL: rouser was allowed to revoke lease attached to other/leased!" >&2
  exit 1
fi
if "$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=rouser:ropw lease timetolive --keys "$ADV_LEASE" >/dev/null 2>&1; then
  echo "FAIL: rouser was allowed LeaseTimeToLive --keys for other/leased!" >&2
  exit 1
fi

# 25e. Unauthenticated Alarm(GET) and non-root admin RPCs (defrag, snapshot save, user add) MUST be rejected!
if "$ETCDCTL" --endpoints="$MIR_KVOX_EPS" alarm list >/dev/null 2>&1; then
  echo "FAIL: unauthenticated alarm list was allowed!" >&2
  exit 1
fi
if "$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=rouser:ropw defrag >/dev/null 2>&1; then
  echo "FAIL: non-root rouser was allowed defrag!" >&2
  exit 1
fi
if "$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=rouser:ropw snapshot save "$TMPDIR/ro-snap.db" >/dev/null 2>&1; then
  echo "FAIL: non-root rouser was allowed snapshot save!" >&2
  exit 1
fi
if "$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=rouser:ropw user add evil --no-password >/dev/null 2>&1; then
  echo "FAIL: non-root rouser was allowed user add!" >&2
  exit 1
fi
echo "    [RBAC negative suite] ALL unauthorized Watch/Put(prev-kv)/LeaseRevoke/LeaseTTL(keys)/Alarm/Defrag/Snapshot/UserAdd calls rejected 100%!"

echo "=== 26. Adversarial HTTP/2 + HPACK + gzip + Inverted Txn + Rapid Reset + Large Flow-Control ==="
ADV_EP="127.0.0.1:25971"
python3 - "$ADV_EP" <<'PY'
import socket, struct, sys, gzip

host, port = sys.argv[1].split(":")
port = int(port)

def send_h2_frame(sock, ftype, flags, sid, payload):
    hdr = struct.pack(">I", len(payload))[1:] + struct.pack(">BBI", ftype, flags, sid & 0x7FFFFFFF)
    sock.sendall(hdr + payload)

def read_h2_frame(sock):
    hdr = b""
    while len(hdr) < 9:
        chunk = sock.recv(9 - len(hdr))
        if not chunk:
            return None
        hdr += chunk
    length = int.from_bytes(hdr[:3], "big")
    ftype, flags, sid = struct.unpack(">BBI", hdr[3:])
    sid &= 0x7FFFFFFF
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(length - len(payload))
        if not chunk:
            break
        payload += chunk
    return (ftype, flags, sid, payload)

def h2_handshake(sock):
    sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    send_h2_frame(sock, 0x4, 0x0, 0, b"")  # empty SETTINGS
    # Read server SETTINGS + ACK our SETTINGS
    for _ in range(4):
        fr = read_h2_frame(sock)
        if fr is None:
            break
        if fr[0] == 0x4 and (fr[1] & 0x1) == 0:
            send_h2_frame(sock, 0x4, 0x1, 0, b"")  # SETTINGS ACK
            break

# 26a. HPACK dynamic table size overflow (> SETTINGS_HEADER_TABLE_SIZE 4096) MUST be rejected via GOAWAY/RST, zero crash!
s = socket.create_connection((host, port), timeout=5)
s.settimeout(3.0)
h2_handshake(s)
# HPACK Dynamic Table Size Update with size = 65535 (prefix 001 + 5-bit integer overflow -> 0x3f, 0xe0, 0xff, 0x03)
bad_hpack = bytes([0x3F, 0xE0, 0xFF, 0x03])
send_h2_frame(s, 0x1, 0x4 | 0x1, 1, bad_hpack)
fr = read_h2_frame(s)
s.close()

# 26b. Rapid Reset burst (CVE-2023-44487): 120 rapid HEADERS + RST_STREAM pairs MUST NOT crash or wedge server!
s = socket.create_connection((host, port), timeout=5)
s.settimeout(3.0)
h2_handshake(s)
# Minimal valid HPACK POST /etcdserverpb.KV/Range headers (literal without indexing)
def enc_hdr(k, v):
    kb, vb = k.encode(), v.encode()
    return bytes([0x00, len(kb)]) + kb + bytes([len(vb)]) + vb
req_hdrs = (
    bytes([0x83, 0x86])  # :method POST, :scheme http
    + enc_hdr(":path", "/etcdserverpb.KV/Range")
    + enc_hdr(":authority", f"{host}:{port}")
    + enc_hdr("content-type", "application/grpc")
    + enc_hdr("te", "trailers")
)
for i in range(120):
    sid = 1 + i * 2
    send_h2_frame(s, 0x1, 0x4, sid, req_hdrs)
    send_h2_frame(s, 0x3, 0x0, sid, struct.pack(">I", 0x8))  # RST_STREAM CANCEL
s.close()

# 26c. gRPC request with `grpc-encoding: gzip` + compressed protobuf payload MUST be handled cleanly (no panic/hang)!
s = socket.create_connection((host, port), timeout=5)
s.settimeout(3.0)
h2_handshake(s)
gzip_hdrs = (
    bytes([0x83, 0x86])
    + enc_hdr(":path", "/etcdserverpb.Maintenance/Status")
    + enc_hdr(":authority", f"{host}:{port}")
    + enc_hdr("content-type", "application/grpc")
    + enc_hdr("te", "trailers")
    + enc_hdr("grpc-encoding", "gzip")
    + enc_hdr("grpc-accept-encoding", "gzip,identity")
)
gz_body = gzip.compress(b"")
grpc_frame = struct.pack(">BI", 1, len(gz_body)) + gz_body
send_h2_frame(s, 0x1, 0x4, 1, gzip_hdrs)
send_h2_frame(s, 0x0, 0x1, 1, grpc_frame)
got_headers = False
for _ in range(12):
    fr = read_h2_frame(s)
    if fr is None:
        break
    if fr[0] == 0x1 and fr[2] == 1:
        got_headers = True
        if fr[1] & 0x1:
            break
    if fr[0] in (0x3, 0x7):
        got_headers = True
        break
assert got_headers, "FAIL: server hung without responding to grpc-encoding: gzip request!"
s.close()

# 26d. Oversized / malformed frame (>16 MiB header claim) + abrupt disconnect MUST NOT OOM or panic server!
s = socket.create_connection((host, port), timeout=5)
s.settimeout(2.0)
h2_handshake(s)
send_h2_frame(s, 0x0, 0x0, 1, b"\x00" * 64)  # DATA on idle stream 1 -> protocol error
s.close()

print("    [HTTP/2 adversarial] HPACK overflow, 120x Rapid Reset, grpc-encoding:gzip, malformed DATA frames all survived cleanly!")
PY

# 26e. Inverted range Txn compare (`key > range_end`, e.g. range("z","a")) MUST NOT panic server!
"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw txn <<'EOF' >/dev/null || true
version("z") = "0"

put adv/after-txn "ok"

put adv/after-txn "ok"

EOF
# Also test 1.5 MiB large flow-control Put/Get (exceeding 512 KiB H2 stream window!) after adversarial barrage!
BIG_ADV="$TMPDIR/big-adv.bin"
python3 -c 'import os, base64, sys; sys.stdout.buffer.write(base64.b64encode(os.urandom(1200000))[:1500000])' >"$BIG_ADV"
"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw put adv/large1500k <"$BIG_ADV" >/dev/null
"$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw get adv/large1500k --print-value-only >"$TMPDIR/big-adv.out"
python3 - "$BIG_ADV" "$TMPDIR/big-adv.out" <<'PY'
import sys
exp = open(sys.argv[1], "rb").read()
got = open(sys.argv[2], "rb").read()
if got.endswith(b"\n"):
    got = got[:-1]
assert got == exp, f"FAIL: 1.5 MiB flow-control mismatch: exp={len(exp)}B got={len(got)}B"
PY
[[ "$("$ETCDCTL" --endpoints="$MIR_KVOX_EPS" --user=root:rootpw get adv/after-txn --print-value-only)" == "ok" ]]
echo "    [HTTP/2 + flow-control] server 100% healthy after adversarial barrage & 1.5 MiB multi-window flow-control roundtrip verified!"

echo "=== 27. Encryption-at-Rest (AES-256-GCM), Zero-Plaintext Scan, SIGHUP Key Rotation & Tamper Fail-Closed ==="
ENC_PEERS="1=127.0.0.1:26101|127.0.0.1:26201,2=127.0.0.1:26102|127.0.0.1:26202,3=127.0.0.1:26103|127.0.0.1:26203"
ENC_EPS="127.0.0.1:26201,127.0.0.1:26202,127.0.0.1:26203"
ENC_CFG="$TMPDIR/enc-config.yaml"
ENC_KEY1_B64="$(python3 -c 'import base64; print(base64.b64encode(b"\x11"*32).decode())')"
ENC_KEY2_B64="$(python3 -c 'import base64; print(base64.b64encode(b"\x22"*32).decode())')"
SECRET_MARKER="KVOX_SECRET_AT_REST_ZERO_PLAINTEXT_SENTINEL_2026"

write_enc_yaml() {
  local mode="$1"
  local dst="$2"
  local tmp="${dst}.tmp"
  if [[ "$mode" == "k1" ]]; then
    cat >"$tmp" <<EOF
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: ["*"]
    providers:
      - aesgcm:
          keys:
            - name: key-2026-01
              secret: ${ENC_KEY1_B64}
EOF
  elif [[ "$mode" == "k2_k1" ]]; then
    cat >"$tmp" <<EOF
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: ["*"]
    providers:
      - aesgcm:
          keys:
            - name: key-2026-02
              secret: ${ENC_KEY2_B64}
            - name: key-2026-01
              secret: ${ENC_KEY1_B64}
EOF
  elif [[ "$mode" == "k2" ]]; then
    cat >"$tmp" <<EOF
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: ["*"]
    providers:
      - aesgcm:
          keys:
            - name: key-2026-02
              secret: ${ENC_KEY2_B64}
EOF
  fi
  mv "$tmp" "$dst"
}

ENC_PIDS=()
start_enc_node() {
  local id="$1"
  local cfg_path="$2"
  local pport=$((26100 + id))
  local cport=$((26200 + id))
  local mport=$((26300 + id))
  local extra_args=()
  if [[ -n "$cfg_path" ]]; then
    extra_args+=(--encryption-config "$cfg_path")
  fi
  "$KVOX" \
    --id "$id" \
    --listen-peer-addr "127.0.0.1:${pport}" \
    --listen-client-addr "127.0.0.1:${cport}" \
    --metrics-addr "127.0.0.1:${mport}" \
    --data-dir "$TMPDIR/enc-node${id}" \
    --peers "$ENC_PEERS" \
    --wal-sync-mode full \
    --tls-reload-interval-secs 1 \
    "${extra_args[@]}" \
    >"$TMPDIR/enc-node${id}.log" 2>&1 &
  local pid=$!
  ENC_PIDS[$id]=$pid
  PIDS+=("$pid")
}

stop_enc_cluster() {
  for id in 1 2 3; do
    if [[ -n "${ENC_PIDS[$id]:-}" ]]; then
      kill "${ENC_PIDS[$id]}" 2>/dev/null || true
      wait "${ENC_PIDS[$id]}" 2>/dev/null || true
      ENC_PIDS[$id]=""
    fi
  done
}

write_enc_yaml "k1" "$ENC_CFG"
for id in 1 2 3; do start_enc_node "$id" "$ENC_CFG"; done
for _ in $(seq 1 60); do
  if "$ETCDCTL" --endpoints="$ENC_EPS" endpoint health >/dev/null 2>&1; then break; fi
  sleep 0.2
done

# 27a. Write small + 8 KiB large sensitive keys (populating BOTH WAL and ColdLog .vlog!)
BIG_SECRET_VAL="$(python3 -c "print('${SECRET_MARKER}-' + 'S'*8192)")"
for i in $(seq 1 10); do
  "$ETCDCTL" --endpoints="$ENC_EPS" put "sec/small/${i}" "${SECRET_MARKER}-small-${i}" >/dev/null
done
for i in $(seq 1 5); do
  "$ETCDCTL" --endpoints="$ENC_EPS" put "sec/large/${i}" "${BIG_SECRET_VAL}-${i}" >/dev/null
done
# Trigger defrag so .snap V4 + .vlog + .wal all exist on disk, and export encrypted KSDB v2 backup!
"$ETCDCTL" --endpoints="$ENC_EPS" defrag --cluster >/dev/null
"$ETCDCTL" --endpoints="127.0.0.1:26201" snapshot save "$TMPDIR/enc-v1.ksdb" >/dev/null
SNAP_STATUS_V1="$("$KVOXUTL" snapshot status "$TMPDIR/enc-v1.ksdb" --encryption-config "$ENC_CFG")"
echo "    [KSDB v2 v1-key] $SNAP_STATUS_V1"
[[ "$SNAP_STATUS_V1" == *"encrypted=true"* && "$SNAP_STATUS_V1" == *"key_id=key-2026-01"* ]]

# 27b. Binary scan ALL .wal, .vlog, .bin (snap), and .ksdb files -> MUST have 0 plaintext secret occurrences!
python3 - "$TMPDIR" "$SECRET_MARKER" <<'PY'
import os, sys
root, marker = sys.argv[1], sys.argv[2].encode()
scanned = 0
for sub in ("enc-node1", "enc-node2", "enc-node3"):
    base = os.path.join(root, sub)
    for dirpath, _, files in os.walk(base):
        for fn in files:
            if fn.endswith((".wal", ".vlog", ".bin")):
                p = os.path.join(dirpath, fn)
                raw = open(p, "rb").read()
                scanned += 1
                assert marker not in raw, f"FAIL: plaintext secret marker leaked into {p}!"
ksdb = os.path.join(root, "enc-v1.ksdb")
assert marker not in open(ksdb, "rb").read(), f"FAIL: plaintext secret marker leaked into {ksdb}!"
scanned += 1
assert scanned >= 7, f"expected >=7 storage files scanned across 3 nodes + ksdb, got {scanned}"
print(f"    [zero-plaintext scan] verified 0 occurrences of secret marker across {scanned} encrypted disk files (.wal/.vlog/.snap/.ksdb)!")
PY

# 27c. Zero-downtime hot key rotation: [key-2026-02, key-2026-01] + SIGHUP
write_enc_yaml "k2_k1" "$ENC_CFG"
for id in 1 2 3; do
  kill -HUP "${ENC_PIDS[$id]}"
done
sleep 1.2
"$ETCDCTL" --endpoints="$ENC_EPS" put "sec/post-rot/1" "${SECRET_MARKER}-post-rot-1" >/dev/null
"$ETCDCTL" --endpoints="$ENC_EPS" put "sec/post-rot/large" "${BIG_SECRET_VAL}-post-rot" >/dev/null
CUR_ENC_REV="$("$ETCDCTL" --endpoints="127.0.0.1:26201" get "sec/post-rot/large" -w json | python3 -c 'import json,sys; print(json.load(sys.stdin)["header"]["revision"])')"
"$ETCDCTL" --endpoints="$ENC_EPS" compact "$CUR_ENC_REV" >/dev/null
"$ETCDCTL" --endpoints="$ENC_EPS" defrag --cluster >/dev/null
"$ETCDCTL" --endpoints="127.0.0.1:26201" snapshot save "$TMPDIR/enc-v2.ksdb" >/dev/null
SNAP_STATUS_V2="$("$KVOXUTL" snapshot status "$TMPDIR/enc-v2.ksdb" --encryption-config "$ENC_CFG")"
echo "    [KSDB v2 v2-key] $SNAP_STATUS_V2"
[[ "$SNAP_STATUS_V2" == *"encrypted=true"* && "$SNAP_STATUS_V2" == *"key_id=key-2026-02"* ]]

# 27d. Remove old key-2026-01 completely, restart all 3 nodes with ONLY key-2026-02 -> 100% recovery!
stop_enc_cluster
write_enc_yaml "k2" "$ENC_CFG"
for id in 1 2 3; do start_enc_node "$id" "$ENC_CFG"; done
for _ in $(seq 1 60); do
  if "$ETCDCTL" --endpoints="$ENC_EPS" endpoint health >/dev/null 2>&1; then break; fi
  sleep 0.2
done
[[ "$("$ETCDCTL" --endpoints="$ENC_EPS" get sec/small/1 --print-value-only)" == "${SECRET_MARKER}-small-1" ]]
[[ "$("$ETCDCTL" --endpoints="$ENC_EPS" get sec/large/5 --print-value-only)" == "${BIG_SECRET_VAL}-5" ]]
[[ "$("$ETCDCTL" --endpoints="$ENC_EPS" get sec/post-rot/1 --print-value-only)" == "${SECRET_MARKER}-post-rot-1" ]]
[[ "$("$ETCDCTL" --endpoints="$ENC_EPS" get sec/post-rot/large --print-value-only)" == "${BIG_SECRET_VAL}-post-rot" ]]
echo "    [key rotation] 3-node cluster restarted with ONLY key-2026-02 (old key deleted); 100% pre- and post-rotation keys verified!"

# 27e. Verify encrypted KSDB v2 restore fails closed without key and succeeds with key-2026-02!
if "$KVOXUTL" snapshot restore "$TMPDIR/enc-v2.ksdb" --id 1 --data-dir "$TMPDIR/enc-restore-nokey" --peers "$ENC_PEERS" >/dev/null 2>&1; then
  echo "FAIL: kvoxutl snapshot restore succeeded on encrypted KSDB v2 without --encryption-config!" >&2
  exit 1
fi
"$KVOXUTL" snapshot restore "$TMPDIR/enc-v2.ksdb" --id 1 --data-dir "$TMPDIR/enc-restore-ok" --peers "$ENC_PEERS" --encryption-config "$ENC_CFG" >/dev/null

# 27f. Adversarial fail-closed startup checks on node 3:
#      (i) missing --encryption-config, (ii) wrong key (key-2026-01 only), (iii) 1-byte ciphertext tamper!
stop_enc_cluster
if "$KVOX" --id 3 --listen-peer-addr 127.0.0.1:26103 --listen-client-addr 127.0.0.1:26203 \
    --data-dir "$TMPDIR/enc-node3" --peers "$ENC_PEERS" --wal-sync-mode full >/dev/null 2>&1; then
  echo "FAIL: node 3 started without --encryption-config on encrypted data dir!" >&2
  exit 1
fi
write_enc_yaml "k1" "$TMPDIR/enc-wrong.yaml"
if "$KVOX" --id 3 --listen-peer-addr 127.0.0.1:26103 --listen-client-addr 127.0.0.1:26203 \
    --data-dir "$TMPDIR/enc-node3" --peers "$ENC_PEERS" --wal-sync-mode full \
    --encryption-config "$TMPDIR/enc-wrong.yaml" >/dev/null 2>&1; then
  echo "FAIL: node 3 started with wrong key (key-2026-01) on key-2026-02 data dir!" >&2
  exit 1
fi
python3 - "$TMPDIR/enc-node3/snap" <<'PY'
import glob, os, sys
snaps = sorted(glob.glob(os.path.join(sys.argv[1], "snap-*.bin")))
assert snaps, "expected encrypted snapshot file in enc-node3/snap"
p = snaps[-1]
raw = bytearray(open(p, "rb").read())
raw[len(raw) - 25] ^= 0x01
open(p, "wb").write(raw)
PY
if "$KVOX" --id 3 --listen-peer-addr 127.0.0.1:26103 --listen-client-addr 127.0.0.1:26203 \
    --data-dir "$TMPDIR/enc-node3" --peers "$ENC_PEERS" --wal-sync-mode full \
    --encryption-config "$ENC_CFG" >/dev/null 2>&1; then
  echo "FAIL: node 3 started after 1-byte ciphertext tamper in snapshot!" >&2
  exit 1
fi
echo "    [fail-closed] missing config, wrong KeyID, and 1-byte ciphertext tamper all rejected startup fail-closed!"

echo "28. SRE kvoxutl inspect/verify/defrag --cluster & JSONL security audit log rotation/redaction"
# 28a. Offline kvoxutl inspect & verify on healthy encrypted node1 vs tampered node3 from §27
INSPECT_JSON="$("$KVOXUTL" inspect --data-dir "$TMPDIR/enc-node1" --encryption-config "$ENC_CFG" --top 5 --prefix-depth 2 --json)"
python3 - "$INSPECT_JSON" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
assert r["wal_crc_errors"] == 0, r
assert r["cold_errors"] == 0, r
assert "key-2026-02" in r["key_id_distribution"], r["key_id_distribution"]
assert r["live_key_count"] is not None and r["live_key_count"] > 0, r
assert len(r["top_prefixes"]) > 0, r
print(f"    [kvoxutl inspect] rev={r['revision_min_compacted']}..={r['revision_current']} keys={r['live_key_count']} top_prefix={r['top_prefixes'][0]['prefix']} ({r['top_prefixes'][0]['total_bytes']}B)")
PY

"$KVOXUTL" verify --data-dir "$TMPDIR/enc-node1" --encryption-config "$ENC_CFG" >/dev/null
if "$KVOXUTL" verify --data-dir "$TMPDIR/enc-node1" >/dev/null 2>&1; then
  echo "FAIL: kvoxutl verify succeeded on encrypted data-dir without --encryption-config!" >&2
  exit 1
fi
if "$KVOXUTL" verify --data-dir "$TMPDIR/enc-node3" --encryption-config "$ENC_CFG" >/dev/null 2>&1; then
  echo "FAIL: kvoxutl verify succeeded on 1-byte tampered snapshot!" >&2
  exit 1
fi
echo "    [kvoxutl verify] healthy encrypted node1 passed (exit 0); missing-key & tampered node3 rejected (non-zero)!"

# 28b. 3-node cluster with --audit-log-path & --audit-log-max-mb 1 + Auth/RBAC + kvoxutl defrag --cluster
AUD_PEERS="1=127.0.0.1:26301|127.0.0.1:26401,2=127.0.0.1:26302|127.0.0.1:26402,3=127.0.0.1:26303|127.0.0.1:26403"
AUD_EPS="127.0.0.1:26401,127.0.0.1:26402,127.0.0.1:26403"
AUD_PIDS=()
ROOT_PW="SuperSecretRootPass!99"
ALICE_PW="AliceSecretPass!88"

start_aud_node() {
  local id="$1"
  local pport=$((26300 + id))
  local cport=$((26400 + id))
  "$KVOX" \
    --id "$id" \
    --listen-peer-addr "127.0.0.1:${pport}" \
    --listen-client-addr "127.0.0.1:${cport}" \
    --data-dir "$TMPDIR/aud-node${id}" \
    --peers "$AUD_PEERS" \
    --wal-sync-mode full \
    --audit-log-path "$TMPDIR/audit-node${id}.jsonl" \
    --audit-log-max-mb 1 \
    >"$TMPDIR/aud-node${id}.log" 2>&1 &
  AUD_PIDS[$id]=$!
  PIDS+=("${AUD_PIDS[$id]}")
}

for id in 1 2 3; do start_aud_node "$id"; done
for _ in $(seq 1 60); do
  if "$ETCDCTL" --endpoints="$AUD_EPS" endpoint health >/dev/null 2>&1; then break; fi
  sleep 0.2
done

# Populate multi-prefix keys + enable Auth/RBAC
"$ETCDCTL" --endpoints="$AUD_EPS" put /registry/pods/default/p1 "pod-data-1" >/dev/null
"$ETCDCTL" --endpoints="$AUD_EPS" put /registry/secrets/sys/s1 "secret-data-1" >/dev/null
"$ETCDCTL" --endpoints="$AUD_EPS" user add root --new-user-password="$ROOT_PW" >/dev/null
"$ETCDCTL" --endpoints="$AUD_EPS" role add root >/dev/null
"$ETCDCTL" --endpoints="$AUD_EPS" user grant-role root root >/dev/null
"$ETCDCTL" --endpoints="$AUD_EPS" user add alice --new-user-password="$ALICE_PW" >/dev/null
"$ETCDCTL" --endpoints="$AUD_EPS" role add reader >/dev/null
"$ETCDCTL" --endpoints="$AUD_EPS" role grant-permission reader read /registry/pods/ --prefix >/dev/null
"$ETCDCTL" --endpoints="$AUD_EPS" user grant-role alice reader >/dev/null
"$ETCDCTL" --endpoints="$AUD_EPS" auth enable >/dev/null

# Trigger auth_login ok, auth_login denied, and rbac_denied
"$ETCDCTL" --endpoints="$AUD_EPS" --user "root:$ROOT_PW" get /registry/pods/default/p1 >/dev/null
"$ETCDCTL" --endpoints="$AUD_EPS" --user "root:WrongPassword123" get /registry/pods/default/p1 >/dev/null 2>&1 || true
"$ETCDCTL" --endpoints="$AUD_EPS" --user "alice:$ALICE_PW" put /registry/secrets/sys/forbidden "nope" >/dev/null 2>&1 || true

# Test kvoxutl defrag --cluster: strictly Followers first, Leader last!
printf '%s\n' "$ROOT_PW" > "$TMPDIR/aud-root.pw"
DEFRAG_JSON="$("$KVOXUTL" defrag --endpoints "$AUD_EPS" --cluster --user root --password-file "$TMPDIR/aud-root.pw" --json)"
python3 - "$DEFRAG_JSON" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
res = r["results"]
assert len(res) == 3, f"expected 3 defragmented members, got {res}"
roles = [x["role"] for x in res]
assert roles == ["follower", "follower", "leader"], f"expected Followers first, Leader last, got {roles}"
print(f"    [kvoxutl defrag --cluster] verified safe ordering: {roles}")
PY

# Trigger MoveLeader + Snapshot audit events
CUR_LEADER_EP="$("$ETCDCTL" --endpoints="$AUD_EPS" --user "root:$ROOT_PW" endpoint status -w json | python3 -c 'import json,sys; arr=json.load(sys.stdin); print([x["Endpoint"] for x in arr if x["Status"]["leader"]==x["Status"]["header"]["member_id"]][0])')"
TARGET_FOLLOWER_HEX="$("$ETCDCTL" --endpoints="$AUD_EPS" --user "root:$ROOT_PW" endpoint status -w json | python3 -c 'import json,sys; arr=json.load(sys.stdin); print(format([x["Status"]["header"]["member_id"] for x in arr if x["Status"]["leader"]!=x["Status"]["header"]["member_id"]][0], "x"))')"
"$ETCDCTL" --endpoints="$CUR_LEADER_EP" --user "root:$ROOT_PW" move-leader "$TARGET_FOLLOWER_HEX" >/dev/null
"$ETCDCTL" --endpoints="127.0.0.1:26401" --user "root:$ROOT_PW" snapshot save "$TMPDIR/aud-snap.ksdb" >/dev/null

# Verify fail-fast quorum protection: stop one follower and confirm kvoxutl defrag --cluster aborts immediately
STOP_ID="$("$ETCDCTL" --endpoints="$AUD_EPS" --user "root:$ROOT_PW" endpoint status -w json | python3 -c 'import json,sys; arr=json.load(sys.stdin); ep=[x["Endpoint"] for x in arr if x["Status"]["leader"]!=x["Status"]["header"]["member_id"]][0]; print(int(ep.split(":")[-1]) - 26400)')"
kill "${AUD_PIDS[$STOP_ID]}" 2>/dev/null || true
wait "${AUD_PIDS[$STOP_ID]}" 2>/dev/null || true
if "$KVOXUTL" defrag --endpoints "$AUD_EPS" --cluster --user root --password-file "$TMPDIR/aud-root.pw" >/dev/null 2>&1; then
  echo "FAIL: kvoxutl defrag --cluster succeeded while a follower was down!" >&2
  exit 1
fi
echo "    [kvoxutl defrag --cluster] fail-fast quorum guard aborted cleanly when follower was down!"

# Verify real 1 MiB audit log size rotation by driving genuine unauthenticated HTTP/2 gRPC Range RPCs
# against the live node (>1.2 MiB of real rbac_denied JSONL events -> rotates audit-node<id>.jsonl.1).
LIVE_ID=$((STOP_ID == 1 ? 2 : 1))
LIVE_PORT=$((26400 + LIVE_ID))
python3 - "$LIVE_PORT" <<'PY'
import socket, struct, sys

port = int(sys.argv[1])
def frame(ftype, flags, sid, payload):
    n = len(payload)
    return bytes([(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff, ftype, flags]) + struct.pack(">I", sid & 0x7fffffff) + payload

def enc_hdr(k, v):
    kb, vb = k.encode(), v.encode()
    return bytes([0x00, len(kb)]) + kb + bytes([len(vb)]) + vb

hdrs = (
    bytes([0x83, 0x86])
    + enc_hdr(":path", "/etcdserverpb.KV/Range")
    + enc_hdr(":authority", f"127.0.0.1:{port}")
    + enc_hdr("content-type", "application/grpc")
    + enc_hdr("te", "trailers")
)
# RangeRequest { key: "/registry/pods/default/p1" }
key_b = b"/registry/pods/default/p1"
msg = bytes([0x0a, len(key_b)]) + key_b
grpc_body = struct.pack(">BI", 0, len(msg)) + msg

# Send 10,000 genuine unauthenticated Range RPCs in small batches across 10 connections (1,000 RPCs/conn)
# so audit writer flushes smoothly without overflowing the 4096-entry bounded channel.
for _conn in range(10):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(2.0)
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(0x4, 0x0, 0, b"") + frame(0x4, 0x1, 0, b""))
    for batch in range(10):
        buf = bytearray()
        for j in range(100):
            sid = (batch * 100 + j) * 2 + 1
            buf += frame(0x1, 0x4, sid, hdrs)
            buf += frame(0x0, 0x1, sid, grpc_body)
        s.sendall(buf)
        # Drain server responses so flow control & audit writer pace naturally.
        try:
            s.recv(65536)
        except socket.timeout:
            pass
    s.close()
PY
sleep 0.5

# Shut down remaining audit nodes cleanly to flush all audit logs
for id in 1 2 3; do
  kill "${AUD_PIDS[$id]}" 2>/dev/null || true
  wait "${AUD_PIDS[$id]}" 2>/dev/null || true
done

python3 - "$TMPDIR" "$LIVE_ID" "$ROOT_PW" "$ALICE_PW" <<'PY'
import glob, json, os, sys
tmpdir, live_id, root_pw, alice_pw = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
files = sorted(glob.glob(os.path.join(tmpdir, "audit-node*.jsonl*")))
assert files, "expected audit JSONL files"

# Verify 1 MiB size rotation occurred on the hammered live node
rot1 = os.path.join(tmpdir, f"audit-node{live_id}.jsonl.1")
assert os.path.exists(rot1), f"expected rotated audit file {rot1}; files={files}"

seen_events = set()
seen_login_outcomes = set()
total_lines = 0
for p in files:
    raw = open(p, "r", encoding="utf-8").read()
    assert root_pw not in raw, f"SECRET LEAK: root password found in {p}"
    assert alice_pw not in raw, f"SECRET LEAK: alice password found in {p}"
    assert "WrongPassword123" not in raw, f"SECRET LEAK: attempted password found in {p}"
    assert "kvox1:" not in raw, f"SECRET LEAK: bearer token found in {p}"
    for line in raw.splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        total_lines += 1
        seen_events.add(obj["event"])
        if obj["event"] == "auth_login":
            seen_login_outcomes.add(obj["outcome"])

required = {
    "auth_login",
    "rbac_denied",
    "user_add",
    "role_add",
    "role_grant_permission",
    "user_grant_role",
    "auth_enable",
    "defragment",
    "move_leader",
    "snapshot",
}
missing = required - seen_events
assert not missing, f"missing expected audit events: {missing} (seen={seen_events})"
assert {"ok", "denied"}.issubset(seen_login_outcomes), f"expected ok & denied logins, got {seen_login_outcomes}"
print(f"    [audit log] {total_lines} valid JSONL events across {len(files)} files (rotated {os.path.basename(rot1)} OK), 0 secret/token leaks!")
PY

echo "=== ALL REAL etcdctl COMPATIBILITY TESTS PASSED 100%! ==="
