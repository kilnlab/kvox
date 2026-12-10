#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RETCD="$ROOT/target/release/retcd"
RETCD_BENCH="$ROOT/target/release/retcd-bench"
ETCD="$ROOT/.tools/etcd/etcd"
ETCDCTL="$ROOT/.tools/etcd/etcdctl"
ETCD_BENCH="$ROOT/.tools/etcd/benchmark"

SYNC_MODE="${RETCD_WAL_SYNC_MODE:-full}"
QUICK="${QUICK_BENCH:-0}"
DURATION=5
WARMUP=2
OFFICIAL_PUT_TOTAL=40000
OFFICIAL_RANGE_TOTAL=100000
if [[ "$QUICK" == "1" ]]; then
  DURATION=3
  WARMUP=1
  OFFICIAL_PUT_TOTAL=15000
  OFFICIAL_RANGE_TOTAL=40000
fi

TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/retcd-bench.XXXXXX")"
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do
    kill -9 "$p" 2>/dev/null || true
  done
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

stop_cluster() {
  for p in "${PIDS[@]:-}"; do
    kill -9 "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  PIDS=()
}

sum_rss_mb() {
  local total_kb=0
  for p in "${PIDS[@]:-}"; do
    local kb
    kb=$(ps -o rss= -p "$p" 2>/dev/null | tr -d ' ' || echo 0)
    total_kb=$((total_kb + ${kb:-0}))
  done
  awk "BEGIN { printf \"%.1f\", $total_kb / 1024.0 }"
}

sum_etcd_fsyncs() {
  local total=0
  for port in 25201 25202 25203; do
    local v
    v=$(curl -s "http://127.0.0.1:${port}/metrics" | awk '/^etcd_disk_wal_fsync_duration_seconds_count / {print int($2)}' | head -n 1)
    total=$((total + ${v:-0}))
  done
  echo "$total"
}

sum_retcd_fsyncs() {
  local total=0
  for port in 26301 26302 26303; do
    local v
    v=$(curl -s "http://127.0.0.1:${port}/metrics" | awk '/^retcd_wal_fsync_total / {print int($2)}' | head -n 1)
    total=$((total + ${v:-0}))
  done
  echo "$total"
}

sum_etcd_fsyncs_tls() {
  local ca="$1" cert="$2" key="$3"
  local total=0
  for port in 25201 25202 25203; do
    local v
    v=$(curl -s --cacert "$ca" --cert "$cert" --key "$key" "https://127.0.0.1:${port}/metrics" | awk '/^etcd_disk_wal_fsync_duration_seconds_count / {print int($2)}' | head -n 1)
    total=$((total + ${v:-0}))
  done
  echo "$total"
}

find_leader_ep() {
  local eps="$1"
  shift
  for ep in ${eps//,/ }; do
    local line
    line=$("$ETCDCTL" "$@" --endpoints="$ep" endpoint status --write-out=simple 2>/dev/null || true)
    if echo "$line" | grep -q ", true,"; then
      echo "$ep"
      return 0
    fi
  done
  echo "${eps%%,*}"
}

gen_mtls_certs() {
  local dir="$1"
  mkdir -p "$dir"
  cat >"$dir/ext.cnf" <<'EOF'
subjectAltName=IP:127.0.0.1,DNS:localhost
extendedKeyUsage=serverAuth,clientAuth
EOF
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$dir/ca.key" -out "$dir/ca.crt" -days 1 -subj "/CN=retcd-bench-ca" 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$dir/node.key" -out "$dir/node.csr" -subj "/CN=127.0.0.1" 2>/dev/null
  openssl x509 -req -in "$dir/node.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
    -CAcreateserial -out "$dir/node.crt" -days 1 -extfile "$dir/ext.cnf" 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$dir/client.key" -out "$dir/client.csr" -subj "/CN=retcd-bench-client" 2>/dev/null
  openssl x509 -req -in "$dir/client.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
    -CAcreateserial -out "$dir/client.crt" -days 1 -extfile "$dir/ext.cnf" 2>/dev/null
}

start_etcd_tls_cluster() {
  local cdir="$1"
  local init="etcd1=https://127.0.0.1:25101,etcd2=https://127.0.0.1:25102,etcd3=https://127.0.0.1:25103"
  for id in 1 2 3; do
    local pport=$((25100 + id))
    local cport=$((25200 + id))
    "$ETCD" \
      --name "etcd${id}" \
      --data-dir "$TMPDIR/etcd-tls-n${id}" \
      --listen-peer-urls "https://127.0.0.1:${pport}" \
      --initial-advertise-peer-urls "https://127.0.0.1:${pport}" \
      --listen-client-urls "https://127.0.0.1:${cport}" \
      --advertise-client-urls "https://127.0.0.1:${cport}" \
      --initial-cluster "$init" \
      --initial-cluster-token "bench-etcd-tls" \
      --initial-cluster-state new \
      --cert-file "$cdir/node.crt" \
      --key-file "$cdir/node.key" \
      --trusted-ca-file "$cdir/ca.crt" \
      --client-cert-auth \
      --peer-cert-file "$cdir/node.crt" \
      --peer-key-file "$cdir/node.key" \
      --peer-trusted-ca-file "$cdir/ca.crt" \
      --peer-client-cert-auth \
      --log-level error \
      >"$TMPDIR/etcd-tls-n${id}.log" 2>&1 &
    PIDS+=($!)
  done
  for _ in $(seq 1 60); do
    if "$ETCDCTL" --cacert="$cdir/ca.crt" --cert="$cdir/client.crt" --key="$cdir/client.key" \
      --endpoints=https://127.0.0.1:25201,https://127.0.0.1:25202,https://127.0.0.1:25203 endpoint health >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "ERROR: etcd TLS cluster failed to become healthy" >&2
  exit 1
}

start_retcd_tls_cluster() {
  local cdir="$1"
  local peers="1=127.0.0.1:26101|127.0.0.1:26201,2=127.0.0.1:26102|127.0.0.1:26202,3=127.0.0.1:26103|127.0.0.1:26203"
  for id in 1 2 3; do
    local pport=$((26100 + id))
    local cport=$((26200 + id))
    local mport=$((26300 + id))
    "$RETCD" \
      --id "$id" \
      --listen-peer-addr "127.0.0.1:${pport}" \
      --listen-client-addr "127.0.0.1:${cport}" \
      --metrics-addr "127.0.0.1:${mport}" \
      --data-dir "$TMPDIR/retcd-tls-n${id}" \
      --peers "$peers" \
      --wal-sync-mode "$SYNC_MODE" \
      --cert-file "$cdir/node.crt" \
      --key-file "$cdir/node.key" \
      --trusted-ca-file "$cdir/ca.crt" \
      --client-cert-auth \
      --peer-cert-file "$cdir/node.crt" \
      --peer-key-file "$cdir/node.key" \
      --peer-trusted-ca-file "$cdir/ca.crt" \
      --peer-client-cert-auth \
      >"$TMPDIR/retcd-tls-n${id}.log" 2>&1 &
    PIDS+=($!)
  done
  for _ in $(seq 1 60); do
    if "$ETCDCTL" --cacert="$cdir/ca.crt" --cert="$cdir/client.crt" --key="$cdir/client.key" \
      --endpoints=https://127.0.0.1:26201,https://127.0.0.1:26202,https://127.0.0.1:26203 endpoint health >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "ERROR: retcd TLS cluster failed to become healthy" >&2
  exit 1
}

start_etcd_cluster() {
  local init="etcd1=http://127.0.0.1:25101,etcd2=http://127.0.0.1:25102,etcd3=http://127.0.0.1:25103"
  for id in 1 2 3; do
    local pport=$((25100 + id))
    local cport=$((25200 + id))
    "$ETCD" \
      --name "etcd${id}" \
      --data-dir "$TMPDIR/etcd-n${id}" \
      --listen-peer-urls "http://127.0.0.1:${pport}" \
      --initial-advertise-peer-urls "http://127.0.0.1:${pport}" \
      --listen-client-urls "http://127.0.0.1:${cport}" \
      --advertise-client-urls "http://127.0.0.1:${cport}" \
      --initial-cluster "$init" \
      --initial-cluster-token "bench-etcd" \
      --initial-cluster-state new \
      --log-level error \
      >"$TMPDIR/etcd-n${id}.log" 2>&1 &
    PIDS+=($!)
  done
  for _ in $(seq 1 60); do
    if "$ETCDCTL" --endpoints=127.0.0.1:25201,127.0.0.1:25202,127.0.0.1:25203 endpoint health >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "ERROR: etcd cluster failed to become healthy" >&2
  exit 1
}

start_retcd_cluster() {
  local peer_latency="${1:-0}"
  local peers="1=127.0.0.1:26101|127.0.0.1:26201,2=127.0.0.1:26102|127.0.0.1:26202,3=127.0.0.1:26103|127.0.0.1:26203"
  for id in 1 2 3; do
    local pport=$((26100 + id))
    local cport=$((26200 + id))
    local mport=$((26300 + id))
    "$RETCD" \
      --id "$id" \
      --listen-peer-addr "127.0.0.1:${pport}" \
      --listen-client-addr "127.0.0.1:${cport}" \
      --metrics-addr "127.0.0.1:${mport}" \
      --data-dir "$TMPDIR/retcd-n${id}-${peer_latency}" \
      --peers "$peers" \
      --wal-sync-mode "$SYNC_MODE" \
      --peer-latency-ms "$peer_latency" \
      >"$TMPDIR/retcd-n${id}.log" 2>&1 &
    PIDS+=($!)
  done
  for _ in $(seq 1 60); do
    if "$ETCDCTL" --endpoints=127.0.0.1:26201,127.0.0.1:26202,127.0.0.1:26203 endpoint health >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "ERROR: retcd cluster failed to become healthy" >&2
  exit 1
}

host_summary() {
  if [[ "$(uname -s)" == "Darwin" ]]; then
    echo "$(sysctl -n machdep.cpu.brand_string) ($(sysctl -n hw.ncpu)C / $(($(sysctl -n hw.memsize)/1024/1024/1024))GB)"
  else
    local cpu cores mem_gb
    cpu=$(awk -F: '/model name/{gsub(/^ +/,"",$2); print $2; exit}' /proc/cpuinfo 2>/dev/null || uname -m)
    cores=$(nproc 2>/dev/null || echo "?")
    mem_gb=$(awk '/MemTotal/{printf "%d", $2/1024/1024}' /proc/meminfo 2>/dev/null || echo "?")
    echo "${cpu} (${cores}C / ${mem_gb}GB, Linux $(uname -r))"
  fi
}

echo "======================================================================"
echo " retcd vs Stock Go etcd v3.7.4 — 3-Node Fair Benchmark Suite"
echo " Host: $(host_summary)"
echo " etcd: $($ETCD --version | head -n 1)"
echo " retcd: $($RETCD --version) (--wal-sync-mode=${SYNC_MODE})"
echo "======================================================================"

echo ""
echo ">>> [A] Starting 3-Node Stock Go etcd v3.7.4 Cluster..."
start_etcd_cluster
ETCD_ALL="127.0.0.1:25201,127.0.0.1:25202,127.0.0.1:25203"
ETCD_LEADER="$(find_leader_ep "$ETCD_ALL")"
echo "    etcd leader: $ETCD_LEADER (3-node RSS before load: $(sum_rss_mb) MB)"

echo "--- [etcd] 1. Official benchmark: Linearizable Range (leader, c=128, conns=16) ---"
"$ETCDCTL" --endpoints="$ETCD_LEADER" put bench_single_key bench_single_val >/dev/null
GRPC_GO_LOG_SEVERITY_LEVEL=error "$ETCD_BENCH" --endpoints="$ETCD_LEADER" --conns=16 --clients=128 range bench_single_key --consistency=l --total="$OFFICIAL_RANGE_TOTAL" 2>/dev/null | grep -E "Requests/sec|Average|50%|95%|99%|99.9%"

echo "--- [etcd] 2. Official benchmark: High-Concurrency Put (leader, c=256, conns=16, key-space=1000) ---"
FSYNC_BEFORE=$(sum_etcd_fsyncs)
GRPC_GO_LOG_SEVERITY_LEVEL=error "$ETCD_BENCH" --endpoints="$ETCD_LEADER" --conns=16 --clients=256 put --key-size=16 --val-size=64 --key-space-size=1000 --total="$OFFICIAL_PUT_TOTAL" 2>/dev/null | grep -E "Requests/sec|Average|50%|95%|99%|99.9%"
FSYNC_AFTER=$(sum_etcd_fsyncs)
echo "    [etcd] WAL F_FULLFSYNC count delta (3 nodes): $((FSYNC_AFTER - FSYNC_BEFORE)), RSS: $(sum_rss_mb) MB"

echo "--- [etcd] 3. Unified retcd-bench: Linearizable Range (leader, c=128, conns=16) ---"
"$RETCD_BENCH" --endpoints="$ETCD_LEADER" --conns=16 --clients=128 --warmup-secs="$WARMUP" --duration-secs="$DURATION" range --key-space=1000 --val-size=64

echo "--- [etcd] 4. Unified retcd-bench: High-Concurrency Put (leader, c=256, conns=16) ---"
FSYNC_BEFORE=$(sum_etcd_fsyncs)
"$RETCD_BENCH" --endpoints="$ETCD_LEADER" --conns=16 --clients=256 --warmup-secs="$WARMUP" --duration-secs="$DURATION" put --key-space=1000 --val-size=64
FSYNC_AFTER=$(sum_etcd_fsyncs)
echo "    [etcd] WAL F_FULLFSYNC delta (c=256): $((FSYNC_AFTER - FSYNC_BEFORE)), RSS: $(sum_rss_mb) MB"

echo "--- [etcd] 4b. Unified retcd-bench: High-Concurrency Put (leader, c=512, conns=16) ---"
FSYNC_BEFORE=$(sum_etcd_fsyncs)
"$RETCD_BENCH" --endpoints="$ETCD_LEADER" --conns=16 --clients=512 --warmup-secs="$WARMUP" --duration-secs="$DURATION" put --key-space=1000 --val-size=64
FSYNC_AFTER=$(sum_etcd_fsyncs)
echo "    [etcd] WAL F_FULLFSYNC delta (c=512): $((FSYNC_AFTER - FSYNC_BEFORE)), RSS: $(sum_rss_mb) MB"

echo "--- [etcd] 5. Unified retcd-bench: Mixed 80% Linearizable Range / 20% Put (c=128) ---"
"$RETCD_BENCH" --endpoints="$ETCD_LEADER" --conns=16 --clients=128 --warmup-secs="$WARMUP" --duration-secs="$DURATION" mixed --key-space=1000 --val-size=64 --write-pct=20

echo "--- [etcd] 6. Unified retcd-bench: Txn CAS (c=128) ---"
"$RETCD_BENCH" --endpoints="$ETCD_LEADER" --conns=16 --clients=128 --warmup-secs="$WARMUP" --duration-secs="$DURATION" txn-cas --key-space=128 --val-size=64

echo "--- [etcd] 7. Compact + Watch High Fan-Out (200 watchers x 150 puts) ---"
CUR_REV=$("$ETCDCTL" --endpoints="$ETCD_LEADER" endpoint status --write-out=json | python3 -c "import sys,json; print(json.load(sys.stdin)[0]['Status']['header']['revision'])")
"$ETCDCTL" --endpoints="$ETCD_LEADER" compact "$CUR_REV" >/dev/null
"$RETCD_BENCH" --endpoints="$ETCD_LEADER" --conns=16 --clients=16 watch-fanout --watchers=200 --puts=150
echo "    [etcd] 3-node RSS after Compact + Watch fan-out: $(sum_rss_mb) MB"

stop_cluster

echo ""
echo ">>> [B] Starting 3-Node retcd Cluster (--wal-sync-mode=${SYNC_MODE})..."
start_retcd_cluster 0
RETCD_ALL="127.0.0.1:26201,127.0.0.1:26202,127.0.0.1:26203"
RETCD_LEADER="$(find_leader_ep "$RETCD_ALL")"
echo "    retcd leader: $RETCD_LEADER (3-node RSS before load: $(sum_rss_mb) MB)"

echo "--- [retcd] 1. Official benchmark: Linearizable Range (leader, c=128, conns=16) ---"
"$ETCDCTL" --endpoints="$RETCD_LEADER" put bench_single_key bench_single_val >/dev/null
GRPC_GO_LOG_SEVERITY_LEVEL=error "$ETCD_BENCH" --endpoints="$RETCD_LEADER" --conns=16 --clients=128 range bench_single_key --consistency=l --total="$OFFICIAL_RANGE_TOTAL" 2>/dev/null | grep -E "Requests/sec|Average|50%|95%|99%|99.9%"

echo "--- [retcd] 2. Official benchmark: High-Concurrency Put (leader, c=256, conns=16, key-space=1000) ---"
FSYNC_BEFORE=$(sum_retcd_fsyncs)
GRPC_GO_LOG_SEVERITY_LEVEL=error "$ETCD_BENCH" --endpoints="$RETCD_LEADER" --conns=16 --clients=256 put --key-size=16 --val-size=64 --key-space-size=1000 --total="$OFFICIAL_PUT_TOTAL" 2>/dev/null | grep -E "Requests/sec|Average|50%|95%|99%|99.9%"
FSYNC_AFTER=$(sum_retcd_fsyncs)
echo "    [retcd] WAL F_FULLFSYNC count delta (3 nodes): $((FSYNC_AFTER - FSYNC_BEFORE)), RSS: $(sum_rss_mb) MB"

echo "--- [retcd] 3. Unified retcd-bench: Linearizable Range (leader, c=128, conns=16) ---"
"$RETCD_BENCH" --endpoints="$RETCD_LEADER" --conns=16 --clients=128 --warmup-secs="$WARMUP" --duration-secs="$DURATION" range --key-space=1000 --val-size=64

echo "--- [retcd] 4. Unified retcd-bench: High-Concurrency Put (leader, c=256, conns=16) ---"
FSYNC_BEFORE=$(sum_retcd_fsyncs)
"$RETCD_BENCH" --endpoints="$RETCD_LEADER" --conns=16 --clients=256 --warmup-secs="$WARMUP" --duration-secs="$DURATION" put --key-space=1000 --val-size=64
FSYNC_AFTER=$(sum_retcd_fsyncs)
echo "    [retcd] WAL F_FULLFSYNC delta (c=256): $((FSYNC_AFTER - FSYNC_BEFORE)), RSS: $(sum_rss_mb) MB"

echo "--- [retcd] 4b. Unified retcd-bench: High-Concurrency Put (leader, c=512, conns=16) ---"
FSYNC_BEFORE=$(sum_retcd_fsyncs)
"$RETCD_BENCH" --endpoints="$RETCD_LEADER" --conns=16 --clients=512 --warmup-secs="$WARMUP" --duration-secs="$DURATION" put --key-space=1000 --val-size=64
FSYNC_AFTER=$(sum_retcd_fsyncs)
echo "    [retcd] WAL F_FULLFSYNC delta (c=512): $((FSYNC_AFTER - FSYNC_BEFORE)), RSS: $(sum_rss_mb) MB"

echo "--- [retcd] 5. Unified retcd-bench: Mixed 80% Linearizable Range / 20% Put (c=128) ---"
"$RETCD_BENCH" --endpoints="$RETCD_LEADER" --conns=16 --clients=128 --warmup-secs="$WARMUP" --duration-secs="$DURATION" mixed --key-space=1000 --val-size=64 --write-pct=20

echo "--- [retcd] 6. Unified retcd-bench: Txn CAS (c=128) ---"
"$RETCD_BENCH" --endpoints="$RETCD_LEADER" --conns=16 --clients=128 --warmup-secs="$WARMUP" --duration-secs="$DURATION" txn-cas --key-space=128 --val-size=64

echo "--- [retcd] 7. Compact + Watch High Fan-Out (200 watchers x 150 puts) ---"
CUR_REV=$("$ETCDCTL" --endpoints="$RETCD_LEADER" endpoint status --write-out=json | python3 -c "import sys,json; print(json.load(sys.stdin)[0]['Status']['header']['revision'])")
"$ETCDCTL" --endpoints="$RETCD_LEADER" compact "$CUR_REV" >/dev/null
"$RETCD_BENCH" --endpoints="$RETCD_LEADER" --conns=16 --clients=16 watch-fanout --watchers=200 --puts=150
echo "    [retcd] 3-node RSS after Compact + Watch fan-out: $(sum_rss_mb) MB"

stop_cluster

echo ""
echo ">>> [C] WAN Geo-Distributed Benchmark (40ms inter-node RTT = 20ms one-way)..."
start_retcd_cluster 20
RETCD_ALL="127.0.0.1:26201,127.0.0.1:26202,127.0.0.1:26203"
echo "--- [WAN 40ms RTT] Standard 2-RTT Raft Put (remote client -> leader -> followers) ---"
"$RETCD_BENCH" --endpoints="$RETCD_ALL" --clients=8 wan-write --one-way-ms=20 --mode=raft --ops-per-client=20
echo "--- [WAN 40ms RTT] Native CURP 1-RTT Fast Path Put (parallel broadcast Leader + Witness) ---"
"$RETCD_BENCH" --endpoints="$RETCD_ALL" --clients=8 wan-write --one-way-ms=20 --mode=curp --ops-per-client=20

stop_cluster

echo ""
echo ">>> [D] Full-Link Client mTLS + Peer mTLS: 3-Node Stock Go etcd v3.7.4..."
CERT_DIR="$TMPDIR/certs"
gen_mtls_certs "$CERT_DIR"
TLS_FLAGS=(--cacert="$CERT_DIR/ca.crt" --cert="$CERT_DIR/client.crt" --key="$CERT_DIR/client.key")

start_etcd_tls_cluster "$CERT_DIR"
ETCD_TLS_ALL="https://127.0.0.1:25201,https://127.0.0.1:25202,https://127.0.0.1:25203"
ETCD_TLS_LEADER="$(find_leader_ep "$ETCD_TLS_ALL" "${TLS_FLAGS[@]}")"
echo "    etcd mTLS leader: $ETCD_TLS_LEADER (3-node RSS before load: $(sum_rss_mb) MB)"

echo "--- [etcd mTLS] 1. Official benchmark: Linearizable Range (leader, c=128, conns=16) ---"
"$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints="$ETCD_TLS_LEADER" put bench_single_key bench_single_val >/dev/null
GRPC_GO_LOG_SEVERITY_LEVEL=error "$ETCD_BENCH" "${TLS_FLAGS[@]}" --endpoints="$ETCD_TLS_LEADER" --conns=16 --clients=128 range bench_single_key --consistency=l --total="$OFFICIAL_RANGE_TOTAL" 2>/dev/null | grep -E "Requests/sec|Average|50%|95%|99%|99.9%"

echo "--- [etcd mTLS] 2. Official benchmark: High-Concurrency Put (leader, c=256, conns=16) ---"
FSYNC_BEFORE=$(sum_etcd_fsyncs_tls "$CERT_DIR/ca.crt" "$CERT_DIR/client.crt" "$CERT_DIR/client.key")
GRPC_GO_LOG_SEVERITY_LEVEL=error "$ETCD_BENCH" "${TLS_FLAGS[@]}" --endpoints="$ETCD_TLS_LEADER" --conns=16 --clients=256 put --key-size=16 --val-size=64 --key-space-size=1000 --total="$OFFICIAL_PUT_TOTAL" 2>/dev/null | grep -E "Requests/sec|Average|50%|95%|99%|99.9%"
FSYNC_AFTER=$(sum_etcd_fsyncs_tls "$CERT_DIR/ca.crt" "$CERT_DIR/client.crt" "$CERT_DIR/client.key")
echo "    [etcd mTLS] WAL F_FULLFSYNC count delta (3 nodes): $((FSYNC_AFTER - FSYNC_BEFORE)), RSS: $(sum_rss_mb) MB"

echo "--- [etcd mTLS] 3. Unified retcd-bench: Linearizable Range (leader, c=128, conns=16) ---"
"$RETCD_BENCH" "${TLS_FLAGS[@]}" --endpoints="$ETCD_TLS_LEADER" --conns=16 --clients=128 --warmup-secs="$WARMUP" --duration-secs="$DURATION" range --key-space=1000 --val-size=64

echo "--- [etcd mTLS] 4. Unified retcd-bench: High-Concurrency Put (leader, c=256, conns=16) ---"
FSYNC_BEFORE=$(sum_etcd_fsyncs_tls "$CERT_DIR/ca.crt" "$CERT_DIR/client.crt" "$CERT_DIR/client.key")
"$RETCD_BENCH" "${TLS_FLAGS[@]}" --endpoints="$ETCD_TLS_LEADER" --conns=16 --clients=256 --warmup-secs="$WARMUP" --duration-secs="$DURATION" put --key-space=1000 --val-size=64
FSYNC_AFTER=$(sum_etcd_fsyncs_tls "$CERT_DIR/ca.crt" "$CERT_DIR/client.crt" "$CERT_DIR/client.key")
echo "    [etcd mTLS] WAL F_FULLFSYNC delta (c=256): $((FSYNC_AFTER - FSYNC_BEFORE)), RSS: $(sum_rss_mb) MB"

echo "--- [etcd mTLS] 5. Unified retcd-bench: Mixed 80% Linearizable Range / 20% Put (c=128) ---"
"$RETCD_BENCH" "${TLS_FLAGS[@]}" --endpoints="$ETCD_TLS_LEADER" --conns=16 --clients=128 --warmup-secs="$WARMUP" --duration-secs="$DURATION" mixed --key-space=1000 --val-size=64 --write-pct=20

stop_cluster

echo ""
echo ">>> [E] Full-Link Client mTLS + Peer mTLS (pure rustls/ring): 3-Node retcd Cluster (--wal-sync-mode=${SYNC_MODE})..."
start_retcd_tls_cluster "$CERT_DIR"
RETCD_TLS_ALL="https://127.0.0.1:26201,https://127.0.0.1:26202,https://127.0.0.1:26203"
RETCD_TLS_LEADER="$(find_leader_ep "$RETCD_TLS_ALL" "${TLS_FLAGS[@]}")"
echo "    retcd mTLS leader: $RETCD_TLS_LEADER (3-node RSS before load: $(sum_rss_mb) MB)"

echo "--- [retcd mTLS] 1. Official benchmark: Linearizable Range (leader, c=128, conns=16) ---"
"$ETCDCTL" "${TLS_FLAGS[@]}" --endpoints="$RETCD_TLS_LEADER" put bench_single_key bench_single_val >/dev/null
GRPC_GO_LOG_SEVERITY_LEVEL=error "$ETCD_BENCH" "${TLS_FLAGS[@]}" --endpoints="$RETCD_TLS_LEADER" --conns=16 --clients=128 range bench_single_key --consistency=l --total="$OFFICIAL_RANGE_TOTAL" 2>/dev/null | grep -E "Requests/sec|Average|50%|95%|99%|99.9%"

echo "--- [retcd mTLS] 2. Official benchmark: High-Concurrency Put (leader, c=256, conns=16) ---"
FSYNC_BEFORE=$(sum_retcd_fsyncs)
GRPC_GO_LOG_SEVERITY_LEVEL=error "$ETCD_BENCH" "${TLS_FLAGS[@]}" --endpoints="$RETCD_TLS_LEADER" --conns=16 --clients=256 put --key-size=16 --val-size=64 --key-space-size=1000 --total="$OFFICIAL_PUT_TOTAL" 2>/dev/null | grep -E "Requests/sec|Average|50%|95%|99%|99.9%"
FSYNC_AFTER=$(sum_retcd_fsyncs)
echo "    [retcd mTLS] WAL F_FULLFSYNC count delta (3 nodes): $((FSYNC_AFTER - FSYNC_BEFORE)), RSS: $(sum_rss_mb) MB"

echo "--- [retcd mTLS] 3. Unified retcd-bench: Linearizable Range (leader, c=128, conns=16) ---"
"$RETCD_BENCH" "${TLS_FLAGS[@]}" --endpoints="$RETCD_TLS_LEADER" --conns=16 --clients=128 --warmup-secs="$WARMUP" --duration-secs="$DURATION" range --key-space=1000 --val-size=64

echo "--- [retcd mTLS] 4. Unified retcd-bench: High-Concurrency Put (leader, c=256, conns=16) ---"
FSYNC_BEFORE=$(sum_retcd_fsyncs)
"$RETCD_BENCH" "${TLS_FLAGS[@]}" --endpoints="$RETCD_TLS_LEADER" --conns=16 --clients=256 --warmup-secs="$WARMUP" --duration-secs="$DURATION" put --key-space=1000 --val-size=64
FSYNC_AFTER=$(sum_retcd_fsyncs)
echo "    [retcd mTLS] WAL F_FULLFSYNC delta (c=256): $((FSYNC_AFTER - FSYNC_BEFORE)), RSS: $(sum_rss_mb) MB"

echo "--- [retcd mTLS] 5. Unified retcd-bench: Mixed 80% Linearizable Range / 20% Put (c=128) ---"
"$RETCD_BENCH" "${TLS_FLAGS[@]}" --endpoints="$RETCD_TLS_LEADER" --conns=16 --clients=128 --warmup-secs="$WARMUP" --duration-secs="$DURATION" mixed --key-space=1000 --val-size=64 --write-pct=20

stop_cluster
echo "======================================================================"
echo " Benchmark Complete!"
echo "======================================================================"
