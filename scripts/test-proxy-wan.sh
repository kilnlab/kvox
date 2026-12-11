#!/usr/bin/env bash
set -euo pipefail

# Quantitative WAN benchmark & compatibility verification for `kvox proxy` (CURP 1-RTT)
# using 100% UNMODIFIED official Go `benchmark` and `etcdctl` binaries under 40ms WAN RTT!

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KVOX="$ROOT/target/release/kvox"
ETCDCTL="$ROOT/.tools/etcd/etcdctl"
ETCD_BENCH="$ROOT/.tools/etcd/benchmark"

SYNC_MODE="${KVOX_WAL_SYNC_MODE:-full}"
ONE_WAY_MS="${WAN_ONE_WAY_MS:-20}" # 20ms one-way = 40ms RTT
CLIENTS="${WAN_CLIENTS:-8}"
CONNS="${WAN_CONNS:-4}"
TOTAL_PUTS="${WAN_TOTAL_PUTS:-400}"

TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/kvox-proxy-wan.XXXXXX")"
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do
    [[ -n "$p" ]] && kill -9 "$p" 2>/dev/null || true
  done
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

if [[ ! -x "$KVOX" ]]; then
  cargo build --release --bin kvox
fi
if [[ ! -x "$ETCDCTL" || ! -x "$ETCD_BENCH" ]]; then
  echo "ERROR: .tools/etcd/etcdctl or .tools/etcd/benchmark not found (run 'make bootstrap' first)" >&2
  exit 1
fi

PEERS="1=127.0.0.1:27101|127.0.0.1:27201,2=127.0.0.1:27102|127.0.0.1:27202,3=127.0.0.1:27103|127.0.0.1:27203"
CLUSTER_EPS="127.0.0.1:27201,127.0.0.1:27202,127.0.0.1:27203"

echo "======================================================================"
echo " kvox proxy WAN Benchmark: Unmodified Go benchmark & etcdctl"
echo " Simulated WAN RTT: $((ONE_WAY_MS * 2))ms (${ONE_WAY_MS}ms one-way)"
echo " Durability: --wal-sync-mode=${SYNC_MODE} | clients=${CLIENTS} conns=${CONNS} total=${TOTAL_PUTS}"
echo "======================================================================"

# 1. Start 3-node kvox cluster with real inter-node WAN latency (40ms RTT between peers).
for id in 1 2 3; do
  "$KVOX" \
    --id "$id" \
    --name "wan-kvox${id}" \
    --listen-peer-addr "127.0.0.1:$((27100 + id))" \
    --listen-client-addr "127.0.0.1:$((27200 + id))" \
    --metrics-addr "127.0.0.1:$((27300 + id))" \
    --data-dir "$TMPDIR/n${id}" \
    --peers "$PEERS" \
    --wal-sync-mode "$SYNC_MODE" \
    --peer-latency-ms "$ONE_WAY_MS" \
    --enable-curp \
    >"$TMPDIR/n${id}.log" 2>&1 &
  PIDS[$id]=$!
done

for _ in $(seq 1 60); do
  if "$ETCDCTL" --endpoints="$CLUSTER_EPS" endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

# 2. Start Baseline 2-RTT Proxy (`--disable-curp`, same 40ms WAN RTT to all 3 cluster nodes)
PROXY_2RTT="127.0.0.1:27401"
"$KVOX" proxy \
  --listen-addr "$PROXY_2RTT" \
  --endpoints "$CLUSTER_EPS" \
  --metrics-addr "127.0.0.1:27411" \
  --wan-one-way-ms "${ONE_WAY_MS},${ONE_WAY_MS},${ONE_WAY_MS}" \
  --disable-curp \
  >"$TMPDIR/proxy-2rtt.log" 2>&1 &
PIDS[10]=$!

# 3. Start Accelerated 1-RTT CURP Proxy (`--enable-curp`, same 40ms WAN RTT to all 3 nodes)
PROXY_1RTT="127.0.0.1:27402"
"$KVOX" proxy \
  --listen-addr "$PROXY_1RTT" \
  --endpoints "$CLUSTER_EPS" \
  --metrics-addr "127.0.0.1:27412" \
  --wan-one-way-ms "${ONE_WAY_MS},${ONE_WAY_MS},${ONE_WAY_MS}" \
  --enable-curp \
  >"$TMPDIR/proxy-1rtt.log" 2>&1 &
PIDS[11]=$!

for ep in "$PROXY_2RTT" "$PROXY_1RTT"; do
  for _ in $(seq 1 40); do
    if "$ETCDCTL" --endpoints="$ep" endpoint health >/dev/null 2>&1; then
      break
    fi
    sleep 0.2
  done
done

echo ""
echo "--- [A] Baseline: Unmodified Go benchmark -> Standard 2-RTT Raft (40ms WAN RTT) ---"
GRPC_GO_LOG_SEVERITY_LEVEL=error "$ETCD_BENCH" \
  --endpoints="$PROXY_2RTT" \
  --conns="$CONNS" \
  --clients="$CLIENTS" \
  put --key-size=16 --val-size=64 --key-space-size=10000 --total="$TOTAL_PUTS" \
  2>/dev/null | grep -E "Requests/sec|Average|50%|95%|99%|99.9%"

echo ""
echo "--- [B] Accelerated: Unmodified Go benchmark -> kvox proxy CURP 1-RTT (40ms WAN RTT) ---"
GRPC_GO_LOG_SEVERITY_LEVEL=error "$ETCD_BENCH" \
  --endpoints="$PROXY_1RTT" \
  --conns="$CONNS" \
  --clients="$CLIENTS" \
  put --key-size=16 --val-size=64 --key-space-size=10000 --total="$TOTAL_PUTS" \
  2>/dev/null | grep -E "Requests/sec|Average|50%|95%|99%|99.9%"

FAST_CNT=$(curl -sf http://127.0.0.1:27412/metrics | awk '/^kvox_proxy_curp_fast_path_total / {print $2}')
SLOW_CNT=$(curl -sf http://127.0.0.1:27412/metrics | awk '/^kvox_proxy_curp_slow_path_total / {print $2}')
echo "    [kvox proxy metrics] curp_fast_path_total=${FAST_CNT:-0}, curp_slow_path_total=${SLOW_CNT:-0}"

echo ""
echo "--- [C] Unmodified etcdctl Sequential Latency & Correctness Check (10 Puts) ---"
T0=$(python3 -c 'import time; print(time.monotonic())')
for i in $(seq 1 10); do
  "$ETCDCTL" --endpoints="$PROXY_2RTT" put "wan/2rtt/k${i}" "v${i}" >/dev/null
done
T1=$(python3 -c 'import time; print(time.monotonic())')
for i in $(seq 1 10); do
  "$ETCDCTL" --endpoints="$PROXY_1RTT" put "wan/1rtt/k${i}" "v${i}" >/dev/null
done
T2=$(python3 -c 'import time; print(time.monotonic())')

python3 - "$T0" "$T1" "$T2" <<'PY'
import sys
t0, t1, t2 = map(float, sys.argv[1:4])
d2 = (t1 - t0) / 10.0 * 1000.0
d1 = (t2 - t1) / 10.0 * 1000.0
print(f"    etcdctl put avg (10 sequential ops): 2-RTT={d2:.1f}ms vs kvox proxy 1-RTT={d1:.1f}ms ({d2/d1:.2f}x faster)")
PY

# Verify read-your-writes linearizability across all 10 keys written via CURP 1-RTT!
for i in $(seq 1 10); do
  GOT=$("$ETCDCTL" --endpoints="$PROXY_1RTT" get "wan/1rtt/k${i}" --print-value-only)
  [[ "$GOT" == "v${i}" ]] || { echo "FAIL: key wan/1rtt/k${i} expected v${i}, got $GOT" >&2; exit 1; }
done
echo "    Read-your-writes verified 100% across all 10 CURP 1-RTT keys!"
echo "======================================================================"
