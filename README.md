# `retcd`

A next-generation distributed MVCC key-value store engineered from scratch in Rust, wire-compatible with the **etcd v3 gRPC core API** (`etcdctl`, Go `clientv3`, and official `etcd` `benchmark` connect unmodified).

Designed around hardware-physics performance limits under **strict crash-recovery durability parity** (`F_FULLFSYNC` on macOS / `fdatasync` on Linux + hardware CRC32C) and verified with a 120-seed deterministic fault-injection simulator and Wing & Gong / Porcupine linearizability checker.

## Headline Performance (3-Node Cluster, Apple M1 8C/16GB, Identical `F_FULLFSYNC`)

| Workload | Stock Go `etcd v3.7.4` | **`retcd`** | Improvement |
|---|---:|---:|---:|
| Linearizable `Range` (`retcd-bench`, c=128) | 61,287 QPS (p99 5.88ms) | **986,683 QPS** (p99 **0.339ms**) | **16.1x QPS**, **17.4x** lower p99 |
| Linearizable `Range` (Official `benchmark`, c=128) | 39,062 QPS (p99 13.5ms) | **143,812 QPS** (p99 **6.7ms**) | **3.68x QPS** *(Go client CPU-bound)* |
| High-Concurrency `Put` (c=256, `F_FULLFSYNC`) | 7,803 QPS (avg 33.6ms) | **23,476 – 26,900 QPS** (avg **9.5–10.9ms**) | **3.0x–3.4x QPS**, **3.1x** lower avg |
| High-Concurrency `Put` (c=512, `F_FULLFSYNC`) | 14,482 QPS (avg 35.2ms) | **42,280 QPS** (avg **12.1ms**) | **2.92x QPS**, **2.9x** lower avg |
| Mixed 80% Linearizable `Range` / 20% `Put` | 4,338 QPS (p50 27.6ms) | **38,176 – 41,759 QPS** (p50 **0.164ms**) | **8.8x–9.5x QPS**, **168x** lower p50 |
| `Txn` CAS (c=128, `F_FULLFSYNC`) | 4,290 QPS (avg 29.8ms) | **11,958 – 13,168 QPS** (avg **9.7–10.7ms**) | **2.8x–3.2x QPS** |
| Compact + Watch Fan-Out (200 watchers) | 7,551 ev/s (p99 57.6ms) | **24,828 ev/s** (p99 **16.9ms**) | **3.29x throughput**, **3.4x** lower p99 |
| WAN 40ms RTT Write (CURP 1-RTT vs Raft 2-RTT) | 100.7 ms avg (2-RTT) | **48.8 ms avg** (1-RTT, 100% fast) | **2.06x** lower latency |

See [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) for the complete 6-round profiling & optimization log and honest trade-offs, and [DECISION_LOG.md](DECISION_LOG.md) for architecture and algorithm decisions.

## Workspace Architecture

| Crate | Responsibility |
|---|---|
| `crates/retcd-proto` | Wire-compatible `etcdserverpb` / `mvccpb` / `curppb` protobuf definitions compiled with zero-copy `bytes::Bytes` |
| `crates/retcd-storage` | Preallocated segmented append-only WAL (`F_FULLFSYNC` / `F_PREALLOCATE` / hardware CRC32C / adaptive group commit) & atomic `SnapshotStore` |
| `crates/retcd-mvcc` | 64-shard seqlock point-lookup index + ordered MVCC `BTreeMap` history, `Txn` CAS, `Compact`, compact `RevEventRef`, and `Lease` state |
| `crates/retcd-consensus` | Sans-IO deterministic Pipelined Raft (PreVote, CheckQuorum, fast backtrack, InstallSnapshot), monotonic drift-guarded 0-RTT `LeaseRead` + Batched `ReadIndex`, CURP 1-RTT speculative pool, and compact binary wire codec |
| `crates/retcd-server` | Zero-alloc connection-owned HTTP/2 + RFC 7541 HPACK gRPC server (`h2grpc`/`hpack`), isolated Raft Tokio runtime, binary TCP peer transport, 64-shard non-blocking Watch Hub, Lease expiry tracker, Prometheus `/metrics` & `/health`, graceful shutdown |
| `crates/retcd-client` | Rust gRPC client supporting both standard etcd v3 RPCs and native CURP 1-RTT broadcast + slow-path `WaitSynced` |
| `crates/retcd-sim` | Deterministic discrete-event fault-injection simulator (asymmetric partitions, packet drop/reorder/dup, node crash+restart, slow disk, clock drift, snapshots) + Wing & Gong / Porcupine linearizability checker |
| `crates/retcd-bench` | Unified pipelined HTTP/2 gRPC + CURP WAN benchmark harness with HDRHistogram percentiles |

## Supported etcd v3 Core API

- **KV**: `Put`, `Range` (single key, prefix, range, `limit`, `keys_only`, `count_only`, sorting, MVCC `revision`, `serializable`, linearizable), `RangeStream`, `DeleteRange`, `Txn` (atomic `Compare` / `Success` / `Failure` with nested ops), `Compact`.
- **Watch**: Bidirectional streaming `Watch` (key/prefix/range, `start_revision` replay + gapless live handoff, `prev_kv`, filters, cancel, progress notify).
- **Lease**: `LeaseGrant`, `LeaseRevoke`, `LeaseKeepAlive`, `LeaseTimeToLive`, `LeaseLeases`, deterministic Raft-replicated expiry + Watch `DELETE`.
- **Maintenance & Cluster**: `Status`, `Hash`, `HashKV`, `Snapshot`, `MemberList`, HTTP `/health`, Prometheus `/metrics`.
- **CURP Extension**: `retcd.curp.Curp` (`Propose`, `WaitSynced`, `FetchCluster`) for 1-RTT WAN writes.

## Quickstart & Verification Gates

```bash
# Run formatting, strict clippy (-D warnings), and full unit + property + DST tests
make check

# Run 120-seed deterministic fault-injection simulation & linearizability checker (release)
make sim

# Run real etcdctl v3.7.4 end-to-end compatibility suite against a 3-node retcd cluster
make compat

# Run full 3-node fair benchmark suite against stock Go etcd v3.7.4
make bench
```

### Running a Local 3-Node Cluster Manually

```bash
cargo build --release --bin retcd
PEERS="1=127.0.0.1:2380|127.0.0.1:2379,2=127.0.0.1:22380|127.0.0.1:22379,3=127.0.0.1:32380|127.0.0.1:32379"
./target/release/retcd --id 1 --listen-peer-addr 127.0.0.1:2380 --listen-client-addr 127.0.0.1:2379 --metrics-addr 127.0.0.1:9091 --data-dir /tmp/r1 --peers "$PEERS" &
./target/release/retcd --id 2 --listen-peer-addr 127.0.0.1:22380 --listen-client-addr 127.0.0.1:22379 --metrics-addr 127.0.0.1:9092 --data-dir /tmp/r2 --peers "$PEERS" &
./target/release/retcd --id 3 --listen-peer-addr 127.0.0.1:32380 --listen-client-addr 127.0.0.1:32379 --metrics-addr 127.0.0.1:9093 --data-dir /tmp/r3 --peers "$PEERS" &

etcdctl --endpoints=127.0.0.1:2379,127.0.0.1:22379,127.0.0.1:32379 endpoint status --write-out=table
```
