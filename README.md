# `retcd` (v0.2)

A production-grade distributed MVCC key-value store engineered from scratch in Rust, wire-compatible with the **etcd v3 gRPC core API** — verified against **`etcdctl v3.7.4`**, official `etcd` `benchmark`, and real **Kubernetes `kube-apiserver v1.37.0`**.

Designed around hardware-physics performance limits under **strict crash-recovery durability parity** (`F_FULLFSYNC` on macOS / `fdatasync` on Linux + hardware CRC32C), featuring a cold/hot hybrid MVCC storage engine with bounded memory, staggered incremental snapshots, `--quota-backend-bytes` / `NOSPACE` alarms, and verified across **340+ deterministic fault-injection simulation seeds** with a Wing & Gong / Porcupine linearizability checker.

## Headline Performance (3-Node Cluster, Apple M1 8C/16GB, Identical `F_FULLFSYNC`)

| Workload | Stock Go `etcd v3.7.4` | **`retcd` v0.2** | Improvement |
|---|---:|---:|---:|
| Linearizable `Range` (`retcd-bench`, c=128) | 58,152 QPS (p99 6.66ms · p999 26.74ms) | **967,351 QPS** (p99 **0.346ms** · p999 **1.093ms**) | **16.6x QPS**, **24.5x** lower p999 |
| Linearizable `Range` (Official `benchmark`, c=128) | 41,200 QPS (p99 15.4ms · p999 31.3ms) | **157,713 QPS** (p99 **3.9ms** · p999 **6.3ms**) | **3.83x QPS**, **5.0x** lower p999 |
| High-Concurrency `Put` (c=256, `F_FULLFSYNC`) | 7,658 QPS (avg 33.4ms · p999 84.0ms) | **23,268 QPS** (avg **11.1ms** · p999 **42.9ms**) | **3.04x QPS**, **1.96x** lower p999 |
| High-Concurrency `Put` (c=512, `F_FULLFSYNC`) | 13,420 QPS (avg 38.2ms · p999 92.3ms) | **36,568 QPS** (avg **14.0ms** · p999 **54.8ms**) | **2.72x QPS**, **1.68x** lower p999 |
| Mixed 80% Linearizable `Range` / 20% `Put` | 4,490 QPS (p50 26.9ms · p999 72.0ms) | **42,819 QPS** (p50 **0.146ms** · p999 **30.1ms**) | **9.54x QPS**, **184x** lower p50 |
| `Txn` CAS (c=128, `F_FULLFSYNC`) | 3,804 QPS (avg 33.6ms · p999 188.4ms) | **13,210 QPS** (avg **9.72ms** · p999 **26.3ms**) | **3.47x QPS**, **7.2x** lower p999 |
| Compact + Watch Fan-Out (200 watchers) | 7,022 ev/s (p99 56.5ms · p999 59.6ms) | **27,335 ev/s** (p99 **12.6ms** · p999 **19.1ms**) | **3.89x throughput**, **3.1x** lower p999 |
| **3-Node RSS after ~680k Writes + `Compact`** | 269.3 MB *(~220k writes)* | **308.9 MB** *(down from 1.1 GB in v0.1)* | **3.5x lower RSS vs v0.1** *(0.21 MB live MVCC hot RAM/node)* |
| **Real `kube-apiserver v1.37` Quorum GET (c=32)** | 4,926 QPS (p99 26.4ms) | **8,527 QPS** (p99 **9.8ms**) | **+73% QPS**, **2.7x** lower p99 |
| **Real `kube-apiserver v1.37` CREATE (c=32)** | 763 QPS (p99 97.7ms · RSS 198.7 MB) | **1,820 QPS** (p99 **29.2ms** · RSS **136.8 MB**) | **2.39x QPS**, **3.3x** lower p99, **-31% RSS** |
| **Real `kube-apiserver v1.37` Quorum LIST (c=16)** | 2,433 QPS (p99 22.2ms) | **3,444 QPS** (p99 **15.1ms**) | **+42% QPS**, **32%** lower p99 |
| WAN 40ms RTT Write (CURP 1-RTT vs Raft 2-RTT) | 105.2 ms avg (2-RTT) | **49.1 ms avg** (1-RTT, 100% fast) | **2.14x** lower latency |

See [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) for the complete 10-round profiling log, real `kube-apiserver` methodology, and honest limitations, and [DECISION_LOG.md](DECISION_LOG.md) for architecture and storage decisions.

## Workspace Architecture

| Crate | Responsibility |
|---|---|
| `crates/retcd-proto` | Wire-compatible `etcdserverpb` / `mvccpb` / `curppb` protobuf definitions compiled with zero-copy `bytes::Bytes` |
| `crates/retcd-storage` | Preallocated segmented append-only WAL (`F_FULLFSYNC` / staggered background `F_PREALLOCATE` / hardware CRC32C / adaptive group commit), async-flushed `F_NOCACHE` segmented `ColdLog` with bounded LRU cache & online defragmentation, `IoPacer`, and incremental Full+Delta `SnapshotStore` |
| `crates/retcd-mvcc` | 64-shard Seqlock hot point-lookup index + hybrid cold/hot MVCC `BTreeMap` history (>4 KiB value & history chunk spilling), exact etcd `Txn` CAS, `Compact`, crash-atomic two-phase `Defragment`, `Alarm` (`NOSPACE`), and `Lease` state |
| `crates/retcd-consensus` | Sans-IO deterministic Pipelined Raft (PreVote, CheckQuorum, fast backtrack, InstallSnapshot), monotonic drift-guarded 0-RTT `LeaseRead` + Batched `ReadIndex`, CURP 1-RTT speculative pool, and compact binary wire codec |
| `crates/retcd-server` | `mimalloc`-backed zero-alloc HTTP/2 + RFC 7541 HPACK gRPC server (`h2grpc`/`hpack`) with full RFC 7540 flow control (>4 MiB objects) & HTTP/1.1 `/health`/`/version`/`/metrics` demuxing, isolated Raft Tokio runtime, binary TCP peer transport, 64-shard Watch Hub, Lease expiry tracker, `--quota-backend-bytes`, staggered snapshots, graceful shutdown |
| `crates/retcd-client` | Rust gRPC client supporting both standard etcd v3 RPCs and native CURP 1-RTT broadcast + slow-path `WaitSynced` |
| `crates/retcd-sim` | Deterministic discrete-event fault-injection simulator (340+ seeds: asymmetric partitions, packet drop/reorder/dup, node crash+restart, unsynced cold-tier loss, Full+Delta snapshot chains, `NOSPACE` quota/compact/defrag recovery, historical MVCC verification) + Wing & Gong / Porcupine linearizability checker |
| `crates/retcd-bench` | Unified pipelined HTTP/2 gRPC, CURP WAN, and >4 MiB `large-kv` verification/benchmark harness with HDRHistogram percentiles |

## Supported etcd v3 & Kubernetes Core API

- **KV**: `Put`, `Range` (single key, prefix, range, `limit`+`more`+`count` pagination, `keys_only`, `count_only`, sorting, MVCC `revision`, `serializable`, linearizable), `RangeStream`, `DeleteRange`, `Txn` (nested `Compare` / `Success` / `Failure`, 0-RTT read-only `Txn` fast path), `Compact` (`physical`), >4 MiB values via RFC 7540 flow control + `ColdLog`.
- **Watch**: Bidirectional streaming `Watch` (key/prefix/range, `start_revision` replay + gapless live handoff, `Compacted` with unique `watch_id`, `prev_kv`, `filters`, `fragment`, cancel, periodic `progress_notify`).
- **Lease**: `LeaseGrant`, `LeaseRevoke`, `LeaseKeepAlive`, `LeaseTimeToLive`, `LeaseLeases`, deterministic Raft-replicated expiry + Watch `DELETE`.
- **Maintenance & Cluster**: `Status` (`dbSize`, `dbSizeInUse`, `dbSizeQuota`, `errors`), `Alarm` (`NOSPACE` quota enforcement & auto-disarm), `Defragment` (crash-atomic online cold-log compaction), `Hash`, `HashKV`, `Snapshot`, `MemberList`, HTTP/1.1 `/health`, `/livez`, `/readyz`, `/version`, Prometheus `/metrics`.
- **CURP Extension**: `retcd.curp.Curp` (`Propose`, `WaitSynced`, `FetchCluster`) for 1-RTT WAN writes.

## Quickstart & Verification Gates

```bash
# 1. Formatting, strict clippy (-D warnings), and full unit + property + DST tests
make check

# 2. 340+ seed deterministic fault-injection simulation & linearizability checker (release)
make sim

# 3. Real etcdctl v3.7.4 end-to-end compatibility suite (including 5 MiB KV & NOSPACE quota/defrag)
make compat

# 4. Real Kubernetes kube-apiserver v1.37.0 E2E suite + head-to-head K8s benchmark vs etcd
make k8s

# 5. Full 3-node fair benchmark suite against stock Go etcd v3.7.4
make bench
```

### Key Production Flags

```bash
./target/release/retcd \
  --id 1 \
  --listen-peer-addr 127.0.0.1:2380 \
  --listen-client-addr 127.0.0.1:2379 \
  --metrics-addr 127.0.0.1:9091 \
  --data-dir /tmp/r1 \
  --peers "1=127.0.0.1:2380|127.0.0.1:2379,2=127.0.0.1:22380|127.0.0.1:22379,3=127.0.0.1:32380|127.0.0.1:32379" \
  --wal-sync-mode full \
  --quota-backend-bytes 2147483648 \
  --cold-cache-mib 4 \
  --cold-segment-mib 16 \
  --snapshot-entries 25000 \
  --snapshot-rate-mib 16 \
  --watch-progress-notify-interval-secs 10
```
