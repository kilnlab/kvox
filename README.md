# `retcd` (v0.3)

A production-grade distributed MVCC key-value store engineered from scratch in Rust, wire-compatible with the **etcd v3 gRPC core API** — verified against **`etcdctl v3.7.4`**, official `etcd` `benchmark`, and real **Kubernetes `kube-apiserver v1.37.0`**.

Designed around hardware-physics performance limits under **strict crash-recovery durability parity** (`F_FULLFSYNC` on macOS / `fdatasync` on Linux + hardware CRC32C), featuring:
- **Safe Single-Step Raft Online Membership Changes & Smooth Failover**: `MemberList`, `MemberAdd` (including non-voting `Learner` catch-up via automatic `InstallSnapshot`), `MemberRemove`, `MemberPromote`, `MemberUpdate`, and `Maintenance.MoveLeader`.
- **Full-Link Pure-`rustls` TLS / mTLS (Zero OpenSSL)**: client TLS/mTLS (`h2` + `http/1.1` ALPN), internal Raft peer mTLS, and follower-to-leader mTLS forwarding — compatible with `etcdctl --cacert --cert --key`.
- **Offline Snapshot Disaster Recovery & Silent Bit-Rot Refusal**: streaming `Maintenance.Snapshot` compatible with `etcdctl snapshot save` (512-byte aligned + trailing SHA-256), `retcdutl snapshot status/restore` CLI for total-catastrophe cluster rebuilds, and strict CRC32C startup refusal on corrupted WAL/Snapshot/ColdLog files.
- **Cold/Hot Hybrid MVCC & Bounded Memory**: async-flushed segmented `ColdLog`, `mimalloc`, staggered incremental Full+Delta snapshots, `--quota-backend-bytes` / `NOSPACE` alarms, and crash-atomic `Defragment`.
- **1,070-Seed Chaos DST & Live Multi-Process Chaos Linearizability**: verified across **1,070 randomized simulation seeds** (mid-ConfChange crashes, `MoveLeader`, `ENOSPC`, extreme clock jumps/drift, silent bit-rot, partitions, crashes, cold tier) and real multi-process chaos scripts with 0 linearizability violations, 0 deadlocks, and 0 split-brain.

## Headline Performance (3-Node Cluster, Apple M1 8C/16GB, Identical `F_FULLFSYNC`)

| Workload | Stock Go `etcd v3.7.4` | **`retcd` v0.3** | Improvement |
|---|---:|---:|---:|
| Linearizable `Range` (`retcd-bench`, c=128, Plaintext) | 61,630 QPS (p99 6.64ms) | **939,767 QPS** (p99 **0.324ms**) | **15.25x QPS**, **20.5x** lower p99 |
| **Linearizable `Range` (`retcd-bench`, c=128, Full mTLS)** | 28,089 QPS (p99 12.19ms) | **816,258 QPS** (p99 **0.373ms**) | **29.06x QPS**, **32.7x** lower p99 *(only -13.1% TLS overhead)* |
| Linearizable `Range` (Official `benchmark`, c=128, Full mTLS) | 18,182 QPS (p99 30.3ms) | **142,972 QPS** (p99 **5.1ms**) | **7.86x QPS**, **5.9x** lower p99 |
| High-Concurrency `Put` (c=256, `F_FULLFSYNC`, Plaintext) | 7,639 QPS (p99 67.6ms) | **24,654 QPS** (p99 **24.1ms**) | **3.23x QPS**, **2.8x** lower p99 |
| **High-Concurrency `Put` (c=256, `F_FULLFSYNC`, Full mTLS)** | 7,337 QPS (p99 70.1ms) | **23,167 QPS** (p99 **26.1ms**) | **3.16x QPS**, **2.7x** lower p99 *(only -6.0% TLS overhead)* |
| High-Concurrency `Put` (c=512, `F_FULLFSYNC`, Plaintext) | 13,793 QPS (p99 84.9ms) | **38,662 QPS** (p99 **29.3ms**) | **2.80x QPS**, **2.9x** lower p99 |
| Mixed 80% Linearizable `Range` / 20% `Put` (Plaintext / mTLS) | 4,294 / 4,431 QPS | **42,657 / 41,620 QPS** | **9.93x / 9.39x QPS**, **177x+** lower p50 |
| `Txn` CAS (c=128, `F_FULLFSYNC`) | 3,993 QPS (avg 32.4ms) | **12,446 QPS** (avg **10.3ms**) | **3.12x QPS** |
| Compact + Watch Fan-Out (200 watchers × 150 puts) | 7,064 ev/s (p99 59.1ms) | **29,001 ev/s** (p99 **11.7ms**) | **4.11x throughput**, **5.0x** lower p99 |
| Real `kube-apiserver v1.37` Quorum GET / CREATE / LIST | 4,926 / 763 / 2,433 QPS | **8,527 / 1,820 / 3,444 QPS** | **+73% / 2.39x / +42% QPS**, **-31% RSS** |
| WAN 40ms RTT Write (CURP 1-RTT vs Raft 2-RTT) | 93.0 ms p50 (2-RTT) | **49.4 ms p50** (1-RTT, 100% fast) | **1.99x QPS**, **1.9x** lower latency |

See [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) for complete plaintext + full-link mTLS numbers, K8s methodology, and honest limitations, and [DECISION_LOG.md](DECISION_LOG.md) for architecture and safety proofs.

## Workspace Architecture

| Crate | Responsibility |
|---|---|
| `crates/retcd-proto` | Wire-compatible `etcdserverpb` / `mvccpb` / `curppb` protobuf definitions compiled with zero-copy `bytes::Bytes` |
| `crates/retcd-storage` | Preallocated segmented WAL (`F_FULLFSYNC`, hardware CRC32C, `ClusterConfig` persistence, mid-segment & `payload_len` bit-rot refusal, `ENOSPC` rewind), async-flushed `F_NOCACHE` segmented `ColdLog` (closed-segment startup validation, bounded LRU cache, defragmentation), `IoPacer`, and checksum-verified Full+Delta `SnapshotStore` |
| `crates/retcd-mvcc` | 64-shard Seqlock hot point-lookup index + hybrid cold/hot MVCC `BTreeMap` history (>4 KiB value & history chunk spilling), exact etcd `Txn` CAS, `Compact`, crash-atomic two-phase `Defragment`, `Alarm` (`NOSPACE`), and `Lease` state |
| `crates/retcd-consensus` | Sans-IO deterministic Pipelined Raft (PreVote, CheckQuorum, fast backtrack, InstallSnapshot, single-step §4.1 membership + Learner catch-up, `TimeoutNow` leadership transfer, clock-jump lease revocation), monotonic drift-guarded 0-RTT `LeaseRead` + Batched `ReadIndex`, CURP 1-RTT speculative pool, and compact binary wire codec |
| `crates/retcd-server` | `retcd` server (`mimalloc`, zero-alloc HTTP/2 + HPACK gRPC server monomorphized over plaintext & pure-`rustls` TLS/mTLS, HTTP/1.1 & HTTP/2 `/health`/`/version`/`/metrics`, isolated Raft runtime, dynamic peer mTLS transport, 64-shard Watch Hub, `RSDB` streaming `Maintenance.Snapshot`) + **`retcdutl`** offline disaster-recovery CLI |
| `crates/retcd-client` | Rust gRPC client supporting both standard etcd v3 RPCs and native CURP 1-RTT broadcast + slow-path `WaitSynced` |
| `crates/retcd-sim` | Deterministic discrete-event chaos simulator (**1,070+ seeds**: dynamic membership/mid-ConfChange crashes, `MoveLeader`, `ENOSPC`, extreme clock drift/jumps, real-disk bit-rot refusal, partitions, crashes, cold tier, `NOSPACE` recovery) + exact Wing & Gong linearizability checker |
| `crates/retcd-bench` | Unified pipelined HTTP/2 gRPC (plaintext + TLS/mTLS), CURP WAN, >4 MiB `large-kv`, and live `chaos-verify` linearizability verifier |

## Supported etcd v3 & Production Ops API

- **KV**: `Put`, `Range` (single key, prefix, range, `limit`+`more`+`count` pagination, `keys_only`, `count_only`, sorting, MVCC `revision`, `serializable`, linearizable), `RangeStream`, `DeleteRange`, `Txn`, `Compact` (`physical`), >4 MiB values via RFC 7540 flow control + `ColdLog`.
- **Watch**: Bidirectional streaming `Watch` (key/prefix/range, `start_revision` replay + gapless live handoff, `Compacted` with unique `watch_id`, `prev_kv`, `filters`, `fragment`, cancel, periodic `progress_notify`).
- **Lease**: `LeaseGrant`, `LeaseRevoke`, `LeaseKeepAlive`, `LeaseTimeToLive`, `LeaseLeases`, deterministic Raft-replicated expiry + Watch `DELETE`.
- **Cluster & Maintenance**: `MemberList`, `MemberAdd` (voting & `--learner`), `MemberRemove`, `MemberPromote`, `MemberUpdate`, `MoveLeader`, `Status`, `Alarm` (`NOSPACE`), `Defragment`, `Hash`, `HashKV`, streaming `Snapshot` (`etcdctl snapshot save` compatible), HTTP/1.1 & HTTP/2 `/health`, `/livez`, `/readyz`, `/version`, `/metrics`.
- **Disaster Recovery (`retcdutl`)**: `retcdutl snapshot status <file>` and `retcdutl snapshot restore <file> --id <id> --data-dir <dir> --peers <spec>`.
- **Security**: Pure-`rustls` (`ring`) Client TLS/mTLS & Peer TLS/mTLS (`--cert-file`, `--key-file`, `--trusted-ca-file`, `--client-cert-auth`, `--peer-*`).
- **CURP Extension**: `retcd.curp.Curp` (`Propose`, `WaitSynced`, `FetchCluster`) for 1-RTT WAN writes.

## Quickstart & Verification Gates

```bash
# 1. Formatting, strict clippy (-D warnings), and full unit + property + DST tests
make check

# 2. 1,070-seed deterministic chaos simulation & linearizability checker (release)
make sim

# 3. Real etcdctl v3.7.4 compat suite (KV/Txn/Watch/Lease, 5 MiB KV, NOSPACE, full mTLS,
#    online member replace over mTLS, offline snapshot DR with retcdutl, bit-rot refusal)
make compat

# 4. Real multi-process chaos lifecycle (zero-error node replace + MoveLeader + kill -9 leader +
#    replace + Compact + Snapshot + Wing & Gong linearizability check)
make chaos

# 5. Real Kubernetes kube-apiserver v1.37.0 E2E suite + head-to-head K8s benchmark vs etcd
make k8s

# 6. Full 3-node fair benchmark suite against stock Go etcd v3.7.4 (Plaintext + WAN + Full mTLS)
make bench
```

### Example Production Launch (Full-Link mTLS)

```bash
./target/release/retcd \
  --id 1 --name node1 \
  --listen-peer-addr 127.0.0.1:2380 \
  --listen-client-addr 127.0.0.1:2379 \
  --metrics-addr 127.0.0.1:9091 \
  --data-dir /var/lib/retcd/node1 \
  --peers "1=127.0.0.1:2380|127.0.0.1:2379,2=127.0.0.1:22380|127.0.0.1:22379,3=127.0.0.1:32380|127.0.0.1:32379" \
  --wal-sync-mode full \
  --cert-file /etc/retcd/pki/node.crt --key-file /etc/retcd/pki/node.key \
  --trusted-ca-file /etc/retcd/pki/ca.crt --client-cert-auth \
  --peer-cert-file /etc/retcd/pki/node.crt --peer-key-file /etc/retcd/pki/node.key \
  --peer-trusted-ca-file /etc/retcd/pki/ca.crt --peer-client-cert-auth

# Disaster recovery from an `etcdctl snapshot save` backup:
./target/release/retcdutl snapshot status cluster.snap
./target/release/retcdutl snapshot restore cluster.snap \
  --id 1 --name node1 --data-dir /var/lib/retcd/restored1 \
  --peers "1=127.0.0.1:2380|127.0.0.1:2379,2=127.0.0.1:22380|127.0.0.1:22379,3=127.0.0.1:32380|127.0.0.1:32379" \
  --wal-sync-mode full --peer-tls --client-tls
```
