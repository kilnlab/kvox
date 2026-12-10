# `kvox` (v0.4.0)

[![CI](https://github.com/spoonnotfound/kvox/actions/workflows/ci.yml/badge.svg)](https://github.com/spoonnotfound/kvox/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org/)

A high-performance distributed MVCC key-value store engineered from scratch in safe Rust (`#![deny(unsafe_code)]`), wire-compatible with the **etcd v3 gRPC core API** — verified against **`etcdctl v3.7.4`**, official `etcd` `benchmark`, and real **Kubernetes `kube-apiserver v1.37.0`**.

Engineered around hardware-physics performance limits under **strict crash-recovery durability parity** (`F_FULLFSYNC` on macOS, `fallocate` + `fdatasync` + `posix_fadvise` on Linux, hardware CRC32C):

- **Safe Single-Step Raft Membership & Smooth Failover**: `MemberList`, `MemberAdd` (including non-voting `Learner` catch-up via automatic `InstallSnapshot`), `MemberRemove`, `MemberPromote`, `MemberUpdate`, and `Maintenance.MoveLeader`.
- **Full-Link Pure-`rustls` TLS / mTLS + Zero-Downtime Hot Reload**: client TLS/mTLS (`h2` + `http/1.1` ALPN), internal Raft peer mTLS, and follower-to-leader mTLS forwarding — zero OpenSSL, with live cert/key/CA rotation via periodic mtime/SHA-256 check and `SIGHUP` without dropping existing connections.
- **Painless Go `etcd` Migration & Offline Disaster Recovery (`kvoxutl`)**: `kvoxutl migrate` exports a consistent MVCC snapshot directly from a live Go `etcd` cluster into `kvox`'s `KSDB` v1 format (or imports online), `Maintenance.Snapshot` is wire-compatible with `etcdctl snapshot save`, `kvoxutl snapshot status/restore` rebuilds clusters from total catastrophe, and strict CRC32C checks refuse startup on silent disk bit-rot.
- **Zero-Overhead Lightweight Auth / RBAC**: single `AtomicBool` gate (`0` hot-path overhead when disabled); when enabled, Raft-replicated users, standard `PBKDF2-HMAC-SHA256` password hashes (100,000 iterations via `ring`), prefix/range RBAC roles, and cluster-wide `ring::hmac` HMAC-SHA256 Bearer tokens (`token` and `Authorization: Bearer`) with constant-time verification.
- **Cold/Hot Hybrid MVCC & Bounded Memory**: async-flushed segmented `ColdLog`, `mimalloc`, staggered incremental Full+Delta snapshots, `--quota-backend-bytes` / `NOSPACE` alarms, and crash-atomic `Defragment`.
- **1,070-Seed Chaos DST & Live Multi-Process Chaos Linearizability**: verified across **1,070 randomized simulation seeds** and real multi-process chaos scripts with 0 linearizability violations, 0 deadlocks, and 0 split-brain.

---

## Architecture

```mermaid
flowchart TB
    subgraph Clients["Clients (etcdctl / kube-apiserver / gRPC / CURP)"]
        C1["Standard etcd v3 gRPC (h2 + TLS/mTLS)"]
        C2["HTTP/1.1 & HTTP/2 Probes (/health, /version, /metrics)"]
        C3["CURP 1-RTT WAN Clients"]
    end

    subgraph Node["kvox Node (Rust, #![deny(unsafe_code)])"]
        subgraph Net["Connection-Owned Zero-Alloc HTTP/2 + HPACK Engine (h2grpc.rs)"]
            TLS["Hot-Reloadable Pure-rustls TLS/mTLS (mtime/SHA-256 + SIGHUP)"]
            AUTH["Zero-Overhead Auth/RBAC Gate (1x AtomicBool when disabled)"]
            FAST_R["Inline Zero-Alloc Range Fast Path (0-RTT LeaseRead)"]
            FAST_W["Zero-Spawn Direct Put/Txn Submission"]
            GRPC["Full etcd v3 Service Suite (KV, Watch, Lease, Cluster, Maint, Auth)"]
        end

        subgraph Consensus["Isolated 2-Thread Raft Runtime (kvox-consensus)"]
            RAFT["Sans-IO Pipelined Raft + PreVote + §4.1 ConfChange + MoveLeader"]
            CURP["CURP Speculative Pool (1-RTT WAN Fast Path)"]
            PEER["Multiplexed Binary TCP Peer Transport (Hot-Reloadable Peer mTLS)"]
        end

        subgraph State["Hybrid Cold/Hot MVCC State Machine (kvox-mvcc)"]
            SHARDS["64-Shard Seqlock Point-Lookup Index (Hot Live Keys)"]
            BTREE["Ordered BTreeMap + Leases + Alarms + Auth/RBAC State"]
            WHUB["64-Shard Watch Hub (Replay + Gapless Live Handoff)"]
        end

        subgraph Storage["Crash-Safe Storage Engine (kvox-storage)"]
            WAL["Group-Commit Preallocated WAL (fallocate/fdatasync | F_FULLFSYNC, CRC32C)"]
            COLD["Async Segmented ColdLog (>4KiB values & spilled history, POSIX_FADV_DONTNEED)"]
            SNAP["Paced Incremental Full+Delta SnapshotStore + KSDB Offline DR"]
        end
    end

    C1 & C2 & C3 --> TLS --> AUTH
    AUTH --> FAST_R & FAST_W & GRPC
    FAST_R --> SHARDS
    FAST_W & GRPC --> RAFT
    GRPC --> WHUB
    RAFT <--> CURP
    RAFT <--> PEER
    RAFT --> WAL
    RAFT --> BTREE
    BTREE --> SHARDS & COLD & WHUB
    BTREE --> SNAP
```

---

## Headline Performance

### 1. Real Linux 6.6 XFS (3-Node Cluster, 4C AMD EPYC, Strict `fallocate` + `fdatasync`)

Verified via `strace` (`fallocate` contiguous extent allocation, `fdatasync`-only barriers, `posix_fadvise(POSIX_FADV_DONTNEED)`) against stock Go `etcd v3.7.4` on identical hardware and durability settings:

| Workload (3-Node Linux 6.6 XFS, `--wal-sync-mode=full`) | Stock Go `etcd v3.7.4` | **`kvox` v0.4.0** | Improvement |
|---|---:|---:|---:|
| **Linearizable `Range`** (`kvox-bench`, c=128, Plaintext) | 36,481 QPS (p99 8.66ms) | **592,770 QPS** (p99 **0.41ms**) | **16.25x QPS**, **21.1x** lower p99 |
| **Linearizable `Range`** (`kvox-bench`, c=128, **Full mTLS**) | 16,668 QPS (p99 14.78ms) | **485,621 QPS** (p99 **0.52ms**) | **29.14x QPS**, **28.4x** lower p99 |
| **High-Concurrency `Put`** (c=256 / c=512, Plaintext) | 19,506 / 24,703 QPS (p99 25.5 / 35.7ms) | **100,663 / 129,487 QPS** (p99 **4.99 / 9.28ms**) | **5.16x / 5.24x QPS**, **5.1x** lower p99 |
| **High-Concurrency `Put`** (c=256, **Full mTLS**) | 11,517 QPS (p99 39.74ms) | **88,657 QPS** (p99 **5.27ms**) | **7.70x QPS**, **7.5x** lower p99 |
| **Official Go `benchmark` `Range` / `Put`** (**Full mTLS**) | 12,867 / 8,959 QPS (p99 20.8 / 57.1ms) | **72,653 / 41,024 QPS** (p99 **5.8 / 12.5ms**) | **5.65x / 4.58x QPS**, **4.6x** lower p99 |
| Mixed 80% Linearizable `Range` / 20% `Put` (Plaintext / mTLS) | 21,811 / 11,582 QPS | **154,565 / 122,099 QPS** (p99 **5.12 / 6.80ms**) | **7.09x / 10.54x QPS** |
| `Txn` CAS (c=128) | 12,358 QPS (p99 18.56ms) | **53,960 QPS** (p99 **4.57ms**) | **4.37x QPS**, **4.1x** lower p99 |
| Compact + Watch Fan-Out (200 watchers × 150 puts) | 49,085 ev/s (p99 20.35ms) | **105,866 ev/s** (p99 **4.50ms**) | **2.16x throughput**, **4.5x** lower p99 |
| WAN 40ms RTT Write (CURP 1-RTT vs Raft 2-RTT) | 76.4 QPS (p50 105.2ms) | **183.3 QPS** (p50 **43.4ms**, 100% fast) | **2.40x QPS**, **-58.7%** p50 latency |

### 2. Apple M1 macOS (8C/16GB, Identical `F_FULLFSYNC`) & Real `kube-apiserver v1.37.0`

| Workload (3-Node macOS arm64, Strict `F_FULLFSYNC`) | Stock Go `etcd v3.7.4` | **`kvox` v0.4.0** | Improvement |
|---|---:|---:|---:|
| Linearizable `Range` (`kvox-bench`, c=128, Plaintext / **Full mTLS**) | 61,600 / 28,062 QPS | **980,850 / 849,388 QPS** (p99 **0.30 / 0.39ms**) | **15.92x / 30.27x QPS**, **30x** lower p99 |
| High-Concurrency `Put` (c=256 / c=512, Plaintext) | 7,441 / 13,851 QPS | **24,459 / 38,296 QPS** (p99 **25.5 / 30.0ms**) | **3.29x / 2.76x QPS**, **2.6x** lower p999 |
| High-Concurrency `Put` (c=256, **Full mTLS**) | 7,418 QPS (p99 69.2ms) | **20,643 QPS** (p99 **29.2ms**) | **2.78x QPS**, **2.4x** lower p99 |
| Real **`kube-apiserver v1.37.0`** Quorum GET / CREATE / LIST | 4,469 / 817 / 2,507 QPS | **8,623 / 1,788 / 3,503 QPS** | **1.93x / 2.19x / 1.40x QPS**, **-23% RSS** |
| 3-Node Idle RSS (Plaintext / Full mTLS) | 90.1 / 97.4 MB | **24.1 / 29.3 MB** | **3.3x–3.7x lower** idle memory |

See [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) for complete Linux 6.6 XFS, macOS M1, full-link mTLS, RSS, and Kubernetes methodology, and [DECISION_LOG.md](DECISION_LOG.md) for architecture and safety proofs.

---

## Applicable Scenarios & Explicit Non-Goals

### Ideal Fit
- **High-throughput Kubernetes control planes, edge/staging K8s clusters, service discovery, distributed locks, and metadata coordination** where linearizable read QPS, tail latency (`p99`/`p999`), low idle RSS, and strict crash durability matter.
- **TLS/mTLS-heavy production deployments** seeking zero-OpenSSL pure-Rust cryptography with zero-downtime certificate/CA rotation and minimal encryption overhead.
- **Geo-distributed metadata clusters** leveraging the optional CURP 1-RTT fast path for non-conflicting WAN writes.

### Explicit Non-Goals & Architectural Boundaries
- **In-Memory Live Key Index Model (Not a Multi-Terabyte Disk-First Store)**: `kvox` keeps the ordered live key index (`BTreeMap` + 64-shard point index) and small values (≤ 4 KiB) in RAM, spilling values > 4 KiB, superseded MVCC history chunks, and old Watch revision logs into `DiskColdLog`. Like stock `etcd` (default 2–8 GiB quota), `kvox` is **not** designed for datasets whose *live key metadata* exceeds node RAM.
- **Snapshot Format vs Go `etcd` `bbolt`**: `kvox` uses its own portable `KSDB`/`MVCP` snapshot payload (512-byte aligned + SHA-256, wire-compatible with `etcdctl snapshot save`), not `bbolt` pages. Use **`kvoxutl migrate`** to migrate live data from Go `etcd` into `kvox` rather than feeding a `bbolt` file directly into `kvoxutl snapshot restore`.
- **API Scope**: Legacy etcd v2 HTTP/JSON API, gRPC-gateway REST proxy, joint-consensus multi-member atomic swaps, and external JWT/x509-CN identity plugins are intentionally out of scope.
- **`LeaseRead` Clock Assumption**: `--lease-read=true` assumes bounded inter-node clock-rate drift (≤ 5%). Environments with unbounded clock skew should pass `--lease-read=false` (pure quorum `ReadIndex`).

---

## Quickstart

### 1. One-Command Local 3-Node Cluster + Prometheus (Docker Compose)

```bash
docker compose -f deploy/docker-compose.yml up -d --build

# Verify cluster health and read/write via etcdctl
etcdctl --endpoints=127.0.0.1:2379,127.0.0.1:22379,127.0.0.1:32379 endpoint status --write-out=table
etcdctl --endpoints=127.0.0.1:2379 put hello kvox
etcdctl --endpoints=127.0.0.1:22379 get hello

# Open Prometheus metrics UI at http://127.0.0.1:9090 (or scrape http://127.0.0.1:9091/metrics)
```

### 2. Local Build & Full Verification Gates

```bash
# 0. Download external verification tools (etcd, etcdctl, benchmark, kubectl, kube-apiserver)
make bootstrap

# 1. Formatting, strict clippy (-D warnings), and full unit + property + DST tests
make check

# 2. 1,070-seed deterministic chaos simulation & linearizability checker (release)
make sim

# 3. Real etcdctl v3.7.4 compat suite (KV/Txn/Watch/Lease, 5 MiB KV, NOSPACE, full mTLS,
#    TLS hot reload via SIGHUP, Go etcd -> kvox migration, Auth/RBAC, offline DR, bit-rot refusal)
make compat

# 4. Real multi-process chaos lifecycle & Wing & Gong linearizability verification
make chaos

# 5. Real Kubernetes kube-apiserver v1.37.0 E2E suite + head-to-head K8s benchmark vs etcd
make k8s

# 6. Full 3-node fair benchmark suite against stock Go etcd v3.7.4 (Plaintext + WAN + Full mTLS)
make bench
```

### 3. Production Launch (Full-Link mTLS + Zero-Downtime Cert Hot Reload)

```bash
./target/release/kvox \
  --id 1 --name node1 \
  --listen-peer-addr 0.0.0.0:2380 \
  --listen-client-addr 0.0.0.0:2379 \
  --metrics-addr 127.0.0.1:9091 \
  --data-dir /var/lib/kvox/node1 \
  --peers "1=10.0.0.11:2380|10.0.0.11:2379,2=10.0.0.12:2380|10.0.0.12:2379,3=10.0.0.13:2380|10.0.0.13:2379" \
  --wal-sync-mode full \
  --tls-reload-interval-secs 2 \
  --cert-file /etc/kvox/pki/node.crt --key-file /etc/kvox/pki/node.key \
  --trusted-ca-file /etc/kvox/pki/ca.crt --client-cert-auth \
  --peer-cert-file /etc/kvox/pki/node.crt --peer-key-file /etc/kvox/pki/node.key \
  --peer-trusted-ca-file /etc/kvox/pki/ca.crt --peer-client-cert-auth

# Rotate certificates or CA bundles on disk with zero downtime (auto-detected within 2s, or immediate via SIGHUP):
kill -HUP <kvox-pid>
```

### 4. Painless Migration from Running Go `etcd` (`kvoxutl migrate`)

```bash
# 1. Export a consistent MVCC point-in-time KSDB snapshot from a live Go etcd cluster
./target/release/kvoxutl migrate \
  --from-endpoints https://10.0.0.1:2379,https://10.0.0.2:2379,https://10.0.0.3:2379 \
  --cacert /etc/etcd/pki/ca.crt --cert /etc/etcd/pki/client.crt --key /etc/etcd/pki/client.key \
  --out migrated.ksdb

# 2. Inspect SHA-256 checksum & metadata
./target/release/kvoxutl snapshot status migrated.ksdb

# 3. Restore into each node of the new 3-node kvox cluster (repeat for --id 1, 2, 3)
./target/release/kvoxutl snapshot restore migrated.ksdb \
  --id 1 --name node1 --data-dir /var/lib/kvox/node1 \
  --peers "1=10.0.0.11:2380|10.0.0.11:2379,2=10.0.0.12:2380|10.0.0.12:2379,3=10.0.0.13:2380|10.0.0.13:2379" \
  --wal-sync-mode full --peer-tls --client-tls
```

### 5. Enabling Lightweight Auth / RBAC

```bash
etcdctl --endpoints=127.0.0.1:2379 user add root --new-user-password=rootpw
etcdctl --endpoints=127.0.0.1:2379 role add root
etcdctl --endpoints=127.0.0.1:2379 user grant-role root root
etcdctl --endpoints=127.0.0.1:2379 auth enable

# Grant a tenant user readwrite access strictly on prefix `app/`
etcdctl --endpoints=127.0.0.1:2379 --user=root:rootpw user add alice --new-user-password=alicepw
etcdctl --endpoints=127.0.0.1:2379 --user=root:rootpw role add app-rw
etcdctl --endpoints=127.0.0.1:2379 --user=root:rootpw role grant-permission app-rw readwrite --prefix app/
etcdctl --endpoints=127.0.0.1:2379 --user=root:rootpw user grant-role alice app-rw
etcdctl --endpoints=127.0.0.1:2379 --user=alice:alicepw put app/config ok
```

### 6. Kubernetes `kube-apiserver` Quick Integration

Point `kube-apiserver` at your 3-node `kvox` cluster using standard flags:

```bash
kube-apiserver \
  --etcd-servers=https://10.0.0.11:2379,https://10.0.0.12:2379,https://10.0.0.13:2379 \
  --etcd-cafile=/etc/kvox/pki/ca.crt \
  --etcd-certfile=/etc/kvox/pki/apiserver-client.crt \
  --etcd-keyfile=/etc/kvox/pki/apiserver-client.key \
  ...
```

---

## Reproducing Multi-Machine Benchmarks on Linux

Single-host benchmarks share one NVMe controller across all 3 cluster nodes plus the load generator. To measure true production scaling on **3 dedicated Linux bare-metal/VM hosts + 1 dedicated load generator host** (ext4 or XFS on dedicated NVMe SSDs):

1. **System & Disk Preparation (on all 3 storage nodes)**:
   - Mount a dedicated NVMe filesystem with ext4 (`noatime`) or XFS; verify `fallocate` support and baseline `fdatasync` latency (`fio --name=fsync --rw=write --bs=4k --fdatasync=1 --size=64m`).
   - Raise file descriptor limits (`ulimit -n 65536`) and ensure NTP/chrony keeps clock drift bounded (`< 1%`) when using `--lease-read=true`.
   - Build release binaries natively on Linux (`cargo build --release --workspace`) so `kvox-storage` compiles with Linux `fallocate(2)` + `fdatasync(2)` + `posix_fadvise(POSIX_FADV_DONTNEED)`.
2. **Start 3-Node `kvox` vs 3-Node `etcd v3.7.4`** (one node per host, identical `--wal-sync-mode=full` and identical ECDSA P-256 mTLS certs):
   - Launch `kvox` on hosts `10.0.0.11`, `10.0.0.12`, `10.0.0.13` with `--peers "1=10.0.0.11:2380|10.0.0.11:2379,2=10.0.0.12:2380|10.0.0.12:2379,3=10.0.0.13:2380|10.0.0.13:2379"` and `--metrics-addr 0.0.0.0:9091`.
3. **Run Identical Workloads from the 4th Load-Generator Host**:
   ```bash
   # Linearizable Range (c=128, 16 connections)
   ./target/release/kvox-bench --endpoints=https://10.0.0.11:2379 --cacert=ca.crt --cert=client.crt --key=client.key \
     --conns=16 --clients=128 --warmup-secs=5 --duration-secs=30 range --key-space=1000 --val-size=64

   # High-Concurrency Durable Put (c=256 / c=512)
   ./target/release/kvox-bench --endpoints=https://10.0.0.11:2379 --cacert=ca.crt --cert=client.crt --key=client.key \
     --conns=16 --clients=256 --warmup-secs=5 --duration-secs=30 put --key-space=1000 --val-size=64

   # Verify physical WAL fdatasync parity on Prometheus /metrics
   curl -s http://10.0.0.11:9091/metrics | grep -E "kvox_wal_fsync_total|kvox_wal_fsync_duration_seconds_sum"
   ```
4. **Cross-Check with Official Go `benchmark`**: run `.tools/etcd/benchmark` with the exact same `--endpoints`, `--conns`, `--clients`, and `--cacert/--cert/--key` flags against both clusters and compare `Requests/sec`, `p99`, `p99.9`, RSS, and WAL fsync deltas.

---

## Workspace Architecture

| Crate | Responsibility |
|---|---|
| `crates/kvox-proto` | Wire-compatible `etcdserverpb` / `mvccpb` / `authpb` / `curppb` protobuf definitions compiled with zero-copy `bytes::Bytes` |
| `crates/kvox-storage` | Preallocated segmented WAL (`fallocate`+`fdatasync` on Linux / `F_PREALLOCATE`+`F_FULLFSYNC` on macOS, hardware CRC32C, `ClusterConfig` persistence, bit-rot refusal, `ENOSPC` rewind), async-flushed `POSIX_FADV_DONTNEED`/`F_NOCACHE` segmented `ColdLog`, `IoPacer`, and checksum-verified Full+Delta `SnapshotStore` |
| `crates/kvox-mvcc` | 64-shard Seqlock hot point-lookup index + hybrid cold/hot MVCC `BTreeMap` history (>4 KiB value & history chunk spilling), exact etcd `Txn` CAS, `Compact`, crash-atomic `Defragment`, `Alarm` (`NOSPACE`), `Lease`, and Raft-replicated Auth/RBAC state machine |
| `crates/kvox-consensus` | Sans-IO deterministic Pipelined Raft (PreVote, CheckQuorum, fast backtrack, InstallSnapshot, single-step §4.1 membership + Learner catch-up, `TimeoutNow` leadership transfer, clock-jump lease revocation), monotonic drift-guarded 0-RTT `LeaseRead` + Batched `ReadIndex`, CURP 1-RTT speculative pool, and compact binary wire codec |
| `crates/kvox-server` | `kvox` server (`mimalloc`, zero-alloc HTTP/2 + HPACK gRPC server monomorphized over plaintext & hot-reloadable pure-`rustls` TLS/mTLS, HTTP/1.1 & HTTP/2 `/health`/`/version`/`/metrics`, isolated Raft runtime, hot-reloadable peer mTLS transport, 64-shard Watch Hub, `KSDB` streaming `Maintenance.Snapshot`) + **`kvoxutl`** (`snapshot status/restore` & `migrate`) |
| `crates/kvox-client` | Rust gRPC client supporting standard etcd v3 RPCs and native CURP 1-RTT broadcast + slow-path `WaitSynced` |
| `crates/kvox-sim` | Deterministic discrete-event chaos simulator (**1,070+ seeds**) + exact Wing & Gong linearizability checker |
| `crates/kvox-bench` | Unified pipelined HTTP/2 gRPC (plaintext + TLS/mTLS), CURP WAN, >4 MiB `large-kv`, and live `chaos-verify` linearizability verifier |

---

## Community & License

- **License**: [Apache License 2.0](LICENSE)
- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md)
- **Security**: See [SECURITY.md](SECURITY.md)
- **Changelog**: See [CHANGELOG.md](CHANGELOG.md)

> *etcd® and Kubernetes® are registered trademarks of The Linux Foundation. `kvox` is an independent open-source project and is not affiliated with or endorsed by The Linux Foundation or the Cloud Native Computing Foundation (CNCF).*
