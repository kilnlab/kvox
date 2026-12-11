# `kvox` (v0.6.0)

[![CI](https://github.com/spoonnotfound/kvox/actions/workflows/ci.yml/badge.svg)](https://github.com/spoonnotfound/kvox/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org/)

A high-performance, zero-config OOM-proof distributed MVCC key-value store engineered from scratch in safe Rust (`#![deny(unsafe_code)]`), wire-compatible and config-compatible with **etcd v3** — verified against **`etcdctl v3.7.4`**, official `etcd` `benchmark`, and real **Kubernetes `kube-apiserver v1.37.0`**.

Engineered around hardware-physics performance limits under **strict crash-recovery durability parity** (`F_FULLFSYNC` on macOS, `fallocate` + `fdatasync` + `posix_fadvise` on Linux, hardware CRC32C) and **built-in default-on self-protection**:

- **Zero-Config OOM Immunity & Hybrid Disk-Paged Index (`PagedIndex`)**: Automatically detects Linux cgroup v2/v1 & host RAM (62% safe budget), bounds the 64-shard hot-key cache (~950k QPS hot hits), dynamically spills values at 0 B (>50% RAM), pages cold sorted 16 KiB SST blocks to disk with a fixed Block Cache (>65% RAM), triggers fail-closed `NOSPACE` (>85% RAM, allowing `Range`/`Delete`/`Compact`/`Defragment` to self-heal), and pairs `mimalloc` eager page return (`mi_collect` + 50ms purge) with dual entry+byte `RaftLog` snapshots (64 MiB default) + WAL `pread` eviction, O(64 KiB) streaming snapshots/`InstallSnapshot`, zero unbounded channels, streaming `InFlightByteLimiter`, `statvfs` disk-full guard + emergency defrag reserve, `RLIMIT_NOFILE`-adaptive connection caps, single-pump multiplexed Watch streams, and adaptive `LeaseRead` clock-drift auto-degradation.
- **Zero-Error Node-by-Node Rolling Hot Upgrade & 1:1 `etcd` Drop-In**: Automatic `SIGTERM` `MoveLeader` handoff + gRFC A9 two-phase HTTP/2 `GOAWAY(2^31-1)+PING` draining (**0 client errors, 0 linearizability violations** across 3-node rolling restarts), Peer Wire v2 capability handshake (`KVPX` with v0.5.0 fallback), server-side `--auto-compaction-mode`/`--auto-compaction-retention`, and native `etcd` CLI aliases + `ETCD_*` env vars + `--config-file` YAML.
- **Near-Zero-Downtime Go `etcd` Cutover (`kvoxutl mirror` & `migrate`)**: `kvoxutl mirror` performs consistent paginated initial sync (KV + Leases + Auth/RBAC) followed immediately by live `Watch` incremental streaming at `lag_revisions=0` + `--verify` bidirectional SHA-256 verification; `kvoxutl migrate` & `snapshot status/restore` handle offline `KSDB` v1 disaster recovery.
- **Zero-Drop `synced`/`unsynced` WatchHub & $O(|k| + \log W + M)$ Indexing**: etcd-aligned `synced`/`unsynced` lossless replay, strict `canceled=true, compact_revision` on compaction overtake, HTTP/2 backpressure, compressed `PrefixRadixTrie` + AVL `IntervalTree`, and single-pump `StreamMap` multiplexing (**32.9k ev/s** watch fan-out, **5.99x** at 5,000 prefix watchers).
- **Zero-Code-Change CURP 1-RTT WAN Accelerator (`kvox proxy`)**: exposes 100% standard etcd v3 gRPC (plaintext & mTLS) so unmodified `etcdctl`, Go `clientv3`, and `kube-apiserver` achieve **~2.1x** higher WAN write QPS and **~52% lower** write latency via parallel CURP 1-RTT fast path with automatic `FetchCluster` failover.
- **Full-Link Pure-`rustls` TLS / mTLS + Hot Reload + Cert CN Auto-RBAC**: client & peer mTLS, zero-downtime `SIGHUP`+mtime/SHA-256 cert/CA rotation, and pure-Rust X.509 `CommonName (CN)` automatic RBAC identity mapping.
- **1,281-Seed Chaos DST & Live Multi-Process Chaos Linearizability**: verified across **1,281 randomized simulation seeds** and 3-phase real multi-process chaos + rolling hot-upgrade suites with 0 linearizability violations, 0 deadlocks, and 0 split-brain.

---

## Architecture

```mermaid
flowchart TB
    subgraph Clients["Clients (Unmodified etcdctl / kube-apiserver / Go clientv3)"]
        C1["Direct etcd v3 gRPC (h2 + TLS/mTLS + Cert CN)"]
        C2["kvox proxy (Transparent CURP 1-RTT WAN Accelerator)"]
        C3["HTTP/1.1 & HTTP/2 Probes (/health, /version, /metrics)"]
    end

    subgraph Node["kvox Node (Rust, #![deny(unsafe_code)])"]
        subgraph Net["Connection-Owned Zero-Alloc HTTP/2 + HPACK Engine (h2grpc.rs)"]
            TLS["Hot-Reloadable Pure-rustls TLS/mTLS + X.509 CN Extractor"]
            AUTH["Zero-Overhead Auth/RBAC Gate (1x AtomicBool; Token + mTLS CN)"]
            FAST_R["Inline Zero-Alloc Range Fast Path (0-RTT LeaseRead)"]
            FAST_W["Zero-Spawn Direct Put/Txn Submission"]
            GRPC["Full etcd v3 Service Suite (KV, Watch, Lease, Cluster, Maint, Auth)"]
        end

        subgraph Consensus["Isolated 2-Thread Raft Runtime (kvox-consensus)"]
            RAFT["Sans-IO Pipelined Raft + PreVote + §4.1 ConfChange + MoveLeader"]
            CURP["CURP Speculative Pool (1-RTT WAN Fast Path + Atomic Spec Eval)"]
            PEER["Multiplexed Binary TCP Peer Transport (Hot-Reloadable Peer mTLS)"]
        end

        subgraph State["Hybrid Cold/Hot MVCC State Machine (kvox-mvcc)"]
            SHARDS["64-Shard Seqlock Point-Lookup Index (Hot Live Keys)"]
            BTREE["Ordered BTreeMap + Leases + Alarms + Auth/RBAC State"]
            WHUB["Zero-Drop WatchHub (PrefixRadixTrie + AVL IntervalTree + synced/unsynced)"]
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
    WHUB -.->|unsynced replay| COLD
```

---

## Headline Performance

### 1. v0.5.0 Highlights: 5,000 Prefix Watchers & Transparent `kvox proxy` WAN 1-RTT

| Workload (3-Node Cluster, Apple M1) | Before / Baseline | **`kvox` v0.5.0** | Improvement |
|---|---:|---:|---:|
| **5,000 Prefix Watchers** (High-IOPS `fsync`, `writers=256`, 50k Puts) | `kvox` v0.4.0 ($O(W)$ scan): **21,554 QPS** (p99 17.78ms) | **129,040 QPS** (p99 **4.70ms**, 50k/50k, 0 drop, 0 OOO) | **5.99x QPS**, **3.78x** lower p99 |
| **5,000 Prefix Watchers** (Strict `F_FULLFSYNC`, `writers=256`, 40k Puts) | `kvox` v0.4.0 ($O(W)$ scan): **15,113 QPS** (avg 16.87ms) | **18,541 QPS** (avg **13.76ms**, 40k/40k, 0 drop, 0 OOO) | **+22.7% QPS**, zero silent drops |
| **40ms WAN RTT — Unmodified Go `benchmark` `Put`** (`F_FULLFSYNC`, c=8) | Standard 2-RTT Raft: **71.8 QPS** (avg 110.7ms, p95 129.2ms) | **`kvox proxy` CURP 1-RTT**: **151.3 QPS** (avg **52.5ms**, p95 **59.6ms**, 99.75% fast) | **2.11x QPS**, **-52.6%** avg latency |
| **40ms WAN RTT — Unmodified `etcdctl put`** (10 sequential ops) | Standard 2-RTT Raft: avg **111.3ms** | **`kvox proxy` CURP 1-RTT**: avg **61.6ms** (100% RYW) | **1.81x faster** end-to-end |

### 2. Apple M1 macOS (8C/16GB, Identical `F_FULLFSYNC`) & Real `kube-apiserver v1.37.0`

| Workload (3-Node macOS arm64, Strict `F_FULLFSYNC`, All v0.6.0 Protections Default-On) | Stock Go `etcd v3.7.4` | **`kvox` v0.6.0** | Improvement |
|---|---:|---:|---:|
| Linearizable `Range` (`kvox-bench`, c=128, Plaintext / **Full mTLS**) | 59,916 / 28,414 QPS | **949,864 / 824,981–831,333 QPS** (p99 **0.32 / 0.33ms**) | **15.85x / 29.0x+ QPS**, **35x** lower mTLS p99 |
| Official Go `benchmark` `Range` (c=128, Plaintext / **Full mTLS**) | 36,310 / 17,381 QPS | **152,421 / 131,032–140,028 QPS** (p99 **3.7 / 5.2ms**) | **4.20x / 7.54x+ QPS**, **6.0x** lower mTLS p99 |
| High-Concurrency `Put` (c=256, Plaintext / **Full mTLS**) | 7,710 / 6,964 QPS | **20,828–26,023 / 21,053–24,987 QPS** (p99 **23–28ms**) | **2.70x–3.59x QPS**, **3.2x** lower mTLS p99 |
| Mixed 80% Linearizable `Range` / 20% `Put` (Plaintext / **Full mTLS**) | 4,663 / 4,183 QPS | **40,612–43,927 / 41,683 QPS** (p50 **0.15 / 0.15ms**) | **8.71x–9.97x QPS**, **192x** lower p50 |
| Compact + Watch Fan-Out (200 watchers × 150 puts) | 7,294 ev/s (p99 60.2ms) | **32,882 ev/s** (p99 **10.98ms**) | **4.51x throughput**, **5.5x** lower p99 |
| Real **`kube-apiserver v1.37.0`** Quorum GET / CREATE / LIST | 4,577 / 753 / 2,399 QPS | **8,365 / 1,698 / 3,501 QPS** | **1.83x / 2.25x / 1.46x QPS**, **-41% RSS** |
| 3-Node Idle RSS (Plaintext / Full mTLS) | 90.4 / 97.1 MB | **28.0 / 32.2 MB** | **3.0x–3.2x lower** idle memory |

### 3. Real Linux 6.6 XFS (3-Node Cluster, 4C AMD EPYC, Strict `fallocate` + `fdatasync`)

| Workload (3-Node Linux 6.6 XFS, `--wal-sync-mode=full`) | Stock Go `etcd v3.7.4` | **`kvox` (Linux 6.6 XFS)** | Improvement |
|---|---:|---:|---:|
| **Linearizable `Range`** (`kvox-bench`, c=128, Plaintext / **Full mTLS**) | 36,481 / 16,668 QPS | **592,770 / 485,621 QPS** (p99 **0.41 / 0.52ms**) | **16.25x / 29.14x QPS**, **28x** lower p99 |
| **High-Concurrency `Put`** (c=256 / c=512, Plaintext) | 19,506 / 24,703 QPS | **100,663 / 129,487 QPS** (p99 **4.99 / 9.28ms**) | **5.16x / 5.24x QPS**, **5.1x** lower p99 |
| **High-Concurrency `Put`** (c=256, **Full mTLS**) | 11,517 QPS (p99 39.74ms) | **88,657 QPS** (p99 **5.27ms**) | **7.70x QPS**, **7.5x** lower p99 |
| **Official Go `benchmark` `Range` / `Put`** (**Full mTLS**) | 12,867 / 8,959 QPS | **72,653 / 41,024 QPS** (p99 **5.8 / 12.5ms**) | **5.65x / 4.58x QPS**, **4.6x** lower p99 |

See [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) for full methodology and raw percentile breakdowns, and [DECISION_LOG.md](DECISION_LOG.md) for architecture and safety proofs.

---

## Applicable Scenarios & Explicit Non-Goals

### Ideal Fit
- **Large Kubernetes control planes, service discovery, distributed locks, and metadata coordination** with thousands of active prefix Watch streams where zero-drop semantics, linearizable read QPS, tail latency (`p99`/`p999`), low RSS, and strict crash durability matter.
- **Geo-distributed / cross-AZ metadata deployments** accelerating unmodified `etcdctl` / Go `clientv3` / `kube-apiserver` clients via **`kvox proxy`** CURP 1-RTT.
- **mTLS-heavy production environments** requiring zero-OpenSSL pure-Rust cryptography, zero-downtime certificate/CA hot reload, and automatic X.509 CN-to-RBAC authorization.

### Explicit Non-Goals & Architectural Boundaries
- **Coordination-Store Dataset Tier (OOM-Protected via `PagedIndex`, Not a Multi-Petabyte Analytics Store)**: `kvox` automatically spills values (0 B under pressure) and cold sorted 16 KiB SST blocks (`PagedIndex`) to disk with bounded Block Cache & hot-key cache, and fails closed with `NOSPACE` at 85% of detected cgroup/host RAM (allowing `Range`/`Delete`/`Compact`/`Defragment` to recover) so the kernel OOM Killer is never triggered. It remains engineered for etcd-class coordination & control-plane metadata rather than petabyte-scale analytical LSM storage.
- **Snapshot Format vs Go `etcd` `bbolt`**: `kvox` uses its own streaming `KSDB`/`MVCS` snapshot format (512-byte aligned + SHA-256, wire-compatible with `etcdctl snapshot save`), not `bbolt` pages. Use **`kvoxutl mirror`** (near-zero-downtime live Watch cutover + `--verify`) or **`kvoxutl migrate`** (offline `KSDB` export) when migrating from Go `etcd`.
- **API Scope**: Legacy etcd v2 HTTP/JSON API, gRPC-gateway REST proxy, joint-consensus multi-member atomic swaps, and external OIDC/JWT identity providers are intentionally out of scope.
- **Adaptive `LeaseRead` Clock Guard**: `--lease-read=true` automatically monitors monotonic/wall jumps, peer clock-rate drift (>5%), and sustained quorum RTT spikes, degrading transparently to Batched `ReadIndex` under instability and recovering once stable (pass `--lease-read=false` to force `ReadIndex` unconditionally).

---

## Quickstart

### 1. Kubernetes Production Deployment (Helm Chart)

```bash
# Install a 3-node StatefulSet with Headless + Client Services and PodDisruptionBudget
helm install kvox ./charts/kvox --namespace kvox-system --create-namespace

# With full mTLS (cert-manager) + Prometheus ServiceMonitor
helm install kvox ./charts/kvox --namespace kvox-system --create-namespace \
  --set tls.client.enabled=true --set tls.client.clientCertAuth=true \
  --set tls.peer.enabled=true --set tls.peer.clientCertAuth=true \
  --set tls.certManager.enabled=true \
  --set metrics.serviceMonitor.enabled=true
```

Import `deploy/grafana-dashboard.json` into Grafana and load `deploy/prometheus-alerts.yml` into Prometheus / Alertmanager for turn-key observability (QPS, p99/p999, WAL fsync latency, CURP 1-RTT hit rate, LeaseRead hit rate, Watch `unsynced` backlog, and TLS reload counts).

### 2. Zero-Code-Change WAN Acceleration (`kvox proxy`)

Run `kvox proxy` locally beside any unmodified `etcdctl`, Go `clientv3` service, or `kube-apiserver`:

```bash
./target/release/kvox proxy \
  --listen-addr 127.0.0.1:2379 \
  --endpoints 10.0.1.11:2379,10.0.2.12:2379,10.0.3.13:2379 \
  --metrics-addr 127.0.0.1:9099

# Any unmodified etcdctl / clientv3 write now runs over CURP 1-RTT automatically!
etcdctl --endpoints=127.0.0.1:2379 put app/key value
```

### 3. One-Command Local 3-Node Cluster + Prometheus (Docker Compose)

```bash
docker compose -f deploy/docker-compose.yml up -d --build

etcdctl --endpoints=127.0.0.1:2379,127.0.0.1:22379,127.0.0.1:32379 endpoint status --write-out=table
etcdctl --endpoints=127.0.0.1:2379 put hello kvox
etcdctl --endpoints=127.0.0.1:22379 get hello

# Prometheus + alert rules at http://127.0.0.1:9090 (or scrape http://127.0.0.1:9091/metrics)
```

Prebuilt release tarballs (`linux-x86_64`, `linux-aarch64`, `darwin-aarch64` + `SHA256SUMS.txt`) and multi-arch container images (`ghcr.io/spoonnotfound/kvox:0.6.0` & `ghcr.io/spoonnotfound/kvox:0.6.0-distroless`) are published automatically via `.github/workflows/release.yml` on `v*` tags.

### 4. Local Build & Full Verification Gates

```bash
make bootstrap   # Download etcd, etcdctl, benchmark, kubectl, kube-apiserver
make check       # rustfmt + clippy (-D warnings) + full workspace unit/property/DST tests
make sim         # 1,281-seed deterministic chaos simulation & linearizability checker (release)
make compat      # 24-section etcdctl v3 suite (KV/Txn/Watch/Lease, 5 MiB, NOSPACE, mTLS,
                 #   SIGHUP hot reload, migrate+Auth, slow Watch backpressure, kvox proxy, mTLS CN RBAC,
                 #   OOM immunity, statvfs disk guard, auto-compaction, native etcd YAML/env, kvoxutl mirror)
make chaos       # Real multi-process chaos lifecycle + 0-error SIGTERM rolling hot upgrade
make k8s         # Real Kubernetes kube-apiserver v1.37.0 E2E + head-to-head benchmark vs etcd
make proxy-wan   # 40ms WAN RTT unmodified Go benchmark & etcdctl (2-RTT vs kvox proxy 1-RTT)
make bench       # Full 3-node fair benchmark suite vs stock Go etcd v3.7.4 (Plaintext + WAN + mTLS)
make helm-lint   # Validate charts/kvox Helm chart syntax and template rendering
```

### 5. Native `etcd` Drop-In Config & Near-Zero-Downtime Go `etcd` Cutover (`kvoxutl mirror`)

```bash
# Drop-in boot using an existing etcd YAML config + ETCD_* environment overrides:
ETCD_AUTO_COMPACTION_MODE=periodic ETCD_AUTO_COMPACTION_RETENTION=1h \
  ./target/release/kvox --config-file /etc/etcd/etcd.conf.yml

# Live near-zero-downtime blue/green mirror from Go etcd -> kvox (Ctrl-C/SIGTERM runs --verify):
./target/release/kvoxutl mirror \
  --from-endpoints https://10.0.0.1:2379,https://10.0.0.2:2379,https://10.0.0.3:2379 \
  --to-endpoints   https://10.1.0.1:2379,https://10.1.0.2:2379,https://10.1.0.3:2379 \
  --cacert /etc/etcd/pki/ca.crt --cert /etc/etcd/pki/root.crt --key /etc/etcd/pki/root.key \
  --user root:rootpw --include-auth --verify
```

### 6. Enterprise Security: mTLS Cert CN Auto-RBAC & Auth Migration

```bash
# 1. Start 3-node kvox with --client-cert-auth and enable Auth/RBAC:
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 user add root --new-user-password=rootpw
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 role add root
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 user grant-role root root
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 role add app-rw
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 role grant-permission app-rw readwrite --prefix app/
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 user add alice --no-password
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 user grant-role alice app-rw
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 auth enable

# 2. Authenticate ONLY via client certificate CN=alice (NO --user flag!):
etcdctl --cacert=ca.crt --cert=alice.crt --key=alice.key --endpoints=https://127.0.0.1:2379 put app/config ok

# 3. Migrate KV + Leases + Auth/RBAC (Users/Roles/Permissions) from a live cluster:
./target/release/kvoxutl migrate \
  --from-endpoints https://10.0.0.1:2379,https://10.0.0.2:2379,https://10.0.0.3:2379 \
  --cacert /etc/etcd/pki/ca.crt --cert /etc/etcd/pki/root.crt --key /etc/etcd/pki/root.key \
  --user root:rootpw --include-auth --out migrated.ksdb
```

---

## Reproducing Multi-Machine Benchmarks on Linux

Single-host benchmarks share one NVMe controller across all 3 cluster nodes plus the load generator. To measure true production scaling on **3 dedicated Linux bare-metal/VM hosts + 1 dedicated load generator host** (ext4 or XFS on dedicated NVMe SSDs):

1. **System & Disk Preparation (on all 3 storage nodes)**:
   - Mount a dedicated NVMe filesystem with ext4 (`noatime`) or XFS; verify `fallocate` support and baseline `fdatasync` latency (`fio --name=fsync --rw=write --bs=4k --fdatasync=1 --size=64m`).
   - Raise file descriptor limits (`ulimit -n 65536`) and ensure NTP/chrony keeps clock drift bounded (`< 1%`) when using `--lease-read=true`.
   - Build release binaries natively on Linux (`cargo build --release --workspace`) so `kvox-storage` compiles with Linux `fallocate(2)` + `fdatasync(2)` + `posix_fadvise(POSIX_FADV_DONTNEED)`.
2. **Start 3-Node `kvox` vs 3-Node `etcd v3.7.4`** (one node per host, identical `--wal-sync-mode=full` and identical ECDSA P-256 mTLS certs).
3. **Run Identical Workloads from the 4th Load-Generator Host**:
   ```bash
   # Linearizable Range (c=128, 16 connections)
   ./target/release/kvox-bench --endpoints=https://10.0.0.11:2379 --cacert=ca.crt --cert=client.crt --key=client.key \
     --conns=16 --clients=128 --warmup-secs=5 --duration-secs=30 range --key-space=1000 --val-size=64

   # High-Concurrency Durable Put (c=256 / c=512)
   ./target/release/kvox-bench --endpoints=https://10.0.0.11:2379 --cacert=ca.crt --cert=client.crt --key=client.key \
     --conns=16 --clients=256 --warmup-secs=5 --duration-secs=30 put --key-space=1000 --val-size=64

   # 5,000 Prefix Watchers under sustained concurrent writes
   ./target/release/kvox-bench --endpoints=https://10.0.0.11:2379 --cacert=ca.crt --cert=client.crt --key=client.key \
     --conns=16 prefix-watch --watchers=5000 --streams=20 --puts=50000 --writers=256

   # Verify physical WAL fdatasync parity & latency histogram on Prometheus /metrics
   curl -s http://10.0.0.11:9091/metrics | grep -E "kvox_wal_fsync_|kvox_watch_unsynced"
   ```

---

## Workspace Architecture

| Crate | Responsibility |
|---|---|
| `crates/kvox-proto` | Wire-compatible `etcdserverpb` / `mvccpb` / `authpb` / `curppb` protobuf definitions compiled with zero-copy `bytes::Bytes` |
| `crates/kvox-storage` | Preallocated segmented WAL (`fallocate`+`fdatasync` on Linux / `F_PREALLOCATE`+`F_FULLFSYNC` on macOS, hardware CRC32C, 10-bucket atomic fsync histogram, `ClusterConfig` persistence, bit-rot refusal, `ENOSPC` rewind), async-flushed `POSIX_FADV_DONTNEED`/`F_NOCACHE` segmented `ColdLog`, `IoPacer`, and checksum-verified Full+Delta `SnapshotStore` |
| `crates/kvox-mvcc` | 64-shard Seqlock hot point-lookup index + hybrid cold/hot MVCC `BTreeMap` history (>4 KiB value & history chunk spilling, bounded `events_batch` replay), exact etcd `Txn` CAS, `Compact`, crash-atomic `Defragment`, `Alarm` (`NOSPACE`), `Lease`, and Raft-replicated Auth/RBAC state machine |
| `crates/kvox-consensus` | Sans-IO deterministic Pipelined Raft (PreVote, CheckQuorum, fast backtrack, InstallSnapshot, single-step §4.1 membership + Learner catch-up, `TimeoutNow` leadership transfer, clock-jump lease revocation), monotonic drift-guarded 0-RTT `LeaseRead` + Batched `ReadIndex`, CURP 1-RTT speculative pool, and compact binary wire codec |
| `crates/kvox-server` | `kvox` server (`mimalloc`, zero-alloc HTTP/2 + HPACK gRPC server monomorphized over plaintext & hot-reloadable pure-`rustls` TLS/mTLS + X.509 CN extractor, HTTP/1.1 & HTTP/2 `/health`/`/version`/`/metrics`, isolated Raft runtime, zero-drop `PrefixRadixTrie` + AVL `IntervalTree` `WatchHub`, `KSDB` streaming `Maintenance.Snapshot`), **`kvox proxy`** transparent CURP 1-RTT WAN accelerator, and **`kvoxutl`** (`snapshot status/restore` & `migrate --include-auth`) |
| `crates/kvox-client` | Rust gRPC client supporting standard etcd v3 RPCs and native CURP 1-RTT broadcast + slow-path `WaitSynced` |
| `crates/kvox-sim` | Deterministic discrete-event chaos simulator (**1,281 seeds**) + exact Wing & Gong linearizability checker |
| `crates/kvox-bench` | Unified pipelined HTTP/2 gRPC (plaintext + TLS/mTLS), `oom-stress`, `prefix-watch` (5k+ watchers), `watch-backpressure`, CURP WAN, >4 MiB `large-kv`, and live `chaos-verify` (incl. `--rolling-failover`) |

---

## Community & License

- **License**: [Apache License 2.0](LICENSE)
- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md)
- **Security**: See [SECURITY.md](SECURITY.md)
- **Changelog**: See [CHANGELOG.md](CHANGELOG.md)

> *etcd® and Kubernetes® are registered trademarks of The Linux Foundation. `kvox` is an independent open-source project and is not affiliated with or endorsed by The Linux Foundation or the Cloud Native Computing Foundation (CNCF).*
