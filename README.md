<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg" />
  <img alt="kvox — High-Performance Distributed MVCC Key-Value Store in Rust" src="docs/assets/banner-light.svg" width="100%" />
</picture>

<br />

**A high-performance, OOM-proof distributed MVCC key-value store in Rust — wire- and config-compatible with etcd v3.**

Engineered for Kubernetes control planes and critical coordination under strict non-volatile WAL durability, verified against `etcdctl v3.7.4`, `kube-apiserver v1.37.0`, and 1,281 deterministic chaos seeds.

<p>
  <a href="https://github.com/spoonnotfound/kvox/actions/workflows/ci.yml"><img src="https://github.com/spoonnotfound/kvox/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/spoonnotfound/kvox/releases"><img src="https://img.shields.io/github/v/release/spoonnotfound/kvox?sort=semver&label=release&color=f97316" alt="Latest Release" /></a>
  <a href="https://github.com/spoonnotfound/kvox/pkgs/container/kvox"><img src="https://img.shields.io/badge/ghcr.io-kvox-0284c7?logo=docker&logoColor=white" alt="Container Image" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-1.85%2B-ea580c?logo=rust&logoColor=white" alt="Rust 1.85+" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-3b82f6" alt="Apache-2.0 License" /></a>
  <a href="#correctness-and-reliability"><img src="https://img.shields.io/badge/unsafe__code-deny%20(isolated%20OS%20IO)-059669" alt="Workspace deny unsafe_code with isolated OS wrappers" /></a>
</p>

<p>
  <a href="#highlights">Highlights</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#compatibility-and-non-goals">Compatibility</a> ·
  <a href="#migration-from-go-etcd">Migration</a> ·
  <a href="#correctness-and-reliability">Verification</a>
</p>

</div>

---

| **949.9k QPS** | **29.0×** | **5.99×** | **-41% RSS** | **1,281 Seeds** |
| :---: | :---: | :---: | :---: | :---: |
| Linearizable `Range`<br>*(3-node `F_FULLFSYNC`)* | Full mTLS `Range`<br>*vs. Go `etcd v3.7.4`* | 5,000 Prefix Watchers<br>*(0 drop, 0 out-of-order)* | Real `kube-apiserver`<br>*(2.25× `CREATE` QPS)* | Chaos DST Verified<br>*(0 violations, 0 deadlocks)* |

---

## Highlights

- **Order-of-magnitude speed with strict durability parity** — Delivers up to **15.9×** faster plaintext reads, **29.0×** faster full-mTLS reads, and **5.2×–7.7×** faster Linux XFS durable writes than Go `etcd v3.7.4` under identical `F_FULLFSYNC`/`fdatasync` + CRC32C WAL guarantees.
- **Zero-config OOM and disk-full immunity** — Auto-detects Linux cgroup v2/v1 or host RAM (62% safe budget), spills values and cold 16 KiB `PagedIndex` SST blocks to disk, monitors `statvfs` free space with an emergency defrag reserve, and fails closed with self-healing `NOSPACE` instead of crashing via the OOM Killer.
- **Zero-drop Watch fan-out at Kubernetes scale** — `PrefixRadixTrie` + AVL `IntervalTree` (`O(|k| + log W + M)`) with single-pump `StreamMap` multiplexing and etcd-aligned `synced`/`unsynced` lossless replay sustains **5.99×** throughput across 5,000 prefix watchers with exact `compact_revision` cancellation.
- **Zero-error rolling hot upgrades and 1:1 `etcd` drop-in** — Automatic `SIGTERM` `MoveLeader` handoff, gRFC A9 two-phase HTTP/2 `GOAWAY` draining, Peer Wire v2 (`KVPX`) capability handshake, leader-driven auto-compaction, and native `etcd` CLI flags, `ETCD_*` env vars, and `--config-file` YAML.
- **Zero-code-change WAN acceleration (`kvox proxy`)** — A local etcd v3 gRPC sidecar converts unmodified `etcdctl`, Go `clientv3`, and `kube-apiserver` writes into parallel CURP 1-RTT commits (**2.11× QPS**, **-52.6% latency** at 40 ms RTT) with automatic leader failover.
- **Pure-Rust mTLS, hot cert reload, and CN auto-RBAC** — Built on `rustls` + `ring` (zero OpenSSL) with atomic `SIGHUP`/SHA-256 certificate and CA bundle rotation plus pure-Rust ASN.1 X.509 `CommonName` automatic RBAC mapping.

---

## Benchmarks

> [!IMPORTANT]
> **Strict Durability & Security Parity (Anti-Cheating Audit)**  
> Every headline comparison below runs a real **3-node cluster** with `--wal-sync-mode=full` — executing the exact same physical non-volatile barriers as stock Go `etcd v3.7.4` (`fcntl(fd, F_FULLFSYNC)` + `F_PREALLOCATE` on macOS; `fallocate` + `fdatasync` + `posix_fadvise` on Linux; hardware CRC32C on every WAL frame). Full mTLS benchmarks use identical ECDSA P-256 certificates with both client and peer mutual TLS enabled, and all default OOM, disk, clock, and Watch protections remain active.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/bench-overview-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/bench-overview-light.svg" />
    <img alt="kvox Empirical Performance Overview vs Stock Go etcd v3.7.4" src="docs/assets/bench-overview-light.svg" width="100%" />
  </picture>
</p>

### Unified Cross-Scenario Summary

| Workload | Environment & Durability | Baseline | **`kvox`** | Improvement |
|---|---|---:|---:|---:|
| **Linearizable `Range`** (`kvox-bench`, c=128) | 3-Node macOS · `F_FULLFSYNC` · Plaintext / **mTLS** | `etcd`: 59,916 / 28,414 QPS | **949,864 / 824,981–831,333 QPS**<br>*(p99 0.32 / 0.33 ms)* | **15.9× / 29.0×+ QPS**<br>*(19.8× / 35× lower p99)* |
| **Official Go `benchmark` `Range`** (c=128) | 3-Node macOS · `F_FULLFSYNC` · Plaintext / **mTLS** | `etcd`: 36,310 / 17,381 QPS | **152,421 / 131,032–140,028 QPS**<br>*(p99 3.7 / 5.2 ms)* | **4.20× / 7.54×+ QPS**<br>*(6.0× lower mTLS p99)* |
| **Linearizable `Range`** (`kvox-bench`, c=128) | 3-Node Linux 6.6 XFS · `fdatasync` · Plaintext / **mTLS** | `etcd`: 36,481 / 16,668 QPS | **592,770 / 485,621 QPS**<br>*(p99 0.41 / 0.52 ms)* | **16.25× / 29.14× QPS**<br>*(28× lower mTLS p99)* |
| **High-Concurrency `Put`** (c=256 / c=512) | 3-Node Linux 6.6 XFS · `fdatasync` · Plaintext | `etcd`: 19,506 / 24,703 QPS | **100,663 / 129,487 QPS**<br>*(p99 4.99 / 9.28 ms)* | **5.16× / 5.24× QPS**<br>*(5.1× / 3.8× lower p99)* |
| **High-Concurrency `Put`** (c=256) | 3-Node Linux 6.6 XFS · `fdatasync` · **Full mTLS** | `etcd`: 11,517 QPS *(p99 39.7 ms)* | **88,657 QPS** *(p99 5.27 ms)* | **7.70× QPS**<br>*(7.5× lower p99)* |
| **High-Concurrency `Put`** (c=256) | 3-Node macOS · `F_FULLFSYNC` · Plaintext / **mTLS** | `etcd`: 7,710 / 6,964 QPS | **20,828–26,023 / 21,053–24,987 QPS**<br>*(p99 23–28 ms)* | **2.70×–3.59× QPS**<br>*(3.2× lower mTLS p99)* |
| **Mixed 80% `Range` / 20% `Put`** (c=128) | 3-Node macOS · `F_FULLFSYNC` · Plaintext / **mTLS** | `etcd`: 4,663 / 4,183 QPS | **40,612–43,927 / 41,683 QPS**<br>*(p50 0.15 ms)* | **8.71×–9.97× QPS**<br>*(173×–192× lower p50)* |
| **Compact + Watch Fan-Out** (200×150) | 3-Node macOS · `F_FULLFSYNC` | `etcd`: 7,294 ev/s *(p99 60.2 ms)* | **32,882 ev/s** *(p99 10.98 ms)* | **4.51× throughput**<br>*(5.5× lower p99)* |
| **5,000 Prefix Watchers** (256 writers) | 3-Node macOS · High-IOPS `fsync` / `F_FULLFSYNC` | `O(W)` scan: 21,554 / 15,113 QPS | **129,040 / 18,541 QPS**<br>*(0 drop, 0 out-of-order)* | **5.99× / +22.7% QPS**<br>*(3.78× lower p99)* |
| **Real `kube-apiserver v1.37.0`** | 3-Node macOS · `F_FULLFSYNC` · `GET` / `CREATE` / `LIST` | `etcd`: 4,577 / 753 / 2,399 QPS | **8,365 / 1,698 / 3,501 QPS**<br>*(116.4 vs 196.3 MB RSS)* | **1.83× / 2.25× / 1.46×**<br>*(**-41% RSS**)* |
| **40 ms WAN RTT `Put`** (Go `benchmark`, c=8) | 3-Node macOS · `F_FULLFSYNC` · Unmodified client | 2-RTT Raft: 71.8 QPS *(110.7 ms)* | **`kvox proxy` CURP 1-RTT: 151.3 QPS**<br>*(52.5 ms avg · 99.75% fast)* | **2.11× QPS**<br>*(**-52.6% avg latency**)* |
| **3-Node Idle RSS** (Plaintext / Full mTLS) | 3-Node macOS | `etcd`: 90.4 / 97.1 MB | **28.0 / 32.2 MB** | **3.2× / 3.0× lower RAM** |

Full raw percentile tables (`p50`/`p95`/`p99`/`p999`), Linux `strace` syscall traces, and WAL fsync counts are documented in [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md).

<details>
<summary><strong>Reproducing Multi-Machine Benchmarks on Linux</strong></summary>

Single-host benchmarks share one NVMe controller across all 3 nodes plus the load generator. To measure production scaling on **3 dedicated Linux hosts + 1 dedicated load-generator host** (ext4 with `noatime` or XFS on dedicated NVMe SSDs):

1. **Prepare storage nodes (all 3 hosts)**:
   - Verify `fallocate` support and baseline `fdatasync` latency:
     ```bash
     fio --name=fsync --rw=write --bs=4k --fdatasync=1 --size=64m
     ```
   - Raise file descriptor limits (`ulimit -n 65536`) and keep NTP/chrony clock drift bounded (`< 1%`) when using `--lease-read=true`.
   - Build natively on Linux (`cargo build --release --workspace`) so `kvox-storage` compiles with Linux `fallocate(2)` + `fdatasync(2)` + `posix_fadvise(POSIX_FADV_DONTNEED)`.

2. **Start 3-node `kvox` vs. 3-node `etcd v3.7.4`** (one node per host, identical `--wal-sync-mode=full` and identical ECDSA P-256 mTLS certificates).

3. **Run identical workloads from the 4th load-generator host**:
   ```bash
   # Linearizable Range (c=128, 16 connections)
   ./target/release/kvox-bench --endpoints=https://10.0.0.11:2379 \
     --cacert=ca.crt --cert=client.crt --key=client.key \
     --conns=16 --clients=128 --warmup-secs=5 --duration-secs=30 \
     range --key-space=1000 --val-size=64

   # High-Concurrency Durable Put (c=256 / c=512)
   ./target/release/kvox-bench --endpoints=https://10.0.0.11:2379 \
     --cacert=ca.crt --cert=client.crt --key=client.key \
     --conns=16 --clients=256 --warmup-secs=5 --duration-secs=30 \
     put --key-space=1000 --val-size=64

   # 5,000 Prefix Watchers under sustained concurrent writes
   ./target/release/kvox-bench --endpoints=https://10.0.0.11:2379 \
     --cacert=ca.crt --cert=client.crt --key=client.key \
     --conns=16 prefix-watch --watchers=5000 --streams=20 --puts=50000 --writers=256

   # Inspect physical WAL fdatasync parity & latency histogram via Prometheus /metrics
   curl -s http://10.0.0.11:9091/metrics | grep -E "kvox_wal_fsync_|kvox_watch_unsynced"
   ```

</details>

---

## Quickstart

### Install or Build `kvox`

- **Container images** (multi-arch `linux/amd64`, `linux/arm64`): `ghcr.io/spoonnotfound/kvox:latest` (Debian slim) or `ghcr.io/spoonnotfound/kvox:distroless`
- **Prebuilt binaries**: Download `kvox` and `kvoxutl` tarballs (`linux-x86_64`, `linux-aarch64`, `darwin-aarch64` + `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/spoonnotfound/kvox/releases)
- **Build from source** (requires Rust `1.85+` and `protoc`):
  ```bash
  cargo build --release --workspace
  # Binaries: ./target/release/kvox, ./target/release/kvoxutl, ./target/release/kvox-bench
  ```

### Local 3-Node Cluster in 30 Seconds (Docker Compose)

Spin up a 3-node `kvox` cluster alongside Prometheus and interact with it using standard, unmodified `etcdctl`:

```bash
docker compose -f deploy/docker-compose.yml up -d --build

etcdctl --endpoints=127.0.0.1:2379,127.0.0.1:22379,127.0.0.1:32379 endpoint status --write-out=table
etcdctl --endpoints=127.0.0.1:2379 put hello kvox
etcdctl --endpoints=127.0.0.1:22379 get hello

# Prometheus + alert rules at http://127.0.0.1:9090 (raw metrics at http://127.0.0.1:9091/metrics)
```

### Migration from Go etcd

`kvox` accepts native `etcd` CLI flags, `ETCD_*` environment variables, and `--config-file` YAML directly (`CLI > env > YAML > defaults`), and ships `kvoxutl mirror` for near-zero-downtime blue/green cutover from live Go `etcd` clusters:

```bash
# Drop-in boot with an existing etcd YAML config + ETCD_* overrides
ETCD_AUTO_COMPACTION_MODE=periodic ETCD_AUTO_COMPACTION_RETENTION=1h \
  kvox --config-file /etc/etcd/etcd.conf.yml

# Live blue/green mirror (consistent initial sync + live Watch at lag_revisions=0; Ctrl-C/SIGTERM triggers --verify)
kvoxutl mirror \
  --from-endpoints https://10.0.0.1:2379,https://10.0.0.2:2379,https://10.0.0.3:2379 \
  --to-endpoints   https://10.1.0.1:2379,https://10.1.0.2:2379,https://10.1.0.3:2379 \
  --cacert /etc/etcd/pki/ca.crt --cert /etc/etcd/pki/root.crt --key /etc/etcd/pki/root.key \
  --user root:rootpw --include-auth --verify
```

> [!TIP]
> For offline disaster recovery or air-gapped cutovers, use `kvoxutl migrate --include-auth --out migrated.ksdb` and `kvoxutl snapshot status/restore`.

### Production Kubernetes Deployment (Helm & Observability)

Deploy a 3-replica `StatefulSet` with Headless + Client Services, `PodDisruptionBudget`, `/livez` & `/readyz` probes, and optional `cert-manager` mTLS + Prometheus `ServiceMonitor`:

```bash
# Standard 3-node StatefulSet
helm install kvox ./charts/kvox --namespace kvox-system --create-namespace

# Full client & peer mTLS (cert-manager) + Prometheus ServiceMonitor
helm install kvox ./charts/kvox --namespace kvox-system --create-namespace \
  --set tls.client.enabled=true --set tls.client.clientCertAuth=true \
  --set tls.peer.enabled=true --set tls.peer.clientCertAuth=true \
  --set tls.certManager.enabled=true \
  --set metrics.serviceMonitor.enabled=true
```

Import [deploy/grafana-dashboard.json](deploy/grafana-dashboard.json) (18 panels) into Grafana and load [deploy/prometheus-alerts.yml](deploy/prometheus-alerts.yml) (9 production alert rules) into Prometheus / Alertmanager.

### Zero-Code-Change WAN Acceleration (`kvox proxy`)

Run `kvox proxy` locally beside unmodified `etcdctl`, Go `clientv3`, or `kube-apiserver` clients to cut cross-AZ / cross-region write latency in half via parallel CURP 1-RTT commits:

```bash
kvox proxy \
  --listen-addr 127.0.0.1:2379 \
  --endpoints 10.0.1.11:2379,10.0.2.12:2379,10.0.3.13:2379 \
  --metrics-addr 127.0.0.1:9099

# Unmodified clients automatically get CURP 1-RTT writes and transparent leader failover
etcdctl --endpoints=127.0.0.1:2379 put app/key value
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/curp-rtt-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/curp-rtt-light.svg" />
    <img alt="WAN Write Path: Standard 2-RTT Raft vs kvox proxy CURP 1-RTT" src="docs/assets/curp-rtt-light.svg" width="100%" />
  </picture>
</p>

<details>
<summary><strong>Enterprise Security: mTLS Certificate CN Auto-RBAC & Offline Auth Migration</strong></summary>

When `--client-cert-auth` and Auth/RBAC are both enabled, `kvox` extracts the X.509 Subject `CommonName (CN)` on mTLS accept (via a zero-unsafe pure-Rust ASN.1 DER parser) and automatically enforces per-user RBAC across both leader and followers:

```bash
# 1. Bootstrap root and a passwordless mTLS CN user on a --client-cert-auth cluster
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 user add root --new-user-password=rootpw
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 role add root
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 user grant-role root root
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 role add app-rw
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 role grant-permission app-rw readwrite --prefix app/
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 user add alice --no-password
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 user grant-role alice app-rw
etcdctl --cacert=ca.crt --cert=root.crt --key=root.key --endpoints=https://127.0.0.1:2379 auth enable

# 2. Authenticate strictly via client certificate CN=alice (no --user flag)
etcdctl --cacert=ca.crt --cert=alice.crt --key=alice.key --endpoints=https://127.0.0.1:2379 put app/config ok

# 3. Export KV + Leases + Auth/RBAC offline into a SHA-256-verified KSDB snapshot
kvoxutl migrate \
  --from-endpoints https://10.0.0.1:2379,https://10.0.0.2:2379,https://10.0.0.3:2379 \
  --cacert /etc/etcd/pki/ca.crt --cert /etc/etcd/pki/root.crt --key /etc/etcd/pki/root.key \
  --user root:rootpw --include-auth --out migrated.ksdb
```

</details>

---

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg" />
    <img alt="kvox 4-Layer System Architecture" src="docs/assets/architecture-light.svg" width="100%" />
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/oom-tiers-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/oom-tiers-light.svg" />
    <img alt="kvox Zero-Config OOM Immunity Watermark Ladder" src="docs/assets/oom-tiers-light.svg" width="100%" />
  </picture>
</p>

### Under the Hood

- **Zero-Alloc Wire Engine (`h2grpc.rs`)** — A connection-owned HTTP/2 + HPACK gRPC server monomorphized over plaintext TCP and `rustls` TLS/mTLS feeds coalesced 256 KiB buffers directly into hardware AES-GCM while carrying ref-counted `bytes::Bytes` end-to-end, keeping full-mTLS read overhead to ~13% at 825k+ QPS.
- **Pipelined Raft & Adaptive 0-RTT `LeaseRead`** — A dedicated 2-thread Sans-IO Raft runtime overlaps group-commit WAL flushes with binary TCP replication; monotonic-clock `LeaseRead` continuously checks wall jumps, peer clock-rate drift (>5%), and sustained quorum RTT spikes, degrading transparently to Batched `ReadIndex` when clocks destabilize.
- **Hybrid Tiered MVCC & `PagedIndex`** — A bounded 64-shard Seqlock cache serves hot point reads lock-free while cold values and sorted 16 KiB SST blocks spill automatically to `ColdLog` (`POSIX_FADV_DONTNEED` / `F_NOCACHE`), paired with `mimalloc` 50 ms page purging, 64 MiB `RaftLog` WAL `pread` eviction, and `O(64 KiB)` streaming snapshots.
- **Zero-Drop `WatchHub`** — Combines 64-shard exact maps, a cache-local `PrefixRadixTrie` (`O(|k| + M)`), an AVL `IntervalTree` (`O(log W + M)`), and a single `StreamMap` pump per HTTP/2 stream; slow consumers demote atomically to `unsynced` and recover losslessly from `MvccStore`/`ColdLog` without stalling writers.

See [DECISION_LOG.md](DECISION_LOG.md) for trade-off analyses, lease safety proofs, and post-mortem fixes from deterministic simulation.

---

## Compatibility and Non-Goals

### `kvox` vs. Stock Go `etcd v3`

| Capability | Stock Go `etcd v3.7.4` | **`kvox`** |
|---|---|---|
| **Wire Protocol (KV, Watch, Lease, Txn, Maintenance, Cluster, Auth)** | etcd v3 gRPC | **100% wire-compatible** (verified with `etcdctl v3.7.4` & `kube-apiserver v1.37.0`) |
| **Configuration Drop-In** | CLI flags, `ETCD_*` env, YAML | **1:1 compatible** (`--config-file`, `ETCD_*`, native etcd CLI aliases, auto-compaction) |
| **WAL Crash Durability** | `F_FULLFSYNC` (macOS) / `fdatasync` (Linux) | **Identical default parity** (`--wal-sync-mode=full`) + hardware CRC32C bit-rot refusal |
| **Memory & OOM Protection** | `mmap` `bbolt`; prone to RSS spikes / OOM under large live sets | **Zero-config OOM immunity**: cgroup/host RAM budget, `PagedIndex` 16 KiB SST spill, fail-closed `NOSPACE` + `statvfs` disk guard |
| **High-Scale Watch Semantics** | `synced`/`unsynced` lossless replay | **Zero-drop `synced`/`unsynced`** + `PrefixRadixTrie`/`IntervalTree` (**5.99×** at 5,000 prefix watchers) |
| **TLS / mTLS & Cert CN RBAC** | Go `crypto/tls` (-52% mTLS read drop) | **Pure `rustls` + `ring`** (zero OpenSSL, ~13% mTLS overhead, `SIGHUP`/SHA-256 hot reload, CN auto-RBAC) |
| **Rolling Upgrades** | Manual leader step-down recommended | **Zero-error `SIGTERM` hot upgrade**: auto `MoveLeader` + gRFC A9 2-phase `GOAWAY` + Peer Wire v2 |
| **WAN Write Latency** | 2-RTT Raft | **1-RTT CURP** via transparent `kvox proxy` (**2.11× QPS**, **-52.6% latency**) |
| **Offline Snapshot Format** | `bbolt` pages | Streaming `KSDB` v1 + SHA-256 (wire-compatible with `etcdctl snapshot save`; migrate via `kvoxutl mirror`/`migrate`) |
| **etcd v2 HTTP/JSON & gRPC-Gateway REST** | Legacy / optional | **Out of scope** (etcd v3 gRPC + HTTP `/health`, `/livez`, `/readyz`, `/version`, `/metrics`) |

### Ideal Fit

- **Large Kubernetes control planes, service discovery, and metadata coordination** where linearizable QPS, predictable `p99`/`p999` without GC pauses, thousands of active prefix watchers, and bounded RSS matter.
- **Cross-AZ / geo-distributed metadata clusters** accelerating unmodified etcd v3 clients via `kvox proxy` CURP 1-RTT.
- **mTLS-everywhere production environments** requiring zero-OpenSSL cryptography, hot certificate/CA rotation, and X.509 CN RBAC.

### Explicit Non-Goals

- **Coordination-class store, not a petabyte analytics LSM** — `PagedIndex` eliminates the "all live keys in RAM = OOM" ceiling by spilling values and cold 16 KiB SST blocks to disk and failing closed cleanly at 85% RAM, but `kvox` remains engineered for strongly consistent etcd-class metadata rather than multi-terabyte/petabyte analytical workloads.
- **Offline snapshot binary format (`KSDB` vs. `bbolt`)** — `kvox` snapshots are 100% wire-compatible with `etcdctl snapshot save`, not `bbolt` database files. Migrate live Go `etcd` clusters with `kvoxutl mirror --include-auth --verify` or offline with `kvoxutl migrate`.
- **Excluded legacy and peripheral APIs** — Legacy etcd v2 HTTP/JSON API, gRPC-gateway REST transcoding, joint-consensus multi-member atomic swaps, and external OIDC/JWT providers are intentionally excluded.
- **`kvox proxy` mTLS termination boundary** — Because `kvox proxy` terminates client TLS to fan out CURP requests, clients authenticating purely via mTLS CN (without a Bearer token) should connect directly to `kvox` nodes or pass a Bearer token through the proxy.

---

## Correctness and Reliability

> [!NOTE]
> **Memory Safety Boundary**  
> The entire workspace enforces `#![deny(unsafe_code)]` via `[workspace.lints.rust]`. `unsafe` is strictly confined to audited, safety-commented OS syscall and allocator wrappers in [`crates/kvox-storage/src/fsync.rs`](crates/kvox-storage/src/fsync.rs) (`F_FULLFSYNC`, `fallocate`, `fdatasync`, `posix_fadvise`) and [`crates/kvox-storage/src/sys.rs`](crates/kvox-storage/src/sys.rs) (`statvfs`, `getrlimit`, `proc_pid_rusage`, `mimalloc` purge/trim). TLS, cryptography, and ASN.1 X.509 parsing are 100% safe Rust (`rustls` + `ring`, zero OpenSSL).

| Verification Gate | Command | Scope & Verified Result |
|---|---|---|
| **Deterministic Chaos DST** | `make sim` | **1,281 / 1,281 seeds** pass in ~2.1s with Wing & Gong linearizability checking: **0 violations, 0 deadlocks, 0 split-brain** — including network partitions, torn WAL tails, mid-`ConfChange` crashes, `ENOSPC`, silent bit-rot refusal, **294** automatic `LeaseRead → ReadIndex` drift degradations (`3,108` fallbacks), and **1,694** byte-threshold `PagedIndex` snapshots. |
| **Live Multi-Process Chaos & Rolling Upgrade** | `make chaos` | Real 3-node process kills, online member replacement, and Follower 1 → Follower 2 → Leader `SIGTERM` rolling restart under continuous load: **2,613 linearizable ops, 0 client errors, 0 linearizability violations**, identical `HashKV` across all nodes. |
| **24-Section `etcdctl v3.7.4` & Destructive Stress** | `make compat` | Full KV/Txn/Watch/Lease semantics, >4 MiB payloads, slow Watch backpressure, mTLS + `SIGHUP` hot reload, cert CN RBAC, constrained-memory OOM immunity (112 MiB & 40 MiB budgets → **0 crashes**, peak RSS 184 / 83 MiB, 100% self-healed), real `statvfs` disk-full recovery without resize, auto-compaction, native `etcd` YAML/`ETCD_*` boot, and live Go `etcd` → `kvoxutl mirror --include-auth --verify` (100% byte-exact SHA-256). |
| **Real Kubernetes `kube-apiserver v1.37.0` E2E** | `make k8s` | Full unmodified API server verification + head-to-head quorum `GET`/`CREATE`/`LIST` benchmark against 3-node Go `etcd v3.7.4`. |
| **WAN 40 ms RTT Proxy Verification** | `make proxy-wan` | Unmodified official Go `benchmark` and `etcdctl` verifying CURP 1-RTT speedup (**2.11× QPS**, **-52.6% avg latency**) and 100% read-your-writes linearizability. |

<details>
<summary><strong>Local Build & Full Verification Commands (Makefile)</strong></summary>

| Target | Purpose |
|---|---|
| `make bootstrap` | Download external verification binaries (`etcd`, `etcdctl`, `benchmark`, `kubectl`, `kube-apiserver`) into `.tools/` |
| `make check` | `cargo fmt --check` + strict `cargo clippy -- -D warnings` + full workspace unit/property tests |
| `make sim` | Run all 1,281 deterministic chaos simulation seeds + Wing & Gong linearizability checker (`--release`) |
| `make compat` | Run the 24-section real `etcdctl v3.7.4` compatibility, security, OOM/disk self-healing, and live mirror suite |
| `make chaos` | Run real multi-process chaos lifecycle + zero-error `SIGTERM` rolling hot-upgrade linearizability verification |
| `make k8s` | Run real Kubernetes `kube-apiserver v1.37.0` E2E verification and head-to-head benchmark vs. Go `etcd` |
| `make proxy-wan` | Run 40 ms WAN RTT benchmark comparing 2-RTT Raft vs. `kvox proxy` CURP 1-RTT with unmodified Go clients |
| `make bench` | Run full 3-node fair benchmark suite vs. stock Go `etcd v3.7.4` (Plaintext, WAN, and Full mTLS) |
| `make helm-lint` | Lint `charts/kvox` and validate rendered Kubernetes manifests |

</details>

---

## Workspace Layout

| Crate | Responsibility |
|---|---|
| [`crates/kvox-proto`](crates/kvox-proto) | Zero-copy `bytes::Bytes` protobuf definitions for `etcdserverpb`, `mvccpb`, `authpb`, and `curppb` |
| [`crates/kvox-storage`](crates/kvox-storage) | Preallocated CRC32C group-commit WAL, async `ColdLog`, `IoPacer`, streaming `SnapshotStore`, and audited OS/allocator wrappers |
| [`crates/kvox-mvcc`](crates/kvox-mvcc) | 64-shard hot point cache, hybrid `BTreeMap` + 16 KiB `PagedIndex` SST store, `Txn` CAS, `Compact`, `Defragment`, `Lease`, `Alarm`, and Auth/RBAC |
| [`crates/kvox-consensus`](crates/kvox-consensus) | Sans-IO pipelined Raft (§4.1 membership, `MoveLeader`), drift-guarded 0-RTT `LeaseRead` + `ReadIndex`, CURP 1-RTT pool, and Peer Wire v2 codec |
| [`crates/kvox-server`](crates/kvox-server) | `kvox` server (`h2grpc`, pure-`rustls` mTLS + CN extractor, zero-drop `WatchHub`), `kvox proxy` WAN accelerator, and `kvoxutl` (`mirror`, `migrate`, `snapshot`) |
| [`crates/kvox-client`](crates/kvox-client) | Rust gRPC client supporting standard etcd v3 RPCs and native CURP 1-RTT broadcast with `WaitSynced` fallback |
| [`crates/kvox-sim`](crates/kvox-sim) | 1,281-seed deterministic discrete-event chaos simulator and exact Wing & Gong linearizability checker |
| [`crates/kvox-bench`](crates/kvox-bench) | Unified pipelined HTTP/2 benchmark and stress harness (plaintext/mTLS, `oom-stress`, `prefix-watch`, `watch-backpressure`, `chaos-verify`) |

---

## Community and License

- **License**: [Apache License 2.0](LICENSE)
- **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **Engineering Docs**: [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) · [DECISION_LOG.md](DECISION_LOG.md)

> *etcd® and Kubernetes® are registered trademarks of The Linux Foundation. `kvox` is an independent open-source project and is not affiliated with or endorsed by The Linux Foundation or the Cloud Native Computing Foundation (CNCF).*
