<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg" />
  <img alt="kvox — High-Performance Distributed MVCC Key-Value Store in Rust" src="docs/assets/banner-light.svg" width="100%" />
</picture>

<br />

**A high-performance, OOM-proof distributed MVCC key-value store in Rust — wire- and config-compatible with etcd v3.**

Engineered for Kubernetes control planes and critical coordination under strict non-volatile WAL durability, verified against `etcdctl v3.7.4`, `kube-apiserver v1.37.0`, and **1,676 deterministic chaos seeds**.

<p>
  <a href="https://github.com/kilnlab/kvox/actions/workflows/ci.yml"><img src="https://github.com/kilnlab/kvox/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/kilnlab/kvox/releases"><img src="https://img.shields.io/github/v/release/kilnlab/kvox?sort=semver&label=release&color=f97316" alt="Latest Release" /></a>
  <a href="https://github.com/kilnlab/kvox/pkgs/container/kvox"><img src="https://img.shields.io/badge/ghcr.io-kvox-0284c7?logo=docker&logoColor=white" alt="Container Image" /></a>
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

| **312.9k / 483.2k QPS** | **11.0×** | **3.82×** | **2.36×** | **1,676 Seeds** |
| :---: | :---: | :---: | :---: | :---: |
| Linearizable `Range`<br>*(Safe `ReadIndex` / Opt-in `LeaseRead`)* | Full mTLS `Range`<br>*vs. Go `etcd v3.7.4` (`F_FULLFSYNC`)* | Durable `Put c=512`<br>*(50.2k QPS, 3.0× lower p99)* | Real `kube-apiserver`<br>*`CREATE` QPS (3.0× lower p99)* | Chaos DST Verified<br>*(0 violations, 0 deadlocks)* |

---

## Highlights

- **Production-hardened speed with strict durability & protocol parity** — Powered by an RFC 7540/7541-compliant zero-spawn `h2 0.4` + `hyper 1.x` + `tonic 0.12` engine with strict Raft §6.4 Batched `ReadIndex` enabled by default (`--lease-read=false`): delivers **5.60×–11.0×** faster linearizable `Range` (**312.9k** plain / **275.6k** Full-mTLS; **483k–525k** plain / **458.5k** Full-mTLS with opt-in `--lease-read=true`), **3.55×–3.82×** faster durable `Put` (**27.4k** `c=256` / **50.2k** `c=512`), **11.7×–13.3×** faster Mixed 80R/20W, **4.10×** faster Watch fan-out, and **2.78×** lower idle RSS than stock Go `etcd v3.7.4` under identical `F_FULLFSYNC` + CRC32C WAL guarantees.
- **Zero-config OOM and disk-full immunity** — Auto-detects Linux cgroup v2/v1 or host RAM (62% safe budget), enforces streaming per-frame `InFlightByteLimiter` (`ByteLimitedIncomingBody`), spills values and cold 16 KiB `PagedIndex` SST blocks to disk, monitors `statvfs` free space with an incompressible emergency defrag reserve, and fails closed with self-healing `NOSPACE` instead of crashing via the OOM Killer.
- **Zero-drop Watch fan-out & Kubernetes control-plane parity** — `PrefixRadixTrie` + AVL `IntervalTree` (`O(|k| + log W + M)`) with etcd-aligned `synced`/`unsynced` lossless replay, `WithRequireLeader` (`hasleader: true`) partition cancellation, `grpc.health.v1.Health`, `v3lockpb.Lock`, `v3electionpb.Election`, `LeaseCheckpoint`, `--strict-reconfig-check`, and standard `etcd_*` / `grpc_server_*` Prometheus metrics.
- **Zero-error rolling hot upgrades and 1:1 `etcd` drop-in** — Automatic `SIGTERM` `MoveLeader` handoff, HTTP/2 `GOAWAY` draining, Peer Wire v2 (`KVPX`) capability handshake, leader-driven auto-compaction, DNS-preserving Peer/Client discovery with dynamic Pod IP re-resolution, fail-closed standard YAML (`serde_norway`), `ETCD_*` env vars, multi-URL `--listen-*-urls`, and distroless-compatible Helm Chart.
- **Opt-in WAN acceleration (`--enable-curp` & `kvox proxy`)** — Explicit opt-in CURP 1-RTT fast path with strict superquorum recovery (`>= floor(f/2) + 1`) and `WaitSynced` fallback (**2.13× QPS**, **-52.8% avg latency** at 40 ms WAN RTT).
- **Pure-Rust mTLS, DNS SAN verification, hot cert reload, and full RBAC** — Built on `rustls` + `ring` (zero OpenSSL) with separate Client/Peer CAs, DNS SAN (`ServerName::DnsName`) verification, non-blocking zero-TOCTOU `SIGHUP`/SHA-256 hot rotation, constant-time `spawn_blocking` PBKDF2 authentication, X.509 `CommonName` RBAC, and fail-closed RBAC coverage across KV/Watch/Lease/Maintenance/CURP.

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

### Unified Cross-Scenario Summary (Production-Hardened Defaults)

> [!NOTE]
> **Safe Defaults First**: All default headline rows below use RFC-compliant `hyper`/`h2`/`tonic`, `--wal-sync-mode=full` (`F_FULLFSYNC`), and safe-default `--lease-read=false` (strict Raft §6.4 Batched `ReadIndex` with zero clock assumptions). Opt-in `--lease-read=true` (requires bounded NTP/chrony drift `< 5%` and no unbounded VM pauses) and opt-in `--enable-curp` are clearly labeled.

| Workload | Environment & Durability | Baseline (`etcd v3.7.4`) | **`kvox` (Hardened R15)** | Improvement |
|---|---|---:|---:|---:|
| **Linearizable `Range`** (`kvox-bench`, c=128) | 3-Node macOS · `F_FULLFSYNC` · Safe `ReadIndex` (Plain / **mTLS**) | 55,900 / 25,034 QPS<br>*(p99 6.86 / 13.4 ms)* | **312,878 / 275,555 QPS**<br>*(p99 1.27 / 1.46 ms)* | **5.60× / 11.01× QPS**<br>*(5.4×–9.2× lower p99)* |
| **Linearizable `Range`** (`kvox-bench`, c=128) | 3-Node macOS · `F_FULLFSYNC` · Opt-in `--lease-read=true` (Plain / **mTLS**) | 55,900 / 25,034 QPS<br>*(p99 6.86 / 13.4 ms)* | **483,167 / 458,459 QPS**<br>*(3s peak 525.0k · p99 0.99 / 0.92 ms)* | **8.64× / 18.31× QPS**<br>*(6.9×–14.6× lower p99)* |
| **Official Go `benchmark` `Range`** (c=128) | 3-Node macOS · `F_FULLFSYNC` · Safe `ReadIndex` (Plain / **mTLS**) | 40,276 / 16,699 QPS<br>*(p99 14.0 / 29.0 ms)* | **74,529 / 79,498 QPS**<br>*(opt-in LeaseRead: 109.5k / 91.7k)* | **1.85× / 4.76× QPS**<br>*(2.7× lower mTLS p999)* |
| **High-Concurrency `Put`** (`kvox-bench`, c=256 / c=512) | 3-Node macOS · `F_FULLFSYNC` · Plaintext | 7,412 / 13,146 QPS<br>*(p99 72.9 / 74.9 ms)* | **27,397 / 50,228 QPS**<br>*(avg 9.36 / 10.2 ms · p99 22.3 / 24.6 ms)* | **3.70× / 3.82× QPS**<br>*(3.0×–3.3× lower p99)* |
| **High-Concurrency `Put`** (`kvox-bench`, c=256) | 3-Node macOS · `F_FULLFSYNC` · Full **mTLS** | 7,200 QPS *(p999 87.4 ms)* | **25,529 QPS** *(p99 20.9 ms · p999 28.2 ms)* | **3.55× QPS** *(3.1× lower p999)* |
| **Official Go `benchmark` `Put`** (c=256) | 3-Node macOS · `F_FULLFSYNC` · Plaintext / **mTLS** | 7,301 / 6,926 QPS<br>*(p99 68.0 / 88.3 ms)* | **20,391 / 18,159 QPS**<br>*(p99 24.5 / 38.2 ms)* | **2.79× / 2.62× QPS**<br>*(2.3×–2.8× lower p99)* |
| **Mixed 80% `Range` / 20% `Put`** (c=128) | 3-Node macOS · `F_FULLFSYNC` · Plaintext / **mTLS** | 4,303 / 4,528 QPS<br>*(p99 66.2 / 63.4 ms)* | **50,427 / 60,179 QPS**<br>*(p50 0.31 ms · p99 19.6 / 17.0 ms)* | **11.72× / 13.29× QPS**<br>*(3.4×–3.7× lower p99)* |
| **`Txn` CAS** (c=128) | 3-Node macOS · `F_FULLFSYNC` | 3,887 QPS *(p99 67.2 ms)* | **14,037 QPS** *(avg 9.14 ms · p99 20.9 ms)* | **3.61× QPS** *(3.2× lower p99)* |
| **Compact + Watch Fan-Out** (200×150) | 3-Node macOS · `F_FULLFSYNC` | 6,596 ev/s *(p999 77.2 ms)* | **27,062 ev/s** *(p999 14.5 ms)* | **4.10× throughput** *(5.3× lower p999)* |
| **Real `kube-apiserver v1.37.0`** | 3-Node macOS · `F_FULLFSYNC` · `GET` / `CREATE` / `LIST` | 4,541 / 738 / 2,357 QPS<br>*(RSS 114 → 198 MB)* | **5,985 / 1,742 / 2,760 QPS**<br>*(CREATE p99 30.3 ms · RSS 70 → 173 MB)* | **1.32× / 2.36× / 1.17× QPS**<br>*(3.0× lower CREATE p99)* |
| **40 ms WAN RTT `Put`** (`kvox-bench`, c=8) | 3-Node macOS · `F_FULLFSYNC` · Opt-in `--enable-curp` | 2-RTT Raft: 75.0 QPS *(104.4 ms)* | **CURP 1-RTT: 157.4 QPS**<br>*(50.6 ms avg · 100% fast)* | **2.10× QPS**<br>*(**-51.5% avg latency**)* |
| **3-Node Idle RSS** (Plaintext / Full mTLS) | 3-Node macOS | 90.7 / 98.4 MB | **32.6 / 37.8 MB** | **2.78× / 2.60× lower RAM** |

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

- **Container images** (multi-arch `linux/amd64`, `linux/arm64`): `ghcr.io/kilnlab/kvox:latest` (Debian slim) or `ghcr.io/kilnlab/kvox:distroless`
- **Prebuilt binaries**: Download `kvox` and `kvoxutl` tarballs (`linux-x86_64`, `linux-aarch64`, `darwin-aarch64` + `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/kilnlab/kvox/releases)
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

- **RFC 7540/7541 Zero-Spawn HTTP/2 + gRPC Engine (`h2grpc.rs`)** — Powered by official `h2 0.4` + `hyper 1.x` + `tonic 0.12`: hot unary KV RPCs execute directly inside a connection-owned `h2` loop (`BatchH2Io` write coalescing, single-pass header scanning, zero-alloc `parse_simple_range_payload`, direct `prost::encoding` wire framing, and up-front 5-byte `InFlightByteLimiter` admission) while streaming RPCs, `gzip`, and control-plane services bridge cleanly to `tonic::service::Routes`, preserving unified `KvoxNode` RBAC, `grpc-timeout`, `hasleader`, `NotSupportedForLearner`, and CVE-2023-44487 Rapid Reset / `CONTINUATION` caps.
- **Pipelined Raft, Safe Default `ReadIndexHub` & Opt-in `LeaseRead`** — A dedicated Sans-IO Raft engine overlaps group-commit WAL flushes with buffered binary TCP replication and commit-gated anti-oscillation write batching. By default (`--lease-read=false`), linearizable reads enroll into zero-thundering-herd per-generation `ReadBatchSlot`s executing strict Raft §6.4 Batched `ReadIndex` (never reusing already-broadcast heartbeats) with zero clock assumptions. Opt-in `--lease-read=true` adds 0-RTT reads for bounded-drift hosts (`< 5%`), backed by adaptive clock-health auto-degradation and post-read lease re-verification.
- **Hybrid Tiered MVCC & `PagedIndex`** — A bounded 64-shard Seqlock cache serves hot point reads lock-free while cold values and sorted 16 KiB SST blocks spill automatically to `ColdLog` (`POSIX_FADV_DONTNEED` / `F_NOCACHE`), paired with `mimalloc` 50 ms page purging, 64 MiB `RaftLog` WAL `pread` eviction, commit-or-rollback `PagedIndex` mutations, and `O(64 KiB)` streaming snapshots.
- **Zero-Drop `WatchHub`** — Combines 64-shard exact maps, a cache-local `PrefixRadixTrie` (`O(|k| + M)`), an AVL `IntervalTree` (`O(log W + M)`), and a single multiplexed pump per stream; slow consumers demote atomically to `unsynced` and recover losslessly from `MvccStore`/`ColdLog` without stalling writers.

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
| **TLS / mTLS & Cert CN RBAC** | Go `crypto/tls` (-55% mTLS read drop) | **Pure `rustls` + `ring`** (zero OpenSSL, 5%–12% mTLS overhead, `SIGHUP`/SHA-256 hot reload, CN auto-RBAC) |
| **Rolling Upgrades** | Manual leader step-down recommended | **Zero-error `SIGTERM` hot upgrade**: auto `MoveLeader` + gRFC A9 2-phase `GOAWAY` + Peer Wire v2 |
| **WAN Write Latency** | 2-RTT Raft | **1-RTT CURP** via transparent `kvox proxy` (**2.11× QPS**, **-52.6% latency**) |
| **Offline Snapshot Format** | `bbolt` pages | Streaming `KSDB` v1 + SHA-256 (wire-compatible with `etcdctl snapshot save`; migrate via `kvoxutl mirror`/`migrate`) |
| **etcd v2 HTTP/JSON & gRPC-Gateway REST** | Legacy / optional | **Out of scope** (etcd v3 gRPC + HTTP `/health`, `/livez`, `/readyz`, `/version`, `/metrics`) |

### Ideal Fit

- **Large Kubernetes control planes, service discovery, and metadata coordination** where linearizable QPS, predictable `p99`/`p999` without GC pauses, thousands of active prefix watchers, and bounded RSS matter.
- **Cross-AZ / geo-distributed metadata clusters** accelerating unmodified etcd v3 clients via `kvox proxy` CURP 1-RTT.
- **mTLS-everywhere production environments** requiring zero-OpenSSL cryptography, hot certificate/CA rotation, and X.509 CN RBAC.

### Explicit Non-Goals

The following capabilities are **intentionally unsupported** (fail-closed errors are returned where security-critical config options such as `--enable-v2=true`, `--force-new-cluster`, `--cipher-suites`, or `--auto-tls` are passed):

- **Legacy etcd v2 HTTP/JSON API** — Only etcd v3 gRPC (`KV`, `Watch`, `Lease`, `Cluster`, `Maintenance`, `Auth`, `grpc.health.v1.Health`, `v3lockpb.Lock`, `v3electionpb.Election`) plus HTTP `/health`, `/livez`, `/readyz`, `/version`, `/metrics` are supported.
- **gRPC-Gateway HTTP/JSON REST transcoding** — Not implemented; use native etcd v3 gRPC clients (`etcdctl`, Go `clientv3`, `kube-apiserver`, `kvox-client`).
- **`bbolt` offline database file format** — `kvox` uses `KSDB` v1 + SHA-256 (wire-compatible with `etcdctl snapshot save`) rather than raw `bbolt` pages. Migrate from Go `etcd` via offline streaming `kvoxutl migrate --out` + `kvoxutl snapshot restore` (preserves exact MVCC revisions / K8s `resourceVersion`s) or online blue/green `kvoxutl mirror --include-auth --verify` (assigns fresh target revisions; restart `kube-apiserver` watch caches on cutover). Pass secrets via `--password-file` or `KVOX_PASSWORD`/`ETCDCTL_PASSWORD` rather than `--user name:pass`.
- **Raft Joint Consensus (multi-member simultaneous swap)** — Membership changes strictly follow single-step Raft §4.1 (`RemoveNode` / `AddNode` / `PromoteLearner` with `--strict-reconfig-check=true` by default).
- **External OIDC / JWT Identity Providers** — Built-in PBKDF2-HMAC-SHA256 users/roles/HMAC tokens and X.509 mTLS `CommonName` RBAC are supported; external OIDC/JWKS federation is out of scope.
- **Coordination-class store, not a petabyte analytics LSM** — `PagedIndex` eliminates the "all live keys in RAM = OOM" ceiling and fails closed cleanly at 85% RAM, but `kvox` remains engineered for strongly consistent etcd-class metadata rather than petabyte analytical workloads.
- **`kvox proxy` mTLS termination boundary** — When `--client-cert-auth` is enabled on `kvox proxy`, clients without a Bearer token never inherit `--backend-cert`'s CN privileges; pass a Bearer token or connect directly to `kvox` nodes for cert-CN RBAC.

---

## Correctness and Reliability

> [!NOTE]
> **Memory Safety Boundary**  
> The entire workspace enforces `#![deny(unsafe_code)]` via `[workspace.lints.rust]`. `unsafe` is strictly confined to audited, safety-commented OS syscall and allocator wrappers in [`crates/kvox-storage/src/fsync.rs`](crates/kvox-storage/src/fsync.rs) (`F_FULLFSYNC`, `fallocate`, `fdatasync`, `posix_fadvise`) and [`crates/kvox-storage/src/sys.rs`](crates/kvox-storage/src/sys.rs) (`statvfs`, `getrlimit`, `proc_pid_rusage`, `mimalloc` purge/trim). TLS, cryptography, and ASN.1 X.509 parsing are 100% safe Rust (`rustls` + `ring`, zero OpenSSL).

| Verification Gate | Command | Scope & Verified Result |
|---|---|---|
| **Deterministic Chaos DST** | `make sim` | **1,676 / 1,676 seeds** pass in ~10.6s with Wing & Gong linearizability checking: **0 violations, 0 deadlocks, 0 split-brain** — including **real on-disk `Wal`** rotation/purge/torn-tail restarts (`100` + `50` full-chaos seeds, `2,774` WAL segments purged), **async streaming `InstallSnapshot`** (`310` completions), **multi-`client_id` async delayed/reordered CURP** (`Put`/`Delete`/`Txn`, `150` seeds, `3,563` fast commits), **Follower + Leader clock jumps**, and **`Watch`/`Lease`/`Auth` invariants** (`74,991` Watch events verified). |
| **Live Multi-Process Chaos, Blackhole & Quota Lifecycle** | `make chaos` | Real 3-node kills, online member replacement, `SIGTERM` rolling hot upgrade (`2,881/2,881` ops, **0 client errors**), **silent `SIGSTOP`/`SIGCONT` leader blackhole failover**, and **real 2 MiB low-quota `NOSPACE` -> `Compact` + `Defragment` self-healing**. |
| **26-Section `etcdctl v3.7.4`, Adversarial Security & Stress** | `make compat` | Full KV/Txn/Watch/Lease semantics, >4 MiB payloads, slow Watch backpressure, mTLS + `SIGHUP` hot reload, cert CN RBAC, constrained-memory OOM immunity (peak RSS **229 / 38 MiB**, 100% recovered), `statvfs` disk watermark, auto-compaction, YAML/`ETCD_*`, live Go `etcd` → `kvoxutl mirror --include-auth --verify`, **adversarial RBAC negative suite** (`Watch("", "\0")`, `prev-kv`, `LeaseRevoke`, `LeaseTTL --keys`, admin RPCs), and **adversarial HTTP/2 + HPACK overflow + 120× Rapid Reset + `gzip` + multi-window flow-control barrage**. |
| **Real Kubernetes `kube-apiserver v1.37.0` E2E & Helm** | `make k8s` & `make helm-lint` | Full unmodified API server CRUD/pagination/409 OCC/Watch/failover, **standard `etcd_*` & `grpc_server_*` Prometheus metrics**, **`WithRequireLeader` (`hasleader: true`) quorum-loss Watch disconnect**, **DNS SAN-only (`DNS:localhost`, zero IP SANs) full-link Peer + Client mTLS**, Helm lint/template, and head-to-head K8s benchmark vs. Go `etcd v3.7.4`. |
| **3-Node Fair Durability Benchmark** | `make bench` | 3-node `--wal-sync-mode=full` (`F_FULLFSYNC`) head-to-head vs. stock Go `etcd v3.7.4` (Plaintext, WAN opt-in CURP, Full mTLS). |

<details>
<summary><strong>Local Build & Full Verification Commands (Makefile)</strong></summary>

| Target | Purpose |
|---|---|
| `make bootstrap` | Download external verification binaries (`etcd`, `etcdctl`, `benchmark`, `kubectl`, `kube-apiserver`) into `.tools/` |
| `make check` | `cargo fmt --check` + strict `cargo clippy -- -D warnings` + full workspace unit/property tests |
| `make sim` | Run all 1,676 deterministic chaos simulation seeds + Wing & Gong linearizability checker (`--release`) |
| `make compat` | Run the 26-section real `etcdctl v3.7.4` compatibility, security, OOM/disk self-healing, and live mirror suite |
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
| [`crates/kvox-sim`](crates/kvox-sim) | 1,676-seed deterministic discrete-event chaos simulator and exact Wing & Gong linearizability checker |
| [`crates/kvox-bench`](crates/kvox-bench) | Unified pipelined HTTP/2 benchmark and stress harness (plaintext/mTLS, `oom-stress`, `prefix-watch`, `watch-backpressure`, `chaos-verify`) |

---

## Community and License

- **License**: [Apache License 2.0](LICENSE)
- **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **Engineering Docs**: [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) · [DECISION_LOG.md](DECISION_LOG.md)

> *etcd® and Kubernetes® are registered trademarks of The Linux Foundation. `kvox` is an independent open-source project and is not affiliated with or endorsed by The Linux Foundation or the Cloud Native Computing Foundation (CNCF).*
