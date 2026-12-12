<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg" />
  <img alt="kvox — High-Performance Distributed MVCC Key-Value Store in Rust" src="docs/assets/banner-light.svg" width="100%" />
</picture>

<br />

**A high-performance, OOM-proof distributed MVCC key-value store in Rust — wire- and config-compatible with etcd v3.**

Engineered for Kubernetes control planes and critical coordination under strict non-volatile WAL durability, verified against `h2spec --strict` (**146/146**), `etcdctl v3.7.4`, `kube-apiserver v1.37.0`, and **1,820 deterministic chaos seeds**.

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

| **498k – 1.57M QPS** | **15.4× – 39.7×** | **3.81× – 4.23×** | **2.28×** | **1,820 Seeds** |
| :---: | :---: | :---: | :---: | :---: |
| Linearizable `Range`<br>*(Safe `ReadIndex` Leader / 3-Node)* | Full mTLS `Range`<br>*(`ReadIndex` / Opt-in `LeaseRead` vs. `etcd`)* | Durable `Put c=512`<br>*(49.5k–54.9k QPS, p99 19.8 ms)* | Real `kube-apiserver`<br>*`CREATE` QPS (2.6× lower p99)* | Chaos DST Verified<br>*(0 violations, `h2spec` 146/146)* |

---

## Highlights

- **Zero-mutex `h2spec 146/146` HTTP/2 engine with strict durability & horizontal Raft §6.4 reads** — Powered by an `h2spec --strict` **146/146**-certified zero-mutex HTTP/2 + RFC 7541 dynamic HPACK engine (`h2core/` + `hpack.rs`, enforced in CI via `make h2spec`) with strict Raft §6.4 Batched `ReadIndex` enabled by default (`--lease-read=false`): delivers **8.80×–15.4×** faster single-leader linearizable `Range` (**498.3k–676.3k** plain / **418.3k–446.0k** Full-mTLS; **1.55M–1.57M QPS** horizontally scaled across all 3 nodes via local Follower `ReadIndex`, including Auth/RBAC-enabled clusters; **1.27M** plain / **1.08M** Full-mTLS with opt-in `--lease-read=true`), **3.70×–4.23×** faster durable `Put` (**27.2k** `c=256` / **49.5k–54.9k** `c=512`; **171.2k / 177.3k** pure CPU ceiling on `--wal-sync-mode=fsync`), **12.7×–14.0×** faster Mixed 80R/20W, **4.27×** faster Watch fan-out, and **3.07×** lower idle RSS than stock Go `etcd v3.7.4` under identical `F_FULLFSYNC` + CRC32C WAL guarantees.
- **Zero-config OOM and disk-full immunity** — Auto-detects Linux cgroup v2/v1 or host RAM (62% safe budget), enforces streaming per-frame `InFlightByteLimiter` (`ByteLimitedIncomingBody`), spills values and cold 16 KiB `PagedIndex` SST blocks to disk, monitors `statvfs` free space with an incompressible emergency defrag reserve, and fails closed with self-healing `NOSPACE` instead of crashing via the OOM Killer.
- **Zero-drop Watch fan-out & Kubernetes control-plane parity** — `PrefixRadixTrie` + AVL `IntervalTree` (`O(|k| + log W + M)`) with etcd-aligned `synced`/`unsynced` lossless replay, `WithRequireLeader` (`hasleader: true`) partition cancellation, `grpc.health.v1.Health`, `v3lockpb.Lock`, `v3electionpb.Election`, `LeaseCheckpoint`, `--strict-reconfig-check`, and standard `etcd_*` / `grpc_server_*` Prometheus metrics.
- **Zero-error rolling hot upgrades and 1:1 `etcd` drop-in** — Automatic `SIGTERM` `MoveLeader` handoff, HTTP/2 `GOAWAY` draining, Peer Wire v2 (`KVPX`) capability handshake, leader-driven auto-compaction, DNS-preserving Peer/Client discovery with dynamic Pod IP re-resolution, fail-closed standard YAML (`serde_norway`), `ETCD_*` env vars, multi-URL `--listen-*-urls`, and distroless-compatible Helm Chart.
- **Opt-in WAN acceleration (`--enable-curp` & `kvox proxy`)** — Explicit opt-in self-healing concurrent CURP 1-RTT fast path with strict superquorum recovery (`>= floor(f/2) + 1`) and `WaitSynced` fallback (**2.04×–2.17× QPS**, **99.75%–100%** fast-path hit rate, **-51% to -54% avg latency** at 40 ms WAN RTT).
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
> **Safe Defaults First**: All default headline rows below use **`h2spec --strict` 146/146**-certified `h2core` + `hyper`/`tonic`, `--wal-sync-mode=full` (`F_FULLFSYNC`), and safe-default `--lease-read=false` (strict Raft §6.4 Batched `ReadIndex` with zero clock assumptions). Opt-in `--lease-read=true` (requires bounded NTP/chrony drift `< 5%` and no unbounded VM pauses) and opt-in `--enable-curp` are clearly labeled.

| Workload | Environment & Durability | Baseline (`etcd v3.7.4`) | **`kvox` (Hardened R16)** | Improvement |
|---|---|---:|---:|---:|
| **Linearizable `Range`** (`kvox-bench`, Leader, c=128) | 3-Node macOS · `F_FULLFSYNC` · Safe `ReadIndex` (Plain / **mTLS**) | 56,630 / 27,174 QPS<br>*(p99 7.08 / 12.2 ms)* | **498,331 / 418,285 QPS**<br>*(p99 0.51 / 0.67 ms · conns=4: 676.3k)* | **8.80× / 15.39× QPS**<br>*(13.9×–18.3× lower p99)* |
| **3-Node Follower `ReadIndex`** (`kvox-bench`, LB `n1..n3`) | 3-Node macOS · `F_FULLFSYNC` · Safe `ReadIndex` (c=768, conns=12) | — *(single-leader bound)* | **1,550,825–1,573,833 QPS**<br>*(avg 0.49 ms · 0 cross-node payload)* | **2.57×–3.16× horizontal**<br>*vs. single-leader `ReadIndex`* |
| **Linearizable `Range`** (`kvox-bench`, Leader, c=128) | 3-Node macOS · `F_FULLFSYNC` · Opt-in `--lease-read=true` (Plain / **mTLS**) | 56,630 / 27,174 QPS<br>*(p99 7.08 / 12.2 ms)* | **1,272,142 / 1,079,011 QPS**<br>*(conns=8 · p99 0.24 / 0.29 ms)* | **22.46× / 39.71× QPS**<br>*(29×–41× lower p99)* |
| **Official Go `benchmark` `Range`** (c=128) | 3-Node macOS · `F_FULLFSYNC` · Safe `ReadIndex` (Plain / **mTLS**) | 36,560 / 16,753 QPS<br>*(p99 20.6 / 33.7 ms)* | **101,722 / 86,988 QPS**<br>*(opt-in Lease: 131.9k–147.0k / 116.8k)* | **2.78× / 5.19× QPS**<br>*(3.4×–4.8× lower p99)* |
| **High-Concurrency `Put`** (`kvox-bench`, c=256 / c=512) | 3-Node macOS · `F_FULLFSYNC` · Plaintext | 7,169 / 12,985 QPS<br>*(p99 67.5 / 86.1 ms)* | **27,167 / 49,493–54,921 QPS**<br>*(avg 9.36–9.50 ms · p99 19.8–23.8 ms)* | **3.79× / 3.81×–4.23× QPS**<br>*(3.0×–4.3× lower p99)* |
| **High-Concurrency `Put`** (`kvox-bench`, c=256) | 3-Node macOS · `F_FULLFSYNC` · Full **mTLS** | 7,241 QPS *(p99 71.6 ms)* | **26,771–27,455 QPS** *(p99 20.0 ms)* | **3.70×–3.89× QPS** *(3.6× lower p99)* |
| **Official Go `benchmark` `Put`** (c=256) | 3-Node macOS · `F_FULLFSYNC` · Plaintext / **mTLS** | 7,411 / 6,665 QPS<br>*(p99 60.6 / 75.1 ms)* | **22,218 / 22,178 QPS**<br>*(peaks 24.9k / 23.4k · p99 23.4 / 27.0 ms)* | **3.00× / 3.33× QPS**<br>*(2.6×–2.8× lower p99)* |
| **Mixed 80% `Range` / 20% `Put`** (c=128) | 3-Node macOS · `F_FULLFSYNC` · Plaintext / **mTLS** | 4,073 / 4,476 QPS<br>*(p99 67.4 / 59.6 ms)* | **57,086 / 56,921 QPS**<br>*(p50 0.26 / 0.28 ms · p99 17.9 / 17.7 ms)* | **14.02× / 12.72× QPS**<br>*(3.4×–3.8× lower p99)* |
| **`Txn` CAS** (c=128) | 3-Node macOS · `F_FULLFSYNC` | 3,743 QPS *(p99 68.3 ms)* | **13,559–14,089 QPS** *(avg 9.47 ms)* | **3.62×–3.76× QPS** *(2.3× lower p99)* |
| **Compact + Watch Fan-Out** (200×150) | 3-Node macOS · `F_FULLFSYNC` | 7,150 ev/s *(p999 69.6 ms)* | **30,536 ev/s** *(p99 12.6 ms · p999 19.6 ms)* | **4.27× throughput** *(5.0× lower p99)* |
| **Real `kube-apiserver v1.37.0`** | 3-Node macOS · `F_FULLFSYNC` · `GET` / `CREATE` / `LIST` | 4,662 / 748 / 2,465 QPS<br>*(RSS 115 → 199 MB)* | **7,556 / 1,709 / 3,178 QPS**<br>*(GET p99 10.8 ms · RSS 75 → 160 MB)* | **1.62× / 2.28× / 1.29× QPS**<br>*(2.4×–2.6× lower p99, -20% RSS)* |
| **40 ms WAN RTT `Put`** (Native / Unmodified Go `proxy`) | 3-Node macOS · `F_FULLFSYNC` · Opt-in `--enable-curp` | 2-RTT Raft: 72.8 QPS *(109 ms)* | **CURP 1-RTT: 157.9 / 148.4–151.9 QPS**<br>*(50.5 / 52.2–53.5 ms · 100% / 99.75% fast)* | **2.17× / 2.04×–2.09× QPS**<br>*(**-51% to -54% avg latency**)* |
| **Fast-Disk CPU Write Ceiling** (`--wal-sync-mode=fsync`) | 3-Node macOS · `Put` c=256 / c=512 | — | **171,222 / 177,313 QPS**<br>*(avg 1.49 / 2.89 ms · p99 3.78 / 8.25 ms)* | **4.32× CPU write dispatch** *vs. R15* |
| **3-Node Idle RSS** (Plaintext / Full mTLS) | 3-Node macOS | 90.4 / 97.5 MB | **29.4 / 33.5 MB** | **3.07× / 2.91× lower RAM** |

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

Import [deploy/grafana-dashboard.json](deploy/grafana-dashboard.json) (20 panels, including Follower `ReadIndex`, binary `PeerForward`, and `h2core` Rapid Reset defense) into Grafana and load [deploy/prometheus-alerts.yml](deploy/prometheus-alerts.yml) (10 production alert rules) into Prometheus / Alertmanager.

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

- **`h2spec 146/146` Zero-Mutex HTTP/2 + HPACK Engine (`h2core/` + `hpack.rs`)** — A dedicated single-task, zero-mutex HTTP/2 engine certified **146/146** under `h2spec --strict` (Plaintext & TLS, enforced in CI via `make h2spec`) with full RFC 7541 dynamic HPACK + Huffman coding, dynamic header/trailer priming, 256 KiB coalesced writes, `PendingReadBatch` (1 `Arc<ReadBatchSlot>` per read wave with zero-alloc `SmallVec` single-key reads), zero-copy `fast_range_with` + `prost::encoding` wire framing, native batched Watch streaming, and up-front 5-byte `InFlightByteLimiter` admission — while bridging `gzip`, streaming RPCs, and control-plane services cleanly to `tonic::Routes`, preserving unified `KvoxNode` RBAC, `grpc-timeout`, `hasleader`, `NotSupportedForLearner`, and CVE-2023-44487 Rapid Reset / `CONTINUATION` caps.
- **1-Thread Isolated Pipelined Raft, Follower `ReadIndex`, Binary `PeerForward` & Opt-in `LeaseRead`** — A dedicated single-thread isolated Raft runtime eliminates cross-core wake hops while overlapping group-commit WAL flushes with zero-hop buffered binary TCP replication (`KVPX` Wire v2) and Leader zero-double-decode. By default (`--lease-read=false`), both Leader and Voting Followers serve linearizable reads locally via strict Raft §6.4 Batched `ReadIndex` (never reusing already-broadcast heartbeats; Followers wait strictly for `applied_index >= read_index`), scaling 3-node reads to **1.55M–1.57M QPS** with zero cross-node payload forwarding. Follower writes forward over the persistent binary peer channel (`ForwardProposeReq/Resp`). Opt-in `--lease-read=true` adds 0-RTT reads for bounded-drift hosts (`< 5%`), backed by adaptive clock-health auto-degradation.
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
| **HTTP/2 RFC 7540/7541 Compliance** | `make h2spec` | **146 / 146 passed (0 skipped, 0 failed)** on both Plaintext (`h2c`) and TLS (`h2` ALPN) against `h2core/` + `hpack.rs` (enforced automatically in CI: strict RFC 7540/7541 conformance, flow control, HPACK dynamic table, stream state machine, `GOAWAY`/`RST_STREAM`). |
| **Deterministic Chaos DST** | `make sim` | **1,820 / 1,820 seeds** pass in ~8.4s with Wing & Gong linearizability checking: **0 violations, 0 deadlocks, 0 split-brain** — including **Follower local `ReadIndex` under chaos** (`150` seeds, `4,130` follower reads), **concurrent OOO CURP + Follower reads** (`150` seeds, `3,674` fast commits), **real on-disk `Wal`** rotation/purge/torn-tail restarts (`150` seeds), **async streaming `InstallSnapshot`**, **Follower + Leader clock jumps**, and **`Watch`/`Lease`/`Auth` invariants**. |
| **Live Multi-Process Chaos, Blackhole & Quota Lifecycle** | `make chaos` | Real 3-node kills, online member replacement, `SIGTERM` rolling hot upgrade (`2,742/2,742` ops, **0 client errors**, `61` `GOAWAY` reroutes), **silent `SIGSTOP`/`SIGCONT` leader blackhole failover**, and **real 2 MiB low-quota `NOSPACE` -> `Compact` + `Defragment` self-healing**. |
| **26-Section `etcdctl v3.7.4`, Adversarial Security & Stress** | `make compat` | Full KV/Txn/Watch/Lease semantics, >4 MiB payloads, slow Watch backpressure, mTLS + `SIGHUP` hot reload, cert CN RBAC, constrained-memory OOM immunity (peak RSS **155 / 38–46 MiB**, 100% recovered), `statvfs` disk watermark, auto-compaction, YAML/`ETCD_*`, live Go `etcd` → `kvoxutl mirror --include-auth --verify`, **adversarial RBAC negative suite** (`Watch("", "\0")`, `prev-kv`, `LeaseRevoke`, `LeaseTTL --keys`, admin RPCs), and **adversarial HTTP/2 + HPACK overflow + 120× Rapid Reset + `gzip` + multi-window flow-control barrage**. |
| **Real Kubernetes `kube-apiserver v1.37.0` E2E & Helm** | `make k8s` & `make helm-lint` | Full unmodified API server CRUD/pagination/409 OCC/Watch/failover, **standard `etcd_*` & `grpc_server_*` Prometheus metrics**, **`WithRequireLeader` (`hasleader: true`) quorum-loss Watch disconnect**, **DNS SAN-only (`DNS:localhost`, zero IP SANs) full-link Peer + Client mTLS**, Helm lint/template, and head-to-head K8s benchmark vs. Go `etcd v3.7.4`. |
| **3-Node Fair Durability Benchmark** | `make bench` | 3-node `--wal-sync-mode=full` (`F_FULLFSYNC`) head-to-head vs. stock Go `etcd v3.7.4` (Plaintext, WAN opt-in CURP, Full mTLS). |

<details>
<summary><strong>Local Build & Full Verification Commands (Makefile)</strong></summary>

| Target | Purpose |
|---|---|
| `make bootstrap` | Download external verification binaries (`etcd`, `etcdctl`, `benchmark`, `kubectl`, `kube-apiserver`) into `.tools/` |
| `make check` | `cargo fmt --check` + strict `cargo clippy -- -D warnings` + full workspace unit/property tests |
| `make sim` | Run all 1,820 deterministic chaos simulation seeds + Wing & Gong linearizability checker (`--release`) |
| `make h2spec` | Run strict RFC 7540/7541 `h2spec --strict` compliance gate (146/146 Plaintext h2c + 146/146 TLS h2) |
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
| [`crates/kvox-server`](crates/kvox-server) | `kvox` server (`h2core` + `hpack` `h2spec 146/146`, pure-`rustls` mTLS + CN extractor, zero-drop `WatchHub`), `kvox proxy` WAN accelerator, and `kvoxutl` (`mirror`, `migrate`, `snapshot`) |
| [`crates/kvox-client`](crates/kvox-client) | Rust gRPC client supporting standard etcd v3 RPCs and native CURP 1-RTT broadcast with `WaitSynced` fallback |
| [`crates/kvox-sim`](crates/kvox-sim) | 1,820-seed deterministic discrete-event chaos simulator and exact Wing & Gong linearizability checker |
| [`crates/kvox-bench`](crates/kvox-bench) | Unified pipelined HTTP/2 benchmark and stress harness (plaintext/mTLS, `oom-stress`, `prefix-watch`, `watch-backpressure`, `chaos-verify`) |

---

## Community and License

- **License**: [Apache License 2.0](LICENSE)
- **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **Engineering Docs**: [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) · [DECISION_LOG.md](DECISION_LOG.md)

> *etcd® and Kubernetes® are registered trademarks of The Linux Foundation. `kvox` is an independent open-source project and is not affiliated with or endorsed by The Linux Foundation or the Cloud Native Computing Foundation (CNCF).*
