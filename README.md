<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg" />
  <img alt="kvox — High-Performance Distributed MVCC Key-Value Store in Rust" src="docs/assets/banner-light.svg" width="100%" />
</picture>

<br />

**A high-performance, OOM-proof, encryption-at-rest distributed MVCC key-value store in Rust — wire- and config-compatible with etcd v3.**

Engineered for Linux & Kubernetes production control planes under strict non-volatile WAL durability, verified against `h2spec --strict` (**147/147** Linux), `etcdctl v3.7.4` (28-section suite), `kube-apiserver v1.37.0` (in CI & real Linux), **6,000,000 parser fuzz inputs**, real Linux cgroup v2 `MemoryMax=256M` (`oom_kill=0`), and **1,920 deterministic chaos seeds**.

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

| **1.17M – 1.57M QPS** | **17.6× – 44.4×** | **4.49× – 5.02×** | **≤ 0.63%** | **1,920 Seeds · 6M Fuzz** |
| :---: | :---: | :---: | :---: | :---: |
| 3-Node Follower `ReadIndex`<br>*(Linux 4C / macOS 8C, Safe Raft §6.4)* | Linux Full mTLS `Range`<br>*(`ReadIndex` / Opt-in `LeaseRead` vs. `etcd`)* | Linux Durable `Put`<br>*(91.1k c=256 / 115.2k c=512, `fdatasync`)* | AES-256-GCM at Rest<br>*(0% `Range` loss · 0 plaintext on disk)* | Chaos DST & 6-Parser Fuzz<br>*(0 violations · `h2spec` 147/147)* |

---

## Highlights

- **Zero-mutex `h2spec 147/147` HTTP/2 engine with strict durability & horizontal Raft §6.4 reads** — Powered by an `h2spec --strict`-certified (**147/147** Linux / **146/146** macOS) zero-mutex HTTP/2 + RFC 7541 dynamic HPACK engine (`h2core/` + `hpack.rs`, enforced in CI via `make h2spec`) with strict Raft §6.4 Batched `ReadIndex` enabled by default (`--lease-read=false`): on real Linux 6.6 XFS (4C AMD EPYC, true `fdatasync`), delivers **8.30×** faster single-leader linearizable `Range` (**314.8k** plain / **274.8k** Full-mTLS [**17.58×**]; **1.17M QPS** horizontally scaled across all 3 nodes via local Follower `ReadIndex` [**23.5×** `etcd`], and **809.6k / 694.3k QPS** with opt-in `--lease-read=true`), **4.49×–5.02×** faster durable `Put` (**91.1k** `c=256` / **115.2k** `c=512`), **4.63×–8.03×** faster Mixed 80R/20W, and **-53.4% lower** post-load 3-node RSS (`138.4` vs `297.1 MB`) than stock Go `etcd v3.7.4`.
- **Pure-Rust AES-256-GCM Encryption-at-Rest & online key rotation (`--encryption-config`)** — Optional Kubernetes `EncryptionConfiguration`-compatible envelope encryption (`ring::aead::AES_256_GCM`, zero `unsafe`, zero OpenSSL) covering WAL (`.wal`), ColdLog (`.vlog`), Snapshots (`MVC4`/`MVD2`), and `KSDB` v2 offline backups with `SIGHUP` hot key rotation, fail-closed tamper/wrong-key startup refusal, **0 plaintext occurrences** on disk, **`≤ 0.63%`** durable `Put c=256` overhead on Linux (`95.0k` vs `95.4k` QPS), and **0% `Range` read degradation**.
- **SRE offline diagnostics, quorum-safe cluster defrag & JSONL security audit logging** — Ships `kvoxutl inspect` (offline read-only revision/CRC/KeyID/Top-N prefix analyzer), `kvoxutl verify` (full-disk CRC32C/AEAD/snapshot-chain verifier), `kvoxutl defrag --cluster` (Followers first, Leader last, fail-fast quorum guard), and optional non-blocking size-rotated JSONL security audit logs (`--audit-log-path`, `--audit-log-max-mb`) with strict zero-secret/zero-token redaction.
- **Zero-config OOM immunity verified under real Linux cgroup v2 (`MemoryMax=256M` & `96M`)** — Auto-detects Linux cgroup v2/v1 or host RAM (62% safe budget), enforces streaming per-frame `InFlightByteLimiter`, spills cold values and 16 KiB `PagedIndex` SST blocks to disk, monitors `statvfs` free space with an incompressible emergency defrag reserve, and survives hard no-swap Linux cgroup ceilings with **`oom_kill == 0`** and 100% self-healing recovery.
- **Zero-drop Watch fan-out, `kvox proxy` Watch Coalescing & Kubernetes control-plane parity** — `PrefixRadixTrie` + AVL `IntervalTree` (`O(|k| + log W + M)`) with lossless `synced`/`unsynced` replay, plus RBAC-isolated **`kvox proxy` Watch Coalescing** compressing **1,000 downstream watchers → `1` backend watcher** (**1,000×** fan-out reduction with `last_rev + 1` failover resume), `WithRequireLeader`, `grpc.health.v1.Health`, `v3lockpb.Lock`, `v3electionpb.Election`, and `etcd_*`/`grpc_server_*` Prometheus metrics — verified continuously against real `kube-apiserver v1.37.0` in GitHub Actions CI.
- **Zero-error rolling hot upgrades, 1:1 `etcd` drop-in & opt-in WAN CURP 1-RTT** — Automatic `SIGTERM` `MoveLeader` + gRFC A9 2-phase `GOAWAY` draining, Peer Wire v2 (`KVPX`), leader-driven auto-compaction, `ETCD_*` env / `--config-file` YAML drop-in, Helm Chart `0.7.0` (mTLS, encryption, audit log, `backupCronJob`), and opt-in `kvox proxy` CURP 1-RTT (**2.36×–2.40× QPS**, **100%** fast path, **-58% latency** at 40 ms WAN RTT).
- **Pure-Rust mTLS, DNS SAN verification, hot cert reload, full RBAC & 6M-input parser fuzzing** — Built on `rustls` + `ring` (zero OpenSSL) with separate Client/Peer CAs, DNS SAN verification, `SIGHUP`/SHA-256 hot rotation, constant-time PBKDF2 + X.509 `CommonName` RBAC, and all 6 untrusted-input parsers verified across **6,000,000** fuzz inputs (`0` panics/OOM/overflows).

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

### Unified Cross-Scenario Summary (v0.7.0 Real Linux 6.6 XFS & macOS M1)

> [!NOTE]
> **Safe Defaults First**: All default headline rows below use **`h2spec --strict` 147/147** (Linux) / **146/146** (macOS)-certified `h2core`, `--wal-sync-mode=full` (true Linux `fdatasync` / Darwin `F_FULLFSYNC`), and safe-default `--lease-read=false` (strict Raft §6.4 Batched `ReadIndex` with zero clock assumptions). Opt-in `--lease-read=true` and `--enable-curp` are clearly labeled.

| Workload | Environment & Durability | Baseline (`etcd v3.7.4`) | **`kvox` v0.7.0** | Improvement |
|---|---|---:|---:|---:|
| **Linearizable `Range`** (`kvox-bench`, Leader, c=128) | 3-Node **Linux 6.6 XFS** (4C EPYC) · `fdatasync` · Safe `ReadIndex` (Plain / **mTLS**) | 37,904 / 15,631 QPS<br>*(p99 8.02 / 18.7 ms)* | **314,754 / 274,776 QPS**<br>*(p99 0.71 / 0.79 ms)* | **8.30× / 17.58× QPS**<br>*(11.2×–23.8× lower p99)* |
| **3-Node Follower `ReadIndex`** (`kvox-bench`, all 3 eps) | 3-Node **Linux 6.6 XFS** · `fdatasync` · Safe `ReadIndex` (c=384 / **c=768**) | 49,975 QPS *(c=384)* | **702,181 / 1,172,619 QPS**<br>*(p99 1.35 / 1.50 ms · macOS: **1.57M**)* | **14.05×–23.46×** vs. `etcd`<br>*(3.39× horizontal scaling)* |
| **Opt-in `--lease-read=true` `Range`** (Leader, c=128) | 3-Node **Linux 6.6 XFS** · `fdatasync` · Plain / **Full mTLS** (conns=8) | 37,904 / 15,631 QPS | **809,564 / 694,283 QPS**<br>*(p99 0.33 / 0.37 ms · macOS: 1.27M / 1.08M)* | **21.36× / 44.42× QPS**<br>*(24×–51× lower p99)* |
| **High-Concurrency `Put`** (`kvox-bench`, c=256 / c=512) | 3-Node **Linux 6.6 XFS** · True `fdatasync` · Plaintext | 20,285 / 22,958 QPS<br>*(p99 23.9 / 42.4 ms)* | **91,114 / 115,235 QPS**<br>*(p99 6.27 / 9.85 ms)* | **4.49× / 5.02× QPS**<br>*(3.8×–4.3× lower p99)* |
| **Full-mTLS `Put` (c=256) & Mixed 80R/20W (c=128)** | 3-Node **Linux 6.6 XFS** · True `fdatasync` · Full **mTLS** | 11,398 / 12,187 QPS<br>*(p99 41.2 / 20.4 ms)* | **86,348 / 97,837 QPS**<br>*(p99 6.23 / 6.10 ms)* | **7.58× / 8.03× QPS**<br>*(3.3×–6.6× lower p99)* |
| **AES-256-GCM Encryption-at-Rest Overhead** | 3-Node **Linux 6.6 XFS** · True `fdatasync` · `Put c=256` / `Range c=128` | *Not built into `etcd` WAL* | **`Put`: 95,043 vs. 95,436** (`-0.41%`)<br>**`Range`: 327,920 vs. 327,949** (`0%`) | **`≤ 0.63%` write overhead**<br>**`0%` read loss · 0 plaintext** |
| **Real `kube-apiserver v1.37.0`** (`GET` / `CREATE` / `LIST`) | 3-Node **Linux 6.6 XFS** (`fdatasync`) · *(macOS M1 `F_FULLFSYNC`)* | 3,975 / 1,820 / 1,684 QPS<br>*(macOS: 4,662 / 748 / 2,465)* | **4,927 / 2,369 / 1,847 QPS**<br>*(macOS: **7,556 / 1,709 / 3,178**)* | **1.24× / 1.30× / 1.10×** Linux<br>*(**1.62× / 2.28× / 1.29×** macOS)* |
| **40 ms WAN RTT `Put`** (Unmodified Go `kvox proxy`) | 3-Node **Linux 6.6 XFS** · `fdatasync` · Opt-in `--enable-curp` | 2-RTT Raft: 76.6 QPS *(104 ms)* | **CURP 1-RTT: 181.1 QPS**<br>*(44.2 ms avg · **100.0%** `400/400` fast)* | **2.36× QPS** *(Native: **2.40×**)*<br>**-57.5% avg latency** |
| **`kvox proxy` Watch Coalescing** (1,000 Watchers) | 3-Node **Linux 6.6 XFS** · Same prefix, RBAC-isolated | 1,000 backend watchers | **`1` backend active watcher**<br>*(25,000/25,000 events, `err=0`)* | **1,000× upstream compression** |
| **3-Node Plaintext RSS** (Idle → Post-Compact + Watch) | 3-Node **Linux 6.6 XFS** *(macOS idle: 29.4 vs. 90.4 MB)* | 85.4 MB → **297.1 MB** | **66.8 MB → 138.4 MB** *(5× more writes)* | **-53.4% (`2.15×` lower) RSS** |

Full raw percentile tables (`p50`/`p95`/`p99`/`p999`), Apple M1 & Linux 6.6 XFS comparisons, Linux `strace` syscall traces, cgroup v2 `MemoryMax=256M`/`96M` OOM proofs, and WAL fsync counts are documented in [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md).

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

### Production Kubernetes Deployment (Helm 0.7.0 & Observability)

Deploy a 3-replica `StatefulSet` with Headless + Client Services, `PodDisruptionBudget`, `/livez` & `/readyz` probes, optional `cert-manager` mTLS, AES-256-GCM Encryption-at-Rest Secret mounting, JSONL audit logging, scheduled `backupCronJob`, and Prometheus `ServiceMonitor`:

```bash
# Standard 3-node StatefulSet
helm install kvox ./charts/kvox --namespace kvox-system --create-namespace

# Enterprise: Full mTLS + AES-256-GCM Encryption-at-Rest + Audit Log + Backup CronJob + ServiceMonitor
helm install kvox ./charts/kvox --namespace kvox-system --create-namespace \
  --set tls.client.enabled=true --set tls.client.clientCertAuth=true \
  --set tls.peer.enabled=true --set tls.peer.clientCertAuth=true \
  --set tls.certManager.enabled=true \
  --set encryption.enabled=true --set encryption.existingSecret=kvox-enc-secret \
  --set auditLog.enabled=true \
  --set backupCronJob.enabled=true --set backupCronJob.existingClaim=kvox-backups \
  --set metrics.serviceMonitor.enabled=true
```

### Encryption-at-Rest, Audit Logging & SRE `kvoxutl` Operations

```bash
# Start kvox with AES-256-GCM Encryption-at-Rest & size-rotated JSONL security audit logging
kvox --data-dir /var/lib/kvox --encryption-config /etc/kvox/encryption.yaml \
  --audit-log-path /var/log/kvox/audit.jsonl --audit-log-max-mb 100

# Offline read-only diagnostics & full-disk CRC32C/AEAD verification
kvoxutl inspect --data-dir /var/lib/kvox --encryption-config /etc/kvox/encryption.yaml --top 10
kvoxutl verify  --data-dir /var/lib/kvox --encryption-config /etc/kvox/encryption.yaml

# Quorum-safe rolling cluster defragmentation (Followers first, Leader last; aborts on any failure)
kvoxutl defrag --endpoints 10.0.0.1:2379,10.0.0.2:2379,10.0.0.3:2379 --cluster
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
| **TLS / mTLS & Cert CN RBAC** | Go `crypto/tls` (-55% mTLS read drop) | **Pure `rustls` + `ring`** (zero OpenSSL, 5%–13% mTLS overhead, `SIGHUP`/SHA-256 hot reload, CN auto-RBAC) |
| **Encryption-at-Rest & Audit Log** | Relies on external apiserver encryption | **Built-in AES-256-GCM** across WAL/ColdLog/Snapshots/`KSDB` v2 (`SIGHUP` key rotation, **≤ 0.63%** write overhead) + JSONL security audit log |
| **Rolling Upgrades & SRE Tooling** | Manual leader step-down / per-node defrag | **Zero-error `SIGTERM` hot upgrade** + `kvoxutl inspect`/`verify`/`defrag --cluster` (Followers → Leader) |
| **WAN Write Latency & Watch Fan-Out** | 2-RTT Raft · 1:1 upstream Watch streams | **1-RTT CURP** (**2.36×–2.40× QPS**, **-58% latency**) + RBAC-isolated **Watch Coalescing** (**1,000 → 1** backend watcher) via `kvox proxy` |
| **Offline Snapshot Format** | `bbolt` pages | Streaming `KSDB` v1/v2 (AES-256-GCM) + SHA-256 (wire-compatible with `etcdctl snapshot save`; migrate via `kvoxutl mirror`/`migrate`) |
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
| **HTTP/2 RFC 7540/7541 Compliance** | `make h2spec` | **147 / 147 passed** (Linux) & **146 / 146 passed** (macOS) with `0 skipped, 0 failed` on both Plaintext (`h2c`) and TLS (`h2` ALPN) against `h2core/` + `hpack.rs` (enforced in CI). |
| **6-Parser Million-Input Fuzzing** | `make fuzz` | **6,000,000 total inputs** (`1,000,000` each across `h2core/frames`, `hpack`, `fast_proto`, `KVPX wire v2`, `WAL codec`, and `X.509 DER`) on both macOS and Linux x86_64: **0 panics, 0 OOMs, 0 infinite loops, 0 integer overflows**, with permanent boundary corpora locked in `make check`. |
| **Deterministic Chaos DST** | `make sim` | **1,920 / 1,920 seeds** pass on both macOS and Linux (7.44s) with Wing & Gong linearizability checking: **0 violations, 0 deadlocks, 0 split-brain** — including **100-seed AES-256-GCM encryption + key rotation + bitflip crash recovery** (`1,200` bitflips rejected, `600` rotations), **Follower local `ReadIndex`** (`150` seeds), **concurrent OOO CURP**, **real on-disk WAL**, **streaming `InstallSnapshot`**, and **`Watch`/`Lease`/`Auth` invariants**. |
| **Real Linux Kernel & cgroup v2 Proof** | `strace` & `systemd-run` | Real Linux 6.6 XFS `strace` (`fallocate` 100% non-sparse, `fdatasync`, `0` `.wal`/`.vlog` `fsync`, `POSIX_FADV_DONTNEED`) + real cgroup v2 `MemoryMax=256M` & `96M` (`MemorySwapMax=0`) OOM stress: **`oom_kill == 0`**, `PagedIndex` spilling, proactive `NOSPACE`, 100% self-healing. |
| **Live Multi-Process Chaos, Blackhole & Quota Lifecycle** | `make chaos` | Real 3-node kills, online member replacement, `SIGTERM` rolling hot upgrade (**3,889/3,889** ops on Linux, **0 client errors**), `SIGSTOP`/`SIGCONT` leader blackhole failover, and low-quota `NOSPACE` self-healing. |
| **28-Section `etcdctl v3.7.4`, Encryption, Audit & Stress** | `make compat` | Full KV/Txn/Watch/Lease semantics, >4 MiB payloads, slow Watch backpressure, mTLS + `SIGHUP` hot reload, cert CN RBAC, OOM/disk self-healing, auto-compaction, YAML/`ETCD_*`, live `kvoxutl mirror`, adversarial RBAC & HTTP/2 Rapid Reset barrage, **§27 AES-256-GCM zero-plaintext + `SIGHUP` key rotation + fail-closed tamper refusal**, and **§28 `kvoxutl inspect`/`verify`/`defrag --cluster` + JSONL audit log rotation & zero-secret redaction**. |
| **Real Kubernetes `kube-apiserver v1.37.0` E2E & Helm** | `make k8s` & `make helm-lint` | Automated `k8s-e2e` job in GitHub Actions CI (`kube-apiserver v1.37.0`) + dual macOS/Linux head-to-head K8s benchmarks vs. Go `etcd v3.7.4`, DNS SAN-only full-link mTLS, `WithRequireLeader`, and Helm `0.7.0` lint/template matrix. |
| **3-Node Durability, WAN CURP & Watch Coalescing** | `make bench` & `make proxy-wan` | Dual macOS + Linux 3-node `--wal-sync-mode=full` vs. stock Go `etcd v3.7.4` (Plaintext, Full mTLS, Follower `ReadIndex`, Opt-in `LeaseRead`, AES-256-GCM overhead, WAN CURP 1-RTT, and **1,000 → 1** `kvox proxy` Watch Coalescing). |

<details>
<summary><strong>Local Build & Full Verification Commands (Makefile)</strong></summary>

| Target | Purpose |
|---|---|
| `make bootstrap` | Download external verification binaries (`etcd`, `etcdctl`, `benchmark`, `kubectl`, `kube-apiserver`) into `.tools/` |
| `make check` | `cargo fmt --check` + strict `cargo clippy -- -D warnings` + full workspace unit/property/fuzz-corpus tests |
| `make fuzz` | Run 6,000,000-input parser fuzzing (`1,000,000` inputs × 6 untrusted-input parsers, `--release`) |
| `make sim` | Run all 1,920 deterministic chaos simulation seeds + Wing & Gong linearizability checker (`--release`) |
| `make h2spec` | Run strict RFC 7540/7541 `h2spec --strict` compliance gate (Plaintext h2c + TLS h2) |
| `make compat` | Run the 28-section real `etcdctl v3.7.4` compatibility, encryption, audit, SRE, OOM, and live mirror suite |
| `make chaos` | Run real multi-process chaos lifecycle + zero-error `SIGTERM` rolling hot-upgrade linearizability verification |
| `make k8s` | Run real Kubernetes `kube-apiserver v1.37.0` E2E verification and head-to-head benchmark vs. Go `etcd` |
| `make proxy-wan` | Run 40 ms WAN RTT CURP 1-RTT benchmark + 1,000-watcher `kvox proxy` Watch Coalescing compression test |
| `make bench` | Run full 3-node fair benchmark suite vs. stock Go `etcd v3.7.4` (Plaintext, WAN, Full mTLS, and AES-256-GCM) |
| `make helm-lint` | Lint `charts/kvox` `0.7.0` and validate rendered Kubernetes manifests (mTLS, encryption, audit log, backup CronJob) |

</details>

---

## Workspace Layout

| Crate | Responsibility |
|---|---|
| [`crates/kvox-proto`](crates/kvox-proto) | Zero-copy `bytes::Bytes` protobuf definitions for `etcdserverpb`, `mvccpb`, `authpb`, and `curppb` |
| [`crates/kvox-storage`](crates/kvox-storage) | Preallocated CRC32C group-commit WAL, AES-256-GCM envelope crypto, async `ColdLog`, `IoPacer`, streaming `SnapshotStore`, and audited OS/allocator wrappers |
| [`crates/kvox-mvcc`](crates/kvox-mvcc) | 64-shard hot point cache, hybrid `BTreeMap` + 16 KiB `PagedIndex` SST store, `Txn` CAS, `Compact`, `Defragment`, `Lease`, `Alarm`, and Auth/RBAC |
| [`crates/kvox-consensus`](crates/kvox-consensus) | Sans-IO pipelined Raft (§4.1 membership, `MoveLeader`), drift-guarded 0-RTT `LeaseRead` + `ReadIndex`, CURP 1-RTT pool, and Peer Wire v2 codec |
| [`crates/kvox-server`](crates/kvox-server) | `kvox` server (`h2core` + `hpack` `h2spec 147/147`, pure-`rustls` mTLS + CN extractor, JSONL audit log, zero-drop `WatchHub`), `kvox proxy` (CURP 1-RTT + Watch Coalescing), and `kvoxutl` (`inspect`, `verify`, `defrag`, `mirror`, `migrate`, `snapshot`) |
| [`crates/kvox-client`](crates/kvox-client) | Rust gRPC client supporting standard etcd v3 RPCs and native CURP 1-RTT broadcast with `WaitSynced` fallback |
| [`crates/kvox-sim`](crates/kvox-sim) | 1,920-seed deterministic discrete-event chaos simulator and exact Wing & Gong linearizability checker |
| [`crates/kvox-bench`](crates/kvox-bench) | Unified pipelined HTTP/2 benchmark and stress harness (plaintext/mTLS, `oom-stress`, `prefix-watch`, `watch-backpressure`, `chaos-verify`) |

---

## Community and License

- **License**: [Apache License 2.0](LICENSE)
- **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **Engineering Docs**: [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) · [DECISION_LOG.md](DECISION_LOG.md)

> *etcd® and Kubernetes® are registered trademarks of The Linux Foundation. `kvox` is an independent open-source project and is not affiliated with or endorsed by The Linux Foundation or the Cloud Native Computing Foundation (CNCF).*
