# Changelog

All notable changes to `kvox` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-12-11

### Added
- **Zero-Drop `synced`/`unsynced` `WatchHub` & $O(|k| + \log W + M)$ Indexing (`kvox-server/src/watch.rs`, `h2grpc.rs`, `grpc.rs`, `kvox-mvcc`)**:
  - Eliminated silent `try_send` event dropping under slow consumers by implementing etcd's `synced` / `unsynced` state machine: full per-watcher queues atomically demote to `unsynced` at exact `next_rev` without blocking the write hot path; a background recovery loop replays missing revisions losslessly from `MvccStore` + `DiskColdLog` (`MvccStore::events_batch`) and seamlessly promotes back to `synced`.
  - Enforced strict etcd v3 compaction cancellation (`canceled=true, compact_revision=<rev>`) whenever compaction overtakes a lagging `unsynced` watcher, allowing Kubernetes Informers to safely trigger Re-List without ever losing events silently.
  - Added per-stream HTTP/2 Watch backpressure (`OwnedSemaphorePermit`, `WATCH_STREAM_MAX_INFLIGHT = 32`) in `h2grpc.rs` so slow TCP/HTTP2 clients backpressure cleanly into `unsynced` state instead of growing unbounded outbound buffers.
  - Replaced $O(W)$ `range_watchers: Vec` linear scans with a compressed `PrefixRadixTrie` ($O(|k| + M)$ via zero-alloc `KeyRange::as_prefix()`) + AVL-balanced augmented `IntervalTree` ($O(\log W + M)$) + zero-allocation single-event `publish()` fast path — delivering **5.99x** higher write/delivery throughput and **3.78x** lower p99 latency under **5,000 active prefix watchers** at high write rates (and **+22.7%** even under strict Darwin `F_FULLFSYNC`), with 0 dropped and 0 out-of-order events.
  - Added Prometheus metrics `kvox_watch_unsynced_watchers`, `kvox_watch_slow_recoveries_total`, `kvox_wal_fsync_duration_seconds_bucket` (10-bucket atomic histogram in `kvox-storage/src/wal.rs`), and `kvox_request_duration_seconds_bucket{op="range|put|txn"}`.
- **Transparent Zero-Code CURP 1-RTT Accelerator (`kvox proxy`, `kvox-server/src/proxy.rs`)**:
  - Added `kvox proxy` subcommand exposing 100% standard etcd v3 gRPC (plaintext and TLS/mTLS) plus `/health`, `/version`, `/metrics` so any unmodified `etcdctl`, Go `clientv3`, or `kube-apiserver` gains CURP 1-RTT WAN acceleration without changing a single line of client code.
  - Maintains automatic `Curp.FetchCluster` topology discovery & leader-failover routing; transparently broadcasts `Put`, `DeleteRange`, and write `Txn`s via parallel CURP 1-RTT fast path (with atomic pre-apply speculative evaluation on `RaftDriver` and seamless `WaitSynced` fallback on key conflict or witness miss) and transparently forwards `Range`, `Watch`, `Lease`, `Maintenance`, `Cluster`, and `Auth` RPCs.
  - Verified with **unmodified official Go `benchmark` and `etcdctl`** under 40ms WAN RTT (`scripts/test-proxy-wan.sh` / `make proxy-wan`): **2.11x** write QPS (`151.3` vs `71.8` QPS) and **-52.6%** avg latency (`52.5ms` vs `110.7ms`, `99.75%` CURP fast path).
- **Enterprise mTLS Certificate CN Auto-Mapping to RBAC & Auth Migration (`tls.rs`, `h2grpc.rs`, `node.rs`, `auth.rs`, `migrate.rs`)**:
  - Implemented pure-Rust zero-unsafe ASN.1 DER X.509 Subject `CommonName (CN)` extraction (`extract_cert_common_name`) bound to connection context on mTLS accept; when `--client-cert-auth` and Auth/RBAC are both enabled and no Bearer token is sent, requests automatically authenticate as the certificate `CN` user (zero hot-path overhead when Auth is disabled).
  - Follower-to-leader forwarding preserves client mTLS CN identity securely by minting short-lived cluster-signed HMAC tokens (`AuthState::mint_cert_token`), ensuring identical RBAC enforcement on both leader and followers.
  - Enhanced `kvoxutl migrate` with `--include-auth` (plus auto-detection when source `AuthStatus.enabled == true`) to migrate Users, Roles, and Permissions into `KSDB` snapshots or online targets with clear verification summaries.
- **Zero-Friction Distribution, Production Helm Chart & Observability Suite**:
  - Added `.github/workflows/release.yml` for automated `v*` tag releases: cross-compiled `linux-x86_64`, `linux-aarch64`, and `darwin-aarch64` `.tar.gz` archives + `SHA256SUMS.txt` on GitHub Releases and multi-arch `ghcr.io/spoonnotfound/kvox` (`runtime` & `distroless`) container images.
  - Added production Kubernetes Helm Chart (`charts/kvox/`: 3-replica StatefulSet, Headless & Client Services, optional mTLS & cert-manager `Certificate` resources, `PodDisruptionBudget`, Prometheus `ServiceMonitor`, `RollingUpdate` strategy) and DNS-resolving `--peers` parsing (`ToSocketAddrs` fallback in `config.rs`).
  - Added ready-to-import `deploy/grafana-dashboard.json` (18 panels covering QPS, p99/p999, WAL fsync latency, CURP 1-RTT hit rate, LeaseRead hit rate, cold/hot MVCC memory, Watch unsynced/fan-out, and TLS reloads) and `deploy/prometheus-alerts.yml` (9 production alert rules).
  - Added `kvox-bench prefix-watch` and `kvox-bench watch-backpressure` commands plus Sections 17–19 of `scripts/test-etcdctl-compat.sh`.

### Fixed
- Replaced deprecated `AtomicU64::fetch_update` in `crates/kvox-storage/src/cold_log.rs` with a standard `compare_exchange_weak` CAS loop for clean zero-warning compilation across MSRV 1.85 through Rust 1.98+.
- Upgraded `.github/workflows/ci.yml` to Node 24 compatible GitHub Actions (`actions/checkout@v7`, `docker/setup-buildx-action@v4`, `docker/build-push-action@v7`, `Swatinem/rust-cache@v2`), added `helm-lint` CI gate, and moved `macos-latest` to manual `workflow_dispatch` so private-repo macOS runner queuing timeouts never fail core Linux CI.

## [0.4.0] - 2026-12-10

### Added
- **Linux Native High-Performance Storage Primitives (`kvox-storage/src/fsync.rs`)**:
  - Real `libc::fallocate(fd, 0, 0, size)` WAL segment preallocation on Linux (with `EINTR` retry and safe `EOPNOTSUPP`/`ENOSYS`/`EINVAL` fallback to `posix_fallocate` and `set_len`, preserving real `ENOSPC`/`EIO` errors) to eliminate ext4/xfs sparse-file metadata flushes during `fdatasync`.
  - Real `libc::posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED)` page-cache eviction in `set_nocache` plus post-sync eviction calls in `SnapshotStore`, `DiskColdLog`, and WAL background segment preallocation.
  - Preserved workspace-wide `#![deny(unsafe_code)]` with strictly isolated, safety-commented syscall wrappers in `fsync.rs`.
- **Zero-Downtime TLS / mTLS Certificate & CA Bundle Hot Reload (`kvox-server/src/tls.rs`, `h2grpc.rs`, `peer.rs`, `node.rs`)**:
  - Added `ReloadableTlsAcceptor` and `ReloadableTlsConnector` backed by periodic mtime + SHA-256 content-digest polling (`--tls-reload-interval-secs`, default 2s) and Unix `SIGHUP` reload triggers.
  - Atomically reloads server certificates, private keys, and mTLS trusted CA bundles for both client gRPC and internal Raft peer transport (plus follower-to-leader forwarding channel eviction), keeping active connections uninterrupted while new handshakes immediately enforce rotated credentials.
  - Atomic validation rejects partial/mismatched mid-rotation files safely without disturbing active TLS configuration.
  - Added `kvox_tls_reloads_total` Prometheus metric and both unit + 3-node multi-process `SIGHUP` E2E hot-reload tests.
- **Painless Live Migration from Stock Go `etcd` (`kvoxutl migrate`)**:
  - Added `kvoxutl migrate --from-endpoints <etcd_eps> [--cacert/--cert/--key] [--user user:pass] [--page-size N] [--out <snapshot.ksdb>] [--to-endpoints <target_eps>]`.
  - Uses `Maintenance.Status` + active `Lease` inspection + consistent MVCC revision-pinned paginated `KV.Range` (`sort_order=ASCEND`, cursor `last_key || 0x00`) to export a verified 512-byte-aligned + SHA-256 `KSDB` v1 snapshot directly restorable via `kvoxutl snapshot restore`.
  - Verified end-to-end against a live 3-node Go `etcd v3.7.4` cluster → `kvoxutl migrate` → `kvoxutl snapshot restore` → 3-node `kvox` cluster with 100% key/value/count byte equality.
- **Zero-Overhead Lightweight Auth / RBAC Core Subset**:
  - Single `AtomicBool` hot-path gate (`is_auth_enabled`) guarantees zero performance regression and zero extra heap allocation when Auth is disabled (default).
  - Raft-replicated Auth/RBAC state machine (`AuthEnable`, `AuthDisable`, `AuthStatus`, `Authenticate`, `UserAdd`, `UserGet`, `UserList`, `UserDelete`, `UserChangePassword`, `UserGrantRole`, `UserRevokeRole`, `RoleAdd`, `RoleGet`, `RoleList`, `RoleDelete`, `RoleGrantPermission`, `RoleRevokePermission`) persisted in WAL and backward-compatible `MVCP`/`MVC2`/`MVD2` snapshots.
  - Standard `PBKDF2-HMAC-SHA256` password hashing (100,000 iterations via `ring`, hashed prior to Raft proposal) and cluster-wide `ring::hmac` HMAC-SHA256 signed Bearer tokens (`token` and `Authorization: Bearer` headers) with constant-time verification and merged-interval RBAC prefix/range checking.
- **Open-Source Release & Reproducibility Infrastructure**:
  - Aligned workspace and binary versions (`kvox --version`, `kvoxutl --version`) to `0.4.0` with complete `Cargo.toml` metadata.
  - Added standard `LICENSE` (Apache-2.0), `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`.
  - Added `scripts/bootstrap-tools.sh` + `make bootstrap` for one-click cross-platform (`darwin`/`linux`, `amd64`/`arm64`) binary setup.
  - Added multi-stage production `Dockerfile` (`debian:bookworm-slim` + `distroless` target) and `deploy/docker-compose.yml` + `deploy/prometheus.yml` for one-command local 3-node cluster + Prometheus metrics.
  - Added `.github/workflows/ci.yml` covering Linux (`ubuntu-latest`) and macOS (`macos-latest`) verification gates.

### Fixed
- Preferred advertised `--peers` client address when announcing member attributes if `--listen-client-addr` is bound to an unspecified wildcard address (`0.0.0.0` / `::`), ensuring clean containerized / Docker / Kubernetes deployments.
- Made `scripts/bench-vs-etcd.sh` host hardware detection portable across both macOS and Linux.

## [0.3.0] - 2026-12-10

### Added
- Dynamic single-step Raft §4.1 membership changes (`MemberList`, `MemberAdd`, non-voting `Learner` catch-up via automatic `InstallSnapshot`, `MemberRemove`, `MemberPromote`, `MemberUpdate`) and smooth leadership transfer (`Maintenance.MoveLeader` + `TimeoutNow` + post-read `LeaseRead` barrier).
- Full-link pure-`rustls` (`ring`) Client TLS/mTLS and internal Raft Peer TLS/mTLS (zero OpenSSL).
- Streaming `Maintenance.Snapshot` compatible with `etcdctl snapshot save` (512-byte aligned `KSDB` v1 + trailing SHA-256) and `kvoxutl snapshot status` / `kvoxutl snapshot restore` offline disaster recovery CLI.
- Strict CRC32C silent bit-rot startup refusal across WAL, Snapshots, and closed ColdLog segments.
- Expanded deterministic simulation test suite to 1,070+ chaos seeds and added real multi-process chaos lifecycle linearizability testing (`make chaos`).

## [0.2.0] - 2026-12-10

### Added
- Hybrid cold/hot tiered MVCC storage (`DiskColdLog` with bounded LRU cache, `mimalloc`, crash-atomic two-phase `Defragment`, staggered incremental Full+Delta snapshots, `IoPacer`).
- Backend quota enforcement (`--quota-backend-bytes`) with replicated `NOSPACE` alarm and auto-disarm after `Compact` + `Defragment`.
- Full Kubernetes `kube-apiserver v1.37.0` compatibility (`RangeStream`, RFC 7540 multi-MiB HTTP/2 flow control, Watch `fragment` & `progress_notify`, HTTP/1.1 & HTTP/2 `/health`/`/version`/`/metrics`).

## [0.1.0] - 2026-12-10

### Added
- Initial release of `kvox`: etcd v3 wire-compatible distributed MVCC KV store engineered in Rust with Sans-IO Pipelined Raft, monotonic 0-RTT `LeaseRead`, CURP 1-RTT WAN fast path, preallocated `F_FULLFSYNC` Group-Commit WAL, and custom zero-allocation HTTP/2 + HPACK gRPC server.
