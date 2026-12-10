# Changelog

All notable changes to `retcd` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-10

### Added
- **Linux Native High-Performance Storage Primitives (`retcd-storage/src/fsync.rs`)**:
  - Real `libc::fallocate(fd, 0, 0, size)` WAL segment preallocation on Linux (with `EINTR` retry and safe `EOPNOTSUPP`/`ENOSYS`/`EINVAL` fallback to `posix_fallocate` and `set_len`, preserving real `ENOSPC`/`EIO` errors) to eliminate ext4/xfs sparse-file metadata flushes during `fdatasync`.
  - Real `libc::posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED)` page-cache eviction in `set_nocache` plus post-sync eviction calls in `SnapshotStore`, `DiskColdLog`, and WAL background segment preallocation.
  - Preserved workspace-wide `#![deny(unsafe_code)]` with strictly isolated, safety-commented syscall wrappers in `fsync.rs`.
- **Zero-Downtime TLS / mTLS Certificate & CA Bundle Hot Reload (`retcd-server/src/tls.rs`, `h2grpc.rs`, `peer.rs`, `node.rs`)**:
  - Added `ReloadableTlsAcceptor` and `ReloadableTlsConnector` backed by periodic mtime + SHA-256 content-digest polling (`--tls-reload-interval-secs`, default 2s) and Unix `SIGHUP` reload triggers.
  - Atomically reloads server certificates, private keys, and mTLS trusted CA bundles for both client gRPC and internal Raft peer transport (plus follower-to-leader forwarding channel eviction), keeping active connections uninterrupted while new handshakes immediately enforce rotated credentials.
  - Atomic validation rejects partial/mismatched mid-rotation files safely without disturbing active TLS configuration.
  - Added `retcd_tls_reloads_total` Prometheus metric and both unit + 3-node multi-process `SIGHUP` E2E hot-reload tests.
- **Painless Live Migration from Stock Go `etcd` (`retcdutl migrate`)**:
  - Added `retcdutl migrate --from-endpoints <etcd_eps> [--cacert/--cert/--key] [--user user:pass] [--page-size N] [--out <snapshot.rsdb>] [--to-endpoints <target_eps>]`.
  - Uses `Maintenance.Status` + active `Lease` inspection + consistent MVCC revision-pinned paginated `KV.Range` (`sort_order=ASCEND`, cursor `last_key || 0x00`) to export a verified 512-byte-aligned + SHA-256 `RSDB` v1 snapshot directly restorable via `retcdutl snapshot restore`.
  - Verified end-to-end against a live 3-node Go `etcd v3.7.4` cluster → `retcdutl migrate` → `retcdutl snapshot restore` → 3-node `retcd` cluster with 100% key/value/count byte equality.
- **Zero-Overhead Lightweight Auth / RBAC Core Subset**:
  - Single `AtomicBool` hot-path gate (`is_auth_enabled`) guarantees zero performance regression and zero extra heap allocation when Auth is disabled (default).
  - Raft-replicated Auth/RBAC state machine (`AuthEnable`, `AuthDisable`, `AuthStatus`, `Authenticate`, `UserAdd`, `UserGet`, `UserList`, `UserDelete`, `UserChangePassword`, `UserGrantRole`, `UserRevokeRole`, `RoleAdd`, `RoleGet`, `RoleList`, `RoleDelete`, `RoleGrantPermission`, `RoleRevokePermission`) persisted in WAL and backward-compatible `MVCP`/`MVC2`/`MVD2` snapshots.
  - Standard `PBKDF2-HMAC-SHA256` password hashing (100,000 iterations via `ring`, hashed prior to Raft proposal) and cluster-wide `ring::hmac` HMAC-SHA256 signed Bearer tokens (`token` and `Authorization: Bearer` headers) with constant-time verification and merged-interval RBAC prefix/range checking.
- **Open-Source Release & Reproducibility Infrastructure**:
  - Aligned workspace and binary versions (`retcd --version`, `retcdutl --version`) to `0.4.0` with complete `Cargo.toml` metadata.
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
- Streaming `Maintenance.Snapshot` compatible with `etcdctl snapshot save` (512-byte aligned `RSDB` v1 + trailing SHA-256) and `retcdutl snapshot status` / `retcdutl snapshot restore` offline disaster recovery CLI.
- Strict CRC32C silent bit-rot startup refusal across WAL, Snapshots, and closed ColdLog segments.
- Expanded deterministic simulation test suite to 1,070+ chaos seeds and added real multi-process chaos lifecycle linearizability testing (`make chaos`).

## [0.2.0] - 2026-12-10

### Added
- Hybrid cold/hot tiered MVCC storage (`DiskColdLog` with bounded LRU cache, `mimalloc`, crash-atomic two-phase `Defragment`, staggered incremental Full+Delta snapshots, `IoPacer`).
- Backend quota enforcement (`--quota-backend-bytes`) with replicated `NOSPACE` alarm and auto-disarm after `Compact` + `Defragment`.
- Full Kubernetes `kube-apiserver v1.37.0` compatibility (`RangeStream`, RFC 7540 multi-MiB HTTP/2 flow control, Watch `fragment` & `progress_notify`, HTTP/1.1 & HTTP/2 `/health`/`/version`/`/metrics`).

## [0.1.0] - 2026-12-10

### Added
- Initial release of `retcd`: etcd v3 wire-compatible distributed MVCC KV store engineered in Rust with Sans-IO Pipelined Raft, monotonic 0-RTT `LeaseRead`, CURP 1-RTT WAN fast path, preallocated `F_FULLFSYNC` Group-Commit WAL, and custom zero-allocation HTTP/2 + HPACK gRPC server.
