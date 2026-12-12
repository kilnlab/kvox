# Changelog

All notable changes to `kvox` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.0] - 2026-12-12

### Added
- **Pure-Rust AES-256-GCM Encryption-at-Rest & Zero-Downtime Key Rotation (`kvox-storage/src/crypto.rs`, `wal.rs`, `cold_log.rs`, `snapshot.rs`, `kvox-server/src/snapshot_io.rs`, `tls.rs`)**:
  - Added optional Kubernetes `EncryptionConfiguration`-compatible envelope encryption (`--encryption-config <yaml>`) powered by `ring::aead::AES_256_GCM` (100% safe Rust, zero `unsafe`, zero OpenSSL) supporting multi-KeyID rings (`providers[0]` active write key, remaining providers historical read keys) and `identity` plaintext migration/rollback.
  - Covers every persistence surface with domain-separated AAD and unique 96-bit CSPRNG+counter nonces: WAL entry frames (`.wal`), ColdLog value & history blocks (`.vlog`), local full/delta snapshots (`MVC4`/`MVD2`), and `kvoxutl` offline `KSDB` v2 backups.
  - Strictly fail-closed on 1-byte ciphertext tamper, missing KeyID, missing config, or wrong key with clear diagnostics; zero heap allocations and zero overhead when disabled.
  - Supports zero-downtime online key rotation via `SIGHUP` / SHA-256 config watcher (`spawn_security_hot_reloader`, `kvox_encryption_key_rotations_total`), paired with `Compact + Defragment + Snapshot` rewriting so retired keys can be deleted cleanly before restart.
  - Verified on real 3-node Linux 6.6 XFS (`fdatasync` + AMD EPYC AES-NI): **`-0.20%` to `-0.63%`** `Put c=256` overhead (`95,043` vs `95,436` QPS, well inside `≤ 5%`), **`0%`** `Range` read degradation, **0 plaintext occurrences** across `.wal`/`.vlog`/`.snap`/`.ksdb` (`make compat` §27), and **100-seed encryption/rotation/bitflip DST** (`1,200` bitflips rejected, `600` rotations, 0 violations).
- **6-Parser Million-Input Fuzzing Suite & Permanent Regression Corpus (`fuzz/`, `crates/kvox-server/tests/parser_fuzz_regression.rs`, `make fuzz`)**:
  - Added dual-mode structured/mutated fuzz harnesses (`cargo +nightly fuzz` targets in `fuzz/fuzz_targets/` + stable-Rust `make fuzz` / `make check` regression suite) across all 6 parsers exposed to untrusted input: HTTP/2 frames & state machine (`h2core/frames.rs`), RFC 7541 dynamic HPACK + Huffman (`hpack.rs`), zero-alloc `fast_proto` `RangeRequest` (`h2grpc/fast_proto.rs`), `KVPX` Peer Wire v2 (`kvox-consensus/src/wire.rs`), WAL frame recovery (`kvox-storage/src/codec.rs`), and pure-Rust ASN.1 DER X.509 `CommonName` extraction (`kvox-server/src/tls.rs`).
  - Verified **≥ 1,000,000 inputs per target (6,000,000 total)** on both macOS and Linux x86_64 with **0 panics, 0 OOMs, 0 infinite loops, and 0 integer overflows**, locking high-coverage boundary corpora permanently into `make check`.
- **SRE Offline Diagnostics (`kvoxutl inspect`/`verify`), Quorum-Safe `defrag --cluster` & JSONL Security Audit Log (`kvox-server/src/inspect.rs`, `audit.rs`, `bin/kvoxutl.rs`)**:
  - `kvoxutl inspect --data-dir <dir> [--encryption-config] [--top N] [--prefix-depth D] [--json]`: 100% read-only offline analysis of WAL/ColdLog/Snapshot revision ranges, CRC32C/AEAD health, KeyID distribution, and Top-N key-prefix storage breakdown.
  - `kvoxutl verify --data-dir <dir> [--encryption-config]`: full-disk CRC32C / AEAD / snapshot-chain consistency verification returning exact exit code `0` (healthy) or non-zero (corrupted/key mismatch).
  - `kvoxutl defrag --endpoints ... --cluster`: quorum-safe orchestrated cluster defragmentation executing **Followers first and Leader last**, aborting immediately on any single-node failure.
  - Optional non-blocking bounded-channel JSONL security audit log (`--audit-log-path`, `--audit-log-max-mb`, disabled by default with zero hot-path overhead) recording Auth login success/failure, RBAC denials, User/Role changes, Member changes, `MoveLeader`, `Defragment`, `Snapshot`, and encryption key rotation with automatic size rotation (`.jsonl.1`..`.10`) and strict zero-secret redaction (never logs passwords, keys, or Bearer tokens).
  - Added `make compat` §28 verifying `kvoxutl inspect`/`verify`/`defrag --cluster` and real 1 MiB audit log rotation + redaction (`10,032` valid JSONL events, `0` secret/token leaks).
- **`kvox proxy` Watch Coalescing, Bounded `gzip` Watch Bridge & `grpc.rs` 10-Submodule Decomposition (`proxy_watch.rs`, `h2core/bridge.rs`, `grpc/`)**:
  - Implemented zero-loss same-prefix Watch Coalescing in `kvox proxy`: coalesces downstream watchers with identical `(WatchPrincipal, key, range_end, filters, prev_kv, fragment)` onto a single upstream Watch stream with automatic `last_rev + 1` failover resumption, authoritative compaction cancellation propagation, strict RBAC identity isolation (different Bearer tokens / cert CNs never share streams), and Prometheus metrics (`kvox_proxy_watch_*`).
  - Verified on macOS and Linux (`make proxy-wan` §D): **1,000 downstream watchers → `1` backend active watcher** (**1,000× compression**, gate `≥ 200×`) with 25,000/25,000 events delivered lossless (`err=0`).
  - Implemented bounded `flate2` `gzip` Watch frame decoding in `h2core/bridge.rs` (guarded against zip-bombs via `max_request_bytes`), eliminating the final non-intentional `unimplemented!`.
  - Split the final monolithic file `crates/kvox-server/src/grpc.rs` (~4,745 LOC) into 10 focused submodules under `crates/kvox-server/src/grpc/{mod,kv,watch,lease,cluster,maintenance,auth,curp,lock_election,tests}.rs`.
- **Real Linux 6.6 XFS Kernel/cgroup v2 Verification, CI `k8s-e2e` Gate & Helm Chart `0.7.0`**:
  - Verified end-to-end on real Linux 6.6.119 XFS (`4C AMD EPYC`, `rustc 1.95.0`): `strace` kernel proof (`fallocate` 100% non-sparse, `48` `fdatasync`, `0` `.wal`/`.vlog` `fsync`, `10` `POSIX_FADV_DONTNEED`), real cgroup v2 hard memory ceiling (`MemoryMax=256M` & `MemoryMax=96M`, `MemorySwapMax=0`, `oom_kill == 0`, `PagedIndex` spilling + proactive `NOSPACE` self-healing), `h2spec 147/147` Plaintext & TLS, `make sim` **1,920/1,920 seeds**, `make compat` §1–§28, `make chaos` Phase A–D, `make k8s` (`kube-apiserver v1.37.0`), `make proxy-wan`, and refreshed authoritative Linux `v0.7.0` benchmarks in `BENCHMARK_REPORT.md` §8 (3-node Follower `ReadIndex` **1.17M QPS**, `Put c=512` **115.2k QPS** [**5.02×** `etcd`], Full mTLS `Range` **274.8k QPS** [**17.58×** `etcd`], post-load RSS **-53.4%** vs `etcd`).
  - Added dedicated `k8s-e2e` GitHub Actions job (`ubuntu-latest`, caching `kube-apiserver v1.37.0` & `kubectl`) to `.github/workflows/ci.yml`.
  - Upgraded `charts/kvox/` to `0.7.0` with `encryption` Secret mounting, `auditLog` configuration (compatible with `readOnlyRootFilesystem: true`), and optional `backupCronJob` template (`kvoxutl migrate` + retention pruning), verified via `make helm-lint`.

### Fixed
- **DoS Panic on Multi-Byte UTF-8 `grpc-timeout` (`h2grpc/mod.rs`)**: Added `!s.is_ascii()` validation before `split_at(s.len() - 1)` in `parse_grpc_timeout` (caught during 6-parser fuzz audit).
- **DoS Instant Overflow Panic on Extreme `grpc-timeout` (`h2core/frames.rs`)**: Clamped `grpc-timeout` to 1 year and switched to `Instant::checked_add` (caught during 6-parser fuzz audit).
- **Historical Watch Compaction Bypass in `kvox proxy` (`proxy_watch.rs`)**: Ensured `start_revision > 0` always hits the backend authoritatively so compacted revisions return etcd's exact 2-frame `created` + `canceled(compact_revision)` sequence rather than serving stale ring-buffer entries.
- **Rust 1.95 Clippy Compliance & Root-Safe WAL Poison Test**: Resolved `clippy::collapsible_match` and `clippy::result_large_err` lints on Rust 1.95.0 (`wal.rs`, `config.rs`, `h2core/{bridge,frames}.rs`), and hardened `test_p0_wal_persist_failure_poisons_node_fail_closed` with directory blockers (`EISDIR`) so it passes reliably under both root (`CAP_DAC_OVERRIDE`) and non-root Linux environments.

## [0.6.0] - 2026-12-12

### Added
- **R16 `h2spec 146/146`-Certified Zero-Mutex HTTP/2 Engine, Follower `ReadIndex` & Binary `PeerForward` (`kvox-server/src/h2core/`, `h2grpc/`, `hpack.rs`, `node/`, `kvox-consensus/src/raft/`, `kvox-mvcc/src/store/`)**:
  - Built a dedicated single-task, zero-mutex HTTP/2 + full RFC 7541 dynamic HPACK/Huffman engine (`h2core/` + `hpack.rs`) certified **146/146 passed (0 skipped, 0 failed)** under `h2spec --strict` in both Plaintext (h2c) and TLS (h2 ALPN), wired as a mandatory CI gate (`make h2spec`, `scripts/test-h2spec.sh`, `.github/workflows/ci.yml`).
  - Features dynamic HPACK header/trailer priming, 256 KiB coalesced writes, RFC 7540 §8.1 early abort draining, `PendingReadBatch` (1 `Arc<ReadBatchSlot>` per read wave with zero-alloc `SmallVec<[u8; 64]>` single-key fast path), zero-copy `MvccStore::fast_range_with` + `encode_range_slices_into` streaming K8s `LIST`, native batched Watch streaming, CVE-2023-44487 Rapid Reset & `CONTINUATION` flood guards, up-front 5-byte `InFlightByteLimiter` admission, and clean `tonic::Routes` bridging for gzip/streaming/control-plane RPCs with unified `KvoxNode` RBAC.
  - Added **Raft §6.4 Local Follower `ReadIndex`** (`PEER_FEAT_FOLLOWER_READ_INDEX`) and **Zero-Copy Binary `PeerForward`** (`PEER_FEAT_PEER_FORWARD`) over `KVPX` Wire v2 with dynamic cross-version capability negotiation: Voting Followers batch linearizable reads locally (including Auth/RBAC-enabled clusters with strict post-`applied_index >= read_index` RBAC re-verification), scaling 3-node cluster linearizable reads to **1.55M–1.57M QPS** with zero cross-node payload forwarding; Follower writes forward over the persistent binary peer channel with Leader `auth_rev` + `last_proposed_auth_index` linearizability guards and automatic `tonic` fallback on concurrent Auth mutations or legacy pre-R16 peers.
  - Added 1-thread isolated Raft runtime (`raft_rt`), Leader zero-double-decode `StateMachineCommand` caching (**4.32×** higher fast-disk CPU write ceiling: `171.2k / 177.3k QPS` on `--wal-sync-mode=fsync`), and self-healing concurrent disjoint CURP speculative revision tracking (`unapplied_rev_deltas`), restoring **99.75% (`399/400`)** CURP 1-RTT fast-path hit rate (**2.04×–2.09× QPS**) on unmodified Go `benchmark` via `kvox proxy`.
  - Added 5 R16 Prometheus metrics (`kvox_follower_read_index_total`, `kvox_peer_forward_writes_total`, `kvox_h2_active_connections`, `kvox_h2_active_streams`, `kvox_h2_rapid_reset_rejected_total`), 2 new Grafana dashboard panels (20 total in `deploy/grafana-dashboard.json`), and the `KvoxH2RapidResetAttack` alert rule (10 rules in `deploy/prometheus-alerts.yml`).
  - Expanded deterministic chaos simulation (`kvox-sim`) to **1,820 seeds** (adding 150 Follower `ReadIndex` chaos seeds + 150 concurrent OOO CURP + Follower read seeds + real-WAL/Follower-clock-jump/Auth/Watch/Lease seeds, 0 violations) and added `make compat` §25–§26 (adversarial RBAC & HTTP/2 Rapid Reset/HPACK/flow-control barrage).
  - Decomposed oversized monolith source files into focused submodules (`raft/`, `store/`, `h2grpc/`, `h2core/`, `node/`) and removed 6 unused direct workspace dependencies for clean zero-warning compilation through Rust 1.100+.
- **Zero-Config OOM-Proof Adaptive Storage & Hybrid PagedIndex (`kvox-storage/src/sys.rs`, `kvox-mvcc/src/paged.rs`, `store/`)**:
  - Automatic startup detection of available container/host RAM across Linux cgroup v2 (`/sys/fs/cgroup/.../memory.max`), cgroup v1 (`memory.limit_in_bytes`), and macOS/Linux physical RAM (`default_memory_budget_bytes` = 62% of effective limit), paired with continuous 500ms live footprint tracking (`ri_phys_footprint` on macOS, `/proc/self/statm` on Linux) and `mimalloc` fast page return (`mi_option_purge_delay = 50ms` + `mi_collect(true)` on aggressive pressure relief/defrag).
  - Bounded 64-shard hot-key point cache (`point_cache_max_bytes` = 20% of budget) preserving ~950k QPS hot-key reads while evicting cold entries safely to the ordered index; pressure-driven `0 B` value spilling above 50% budget; **Hybrid Disk-Paged Ordered Index** (`PagedIndex`: sorted 16 KiB SST blocks on `ColdBackend` + fixed-capacity userspace Block Cache, `pread` on demand) above 65% budget; and fail-closed `NOSPACE` write rejection above 85% budget (always permitting `Range`/`Delete`/`Compact`/`Defragment` for self-healing, with auto-disarm below 72% or empty store).
- **Closed All 6 Remaining OOM / Deadlock / Drift Paths (Default Built-In)**:
  1. **`RaftLog` Dual Entry+Byte Threshold & WAL `pread` Eviction (`kvox-consensus/src/log.rs`, `kvox-storage/src/wal.rs`, `node.rs`)**: Snapshots & WAL compaction now trigger on `entries >= snapshot_entries || raft_log_bytes >= snapshot_bytes` (default **64 MiB**), eliminating multi-GiB RAM blowup under 1 MiB objects; persisted+applied cold log payloads are evicted immediately from RAM and hydrated transparently via `WalEntryReader::read_entry_data` (`pread`).
  2. **End-to-End O(64 KiB) Streaming Snapshots, Backup & `InstallSnapshot` (`snapshot.rs`, `store.rs`, `snapshot_io.rs`, `node.rs`, `wire.rs`)**: Local full snapshots (`MVC3`), `Maintenance.Snapshot` (`MVCS` -> `KSDB` v1), and Raft `InstallSnapshotChunkReq` all stream through fixed 64–128 KiB buffers with incremental CRC32C & SHA-256 and synchronous `SnapshotPointInTime` pinning (`begin_snapshot`).
  3. **Zero Unbounded Internal Channels + Global Byte Admission Control (`node.rs`, `peer.rs`, `h2grpc.rs`, `proxy.rs`, `resource.rs`)**: Eliminated every `mpsc::unbounded_channel` / `crossbeam_channel::unbounded` across the workspace; added `InFlightByteLimiter` enforced incrementally even during multi-frame HTTP/2 DATA buffering (fast-fail `RESOURCE_EXHAUSTED`), drop-oldest bounded `PeerOutQueue` (32 MiB cap), and 32 MiB slow-client `GOAWAY(ENHANCE_YOUR_CALM)` disconnect.
  4. **Real `statvfs` Disk Watermark Guard & Emergency Self-Healing Reserve (`resource.rs`, `sys.rs`, `node.rs`)**: Probes real filesystem free space (`adaptive_disk_min_free_bytes = min(10%, 512 MiB)`) with up to 16 MiB emergency ballast released during `Defragment` so nodes proactively activate `NOSPACE` before disk full and self-heal via `Compact + Defragment` without disk resize.
  5. **Request Size Cap, Non-Streaming `Range` Fuse, `RLIMIT_NOFILE` Connection Cap & Single-Pump Multiplexed Watch (`h2grpc.rs`, `store.rs`, `grpc.rs`, `watch.rs`)**: Default `--max-request-bytes` (10 MiB), multi-key non-streaming `Range` byte fuse guiding pagination/`RangeStream`, `RLIMIT_NOFILE`-adaptive `max_client_conns`, global/per-stream Watch quotas (`100,000` / `4,096`), and single multiplexed `StreamMap` Watch event pump per HTTP/2 stream (eliminating per-Watcher `tokio::spawn`).
  6. **Adaptive `LeaseRead` Clock Health Self-Check (`raft.rs`, `node.rs`)**: Continuously checks monotonic vs wall-clock jumps, peer echo clock drift (>5%), and sustained quorum RTT spikes (`high_rtt_streak >= 3`), seamlessly degrading to Batched `ReadIndex` under instability and recovering to 0-RTT `LeaseRead` after sustained healthy heartbeats.
- **Zero-Error Rolling Hot Upgrade & Production 1:1 `etcd` Drop-In**:
  - Automatic `SIGTERM`/`SIGINT` `MoveLeader` handoff (`prepare_graceful_shutdown` + `RaftCore::best_transfer_target`) paired with **gRFC A9 two-phase HTTP/2 `GOAWAY(2^31-1) + PING` → `PING ACK` → `GOAWAY(last_stream_id)`** draining, `/livez` & `/readyz` probes, and Helm Chart `0.6.0` StatefulSet probes/grace periods — verified with **0 client errors, 0 linearizability violations** across node-by-node `SIGTERM` rolling restart (`make chaos` Phase C).
  - Explicit Peer Wire Protocol v2 Handshake (`KVPX` magic + version + `FEAT_STREAM_SNAPSHOT` / `FEAT_CLOCK_TELEMETRY` capability flags) with transparent backward-compatible fallback to v0.5.0 framing (`wire.rs`, `peer.rs`).
  - Server-side auto-compaction (`--auto-compaction-mode` `periodic`/`revision` + `--auto-compaction-retention`) driven consistently through Raft by the Leader (`node.rs`, `config.rs`).
  - Native `etcd` CLI flag aliases (`--listen-client-urls`, `--advertise-client-urls`, `--listen-peer-urls`, `--initial-advertise-peer-urls`, `--initial-cluster`, `--initial-cluster-token`, `--snapshot-count`, `--max-request-bytes`, `--auto-compaction-*`), `ETCD_*` env vars, and `--config-file` YAML config (100% backward compatible with `kvox` flags).
- **Near-Zero-Downtime Live Migration (`kvoxutl mirror`, `kvox-server/src/mirror.rs`)**:
  - Added `kvoxutl mirror --from-endpoints <go-etcd> --to-endpoints <kvox> [--cacert/--cert/--key] [--user] [--include-auth] [--verify]`: paginated consistent initial sync at `snap_rev` (including leases & Auth/RBAC) followed immediately by continuous live `Watch` streaming from `snap_rev + 1` with real-time `lag_revisions` / sync rate reporting and `--verify` bidirectional byte-for-byte + SHA-256 verification.
- **Expanded 1,281-Seed Chaos DST & Destructive E2E Verification**:
  - Expanded `kvox-sim` to **1,281 seeds** (adding byte-threshold large-value snapshot + `PagedIndex` pressure, adaptive `LeaseRead` extreme-drift auto-degradation, combined memory-redline `NOSPACE` crash recovery, and regression seed 3028).
  - Added `kvox-bench oom-stress`, `make compat` Sections 20–24 (constrained-memory OOM immunity, `statvfs` disk watermark self-healing, `revision`/`periodic` auto-compaction, native `etcd` YAML/`ETCD_*` drop-in boot, and live Go `etcd` continuous writes → `kvoxutl mirror --include-auth --verify`), and `make chaos` Phase C (strict 0-error `SIGTERM` rolling hot upgrade).

### Fixed
- **Crash-Atomic `restore_snapshot_reader` Cold-Segment Safety (`kvox-mvcc/src/store.rs`)**: Preserved pre-existing cold segments under `pinned_snapshot_segs` union until the caller commits the new post-restore local snapshot (caught by DST seed 3028 under injected `ENOSPC`).
- **Raft `persisted_index` Safety Under `InstallSnapshot` `ENOSPC` (`kvox-consensus/src/raft.rs`)**: Prevented `handle_install_snapshot_req` and `skip > entries.len()` in `handle_append_entries_req` from advancing or advertising `persisted_index` before WAL/snapshot persistence succeeds.
- **Exact Point-In-Time Streaming Snapshot Alignment (`kvox-mvcc/src/store.rs`, `node.rs`)**: Added synchronous `MvccStore::begin_snapshot` (`SnapshotPointInTime`) plus `fetch_min` concurrent pin narrowing and straddling-chunk decoding in `filter_history_at_rev`, eliminating state-machine drift when async streaming snapshots run alongside continuous writes.
- **WAL Drop/Reopen Race & Scratch Buffer Shrinking (`kvox-storage/src/wal.rs`)**: Joined background `kvox-wal-unlink`/`kvox-wal-prealloc` threads on `Wal::drop` and shrank `self.scratch` back to 256 KiB after multi-MiB batches.
- **Go `etcd` `RoleGet("root")` Empty-Key Replay & Negative CLI Quota Parsing (`migrate.rs`, `main.rs`)**: Handled Go `etcd`'s synthetic empty-key `root` permission cleanly during online Auth migration and enabled `allow_hyphen_values` on `--quota-backend-bytes -1`.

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
  - Added `.github/workflows/release.yml` for automated `v*` tag releases: cross-compiled `linux-x86_64`, `linux-aarch64`, and `darwin-aarch64` `.tar.gz` archives + `SHA256SUMS.txt` on GitHub Releases and multi-arch `ghcr.io/kilnlab/kvox` (`runtime` & `distroless`) container images.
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
