# `kvox` Architecture & Engineering Decision Log

> **Contract Lock-In (Phase 0 — Pre-Code Commitment)**  
> This document locks in system goals, boundaries, algorithmic and storage trade-offs, hardware-grounded durability parity, and anti-cheating acceptance criteria prior to writing implementation code.

---

## 1. System Goals & Scope Boundaries

### Core Objective
Design and build **`kvox`** from scratch in Rust: a production-grade, distributed, strongly consistent (linearizable) MVCC key-value store that is **wire-compatible with the etcd v3 gRPC core API subset** (`etcdserverpb` / `mvccpb`), engineered to dramatically outperform stock Go `etcd` (v3.7.4) on throughput, tail latency (p99/p999), WAN write latency, and memory efficiency under **strictly equivalent crash-recovery durability semantics**.

### Quantitative Delusional Targets (3-Node Cluster, Same Apple M1 8C/16GB Host)
Baseline control: Real stock Go **`etcd v3.7.4`** 3-node cluster, measured with official `etcd` `benchmark` binary and unified `kvox-bench` harness.
- **Linearizable `Range` QPS**: **5x–10x+** vs stock 3-node `etcd`.
- **High-concurrency `Put` QPS**: **3x–5x+** vs stock 3-node `etcd` under identical `F_FULLFSYNC` WAL durability.
- **Tail Latency (`p99` / `p999`)**: **≤ 1/3–1/5** of stock `etcd` on both reads and writes (zero GC stop-the-world pauses).
- **WAN Non-Conflicting Write Latency (30–50ms injected inter-node RTT)**: **~1 RTT** via CURP Fast Path (~**2x** faster than 2-RTT Raft).
- **Resource Efficiency**: Lower RSS memory and smaller tail-latency jitter during high-fanout Watch and Compaction.

### In-Scope API Subset (Wire-Compatible etcd v3 gRPC)
Verified against real `etcdctl v3.7.4`, Go `clientv3`, and official `benchmark`:
- **`etcdserverpb.KV`**: `Put`, `Range` (single key, prefix, half-open range, `limit`, `keys_only`, `count_only`, `sort_order`, `sort_target`, historical MVCC `revision`, `serializable`, default `linearizable`), `DeleteRange`, `Txn` (atomic `Compare` / `Success` / `Failure` with nested ops), `Compact`.
- **`etcdserverpb.Watch`**: bidirectional streaming `Watch` (create/cancel/progress request, single key & range/prefix, `start_revision` historical replay, `prev_kv`, `filters`, `progress_notify`, strict revision ordering).
- **`etcdserverpb.Lease`**: `LeaseGrant`, `LeaseRevoke`, `LeaseKeepAlive` (bidi stream), `LeaseTimeToLive`, `LeaseLeases`, plus leader-driven deterministic lease expiry triggering atomic key deletion and Watch `DELETE` events.
- **`etcdserverpb.Maintenance`** & **`etcdserverpb.Cluster`**: `Status` (`leader`, `raftTerm`, `raftIndex`, `raftAppliedIndex`, `dbSize`, `version`, `header.revision`), `HashKV`, `Cluster.MemberList`, and gRPC/HTTP health & Prometheus `/metrics`.
- **Native CURP Extension (`kvox.curp.Curp`)**: 1-RTT speculative fast-path proposal + `WaitSynced` slow-path fallback, consumed by `kvox-client` for WAN benchmarks and DST verification.

### Explicit Non-Goals (Historical v0.1 Scope — Superseded in v0.3–v0.6)
> **Note**: Auth/RBAC, full-link pure-`rustls` TLS/mTLS, `kvoxutl mirror`, and single-step Raft §4.1 membership/Learner promotion were subsequently implemented in v0.3–v0.6 (see Sections 8–13). See **Section 12.4** for the current, authoritative v0.6.0 non-goal boundaries.
- etcd v2 HTTP/JSON API.
- Auth / RBAC / TLS mTLS / gRPC-Gateway HTTP transcoding / Mirror proxy.
- Dynamic online cluster membership reconfiguration / Learner promotion (focused on 3-node static clusters with rock-solid safety and peak performance).

---

## 2. Hardware Physics & Darwin Durability Parity Verification (Anti-Cheating)

Before writing code, we audited stock **`etcd v3.7.4`** source (`server/storage/wal/wal.go`, `client/pkg/fileutil/sync_darwin.go`, `client/pkg/fileutil/preallocate_darwin.go`, and `go.etcd.io/bbolt@v1.5.0/boltsync_unix.go`) and microbenchmarked our Apple M1 APFS SSD:

| Component | Syscall on macOS (Darwin arm64) | Measured Avg Latency on Host |
|---|---|---|
| `etcd v3.7.4` WAL (`fileutil.Fdatasync`) | `fcntl(fd, F_FULLFSYNC)` + `F_PREALLOCATE` | **3.815 ms** (~262 barriers/s) |
| `bbolt v1.5.0` Backend (`fdatasync`) | `os.File.Sync()` (`fsync`) batched every 100ms / 10k ops | **0.044 ms** (~22.5k/s) |

### Anti-Cheating Durability Rules
1. **`kvox` default durability mode (`--wal-sync-mode=full`) MUST execute `fcntl(fd, F_FULLFSYNC)` on macOS** (and `fdatasync` on Linux) on every WAL commit batch before any entry is counted as persisted or acknowledged to a client — matching `etcd` WAL's exact physical non-volatile flush barrier.
2. Every WAL frame is protected by **hardware-accelerated CRC32C** (`crc32fast`, ARMv8 CRC instructions on M1); checksums are NEVER disabled in benchmarks.
3. No pure-memory cheating: every committed write is persisted to physical disk on a majority quorum (≥ 2 of 3 nodes) before returning OK to the client; restarting crashed nodes replays Snapshot + WAL and recovers 100% of committed state.
4. `--wal-sync-mode=fsync` (standard POSIX `fsync`) may be benchmarked only as a clearly labeled supplementary row, never substituted for the headline apples-to-apples comparison against stock `etcd`.

---

## 3. Consensus Architecture: Trade-offs & Final Selection

### Candidate Comparison
| Criterion | Textbook Single-Thread Raft | Stock etcd Raft | **Selected: Pipelined Batch Raft + LeaseRead + CURP Fast Path** |
|---|---|---|---|
| Intra-DC Write Throughput | 1 batch per RTT+fsync (poor) | Moderate batching; Go GC + proto alloc + bbolt stall | **Adaptive Group Commit + Pipelined AppendEntries + Parallel Leader WAL & Replication + Zero-Proto Binary Peer Framing** |
| Linearizable Read Latency | 1 Raft log append + fsync | 1 RTT ReadIndex + BoltDB read tx | **0-RTT LeaseRead (monotonic clock drift guard) + Batched ReadIndex fallback** |
| WAN Non-Conflicting Write (30–50ms RTT) | 2 RTT | 2 RTT | **1 RTT via CURP Speculative Pool (durable witness WAL) + Async Raft `after_sync`** |
| Determinism & Verification | Hard (coupled to Tokio/IO) | Hard | **Pure state machine + deterministic `Clock` / `Transport` / `Storage` traits -> `kvox-sim` DST** |

### Architectural Details & Safety Invariants
1. **Pipelined Raft Engine (`kvox-consensus`)**:
   - Pure sans-IO / trait-abstracted Raft state machine with **PreVote** (prevents partitioned nodes from bumping terms and disrupting stable leaders), **CheckQuorum** (leader steps down if it cannot hear from a majority within an election timeout), **Adaptive Group Commit**, and **Pipelined AppendEntries** (leader updates `next_index` optimistically upon dispatch and allows multiple in-flight batches per follower while tracking `match_index` strictly).
   - **Parallel Disk + Network**: On a proposal batch, the leader appends to in-memory log, immediately dispatches binary-framed `AppendEntries` to followers over persistent multiplexed TCP streams, AND concurrently submits the batch to a dedicated WAL I/O writer thread for `pwrite` + `F_FULLFSYNC`. While `F_FULLFSYNC` #N (~3.8ms) runs, incoming client proposals continuously accumulate into batch #N+1 so batch size scales linearly with concurrency $C$.
   - **Asynchronous Apply Pipeline**: Committed Raft entries are handed off in strict index order to the MVCC state machine applier without stalling the next Raft replication batch.
2. **Linearizable Read Path (`LeaseRead` + `Batched ReadIndex`)**:
   - Leader maintains a monotonic-clock lease renewed whenever a quorum acknowledges heartbeats/AppendEntries in the current term:
     $$\text{lease\_until} = t_{\text{send}} + \left\lfloor \frac{T_{\text{election\_min}}}{1 + \delta_{\text{drift}}} \right\rfloor - T_{\text{margin}}$$
     where $t_{\text{send}}$ is captured **before** sending the quorum-acknowledged RPCs, $\delta_{\text{drift}} = 0.05$ (5% conservative drift bound), and $T_{\text{margin}}$ provides safety headroom.
   - Provided `now < lease_until`, leader has committed at least one entry in its current term (Raft paper §8 no-op on election), AND no conflicting entry exists in the CURP `spec_pool`, the leader serves linearizable `Range` in **0 RTT** at `applied_index >= commit_index` (or waits on a lock-free `applied_index` watch channel if apply is lagging by microseconds).
   - If the lease is expired or uncertain (e.g., immediately after election or network hiccup), reads seamlessly fall back to **Batched ReadIndex** (coalescing concurrent reads into a single quorum heartbeat confirmation).
3. **CURP 1-RTT Fast Path (NSDI '19) for WAN**:
   - Client broadcasts `CurpPropose(ProposeId, Command)` in parallel to all 3 replicas.
   - **Witnesses** check key-range conflict against their `spec_pool`; if conflict-free, they durably persist a `SpecRecord` to their WAL (`F_FULLFSYNC`), insert into `spec_pool`, and return `FastAck(term)`.
   - **Leader** checks `spec_pool` conflict; if conflict-free, it inserts into `spec_pool`, appends to the Raft log (which persists locally with `F_FULLFSYNC` and asynchronously replicates via Raft `after_sync`), and returns `FastAck(term, result)` as soon as local WAL persistence finishes (no follower RTT wait!).
   - For $N=3, f=1$, a fast quorum is **Leader + 1 Witness (2 of 3 nodes)** in the same term, both conflict-free -> client completes in **1 RTT** (overlapping leader and witness `F_FULLFSYNC` in parallel!).
   - **Conflict & Read-Your-Writes Linearizability Guard**: If a command conflicts in `spec_pool` (overlapping key range), it falls back to `WaitSynced` (Raft slow path). If a `Range` on Leader overlaps an un-synced entry in `spec_pool`, it waits for that entry's `after_sync` Raft commit before reading MVCC — guaranteeing zero dirty reads and 100% strict linearizability.
   - **Crash Recovery**: On election, witnesses include their durable `spec_pool` in `RequestVoteResponse`; the new leader merges un-committed `spec_pool` commands (deduplicated by `ProposeId`) and commits them to Raft before accepting new proposals. Once Raft applies a `ProposeId`, all nodes evict it from `spec_pool`.

---

## 4. Storage & MVCC Engine: Breaking the BoltDB Bottleneck

### Why Stock `etcd` (BoltDB) Hits a Wall
1. **Double-write + periodic `F_FULLFSYNC`/B+tree stall**: `etcd` writes every mutation to WAL (`F_FULLFSYNC`), then buffers into `bbolt` (copy-on-write B+tree) which periodically freezes writers to flush dirty pages and sync every 100ms, causing severe tail latency spikes and competing with WAL on the SSD.
2. **Per-read deserialization & Go GC pressure**: Every `Range` acquires a `bbolt` read tx + `treeIndex` lock, copies bytes out of mmap pages, unmarshals protobuf `mvccpb.KeyValue` into newly allocated Go structs, and feeds the garbage collector.

### `kvox` Storage Architecture (`kvox-storage` + `kvox-mvcc`)
1. **Segmented Preallocated Append-Only WAL (`kvox-storage`)**:
   - Fixed-size preallocated segments (default 64 MiB via `F_PREALLOCATE` on macOS / `fallocate` on Linux) to avoid APFS extent metadata updates on every write.
   - Zero-copy compact binary frame format: `[magic: 2B][kind: 1B][flags: 1B][len: 4B][crc32c: 4B][payload: len B]`, supporting Raft entries, HardState updates, and CURP witness records.
   - **Adaptive Group Commit**: A dedicated writer thread drains all queued WAL write batches into a single reusable aligned write buffer (`Vec<u8>`), issues one contiguous `write_all` + one `F_FULLFSYNC` (or `fsync` in `fsync` mode), and notifies all waiters in the batch simultaneously.
   - **Crash Recovery & Truncation**: On startup, scans segments in order, validates every CRC32C frame, cleanly stops at any torn tail frame (crash mid-write), replays into Raft log + MVCC, and supports atomic Raft log truncation (on conflict) and prefix compaction after Snapshot.
   - **Snapshots**: Periodic background point-in-time MVCC snapshot written to a temporary file with CRC32C footer, `F_FULLFSYNC`'d, and atomically `rename()`d + directory `fsync`'d, allowing safe WAL segment reclamation without 100ms BoltDB micro-stalls.
2. **Lock-Free / Sharded Zero-Copy MVCC Engine (`kvox-mvcc`)**:
   - **Zero-Copy `bytes::Bytes` end-to-end**: `prost-build` configured with `.bytes(["."])` so gRPC requests, WAL entries, MVCC stored keys/values, Watch events, and gRPC responses share ref-counted `Bytes` with zero payload `memcpy`.
   - **Dual-Index Fast Read Path**:
     - **64-Shard Concurrent Point-Lookup Map** (`[parking_lot::RwLock<FxHashMap<Bytes, CurrentEntry>>; 64]`): Single-key latest-revision `Range` (the #1 hot path) hashes the key, grabs one of 64 uncontended shard read locks, and bumps `Bytes` refcount — **O(1), zero allocation, near-linear scaling across all 8 Apple M1 cores!**
     - **Ordered Key Index & MVCC Revision Log**: `parking_lot::RwLock<BTreeMap<Bytes, KeyHistory>>` + revision-indexed mutation log for range/prefix scans, historical `revision > 0` lookups, Watch historical replay from `start_revision`, and incremental background `Compact(rev)`.
   - **Single-Writer Batched Apply**: Committed Raft batches apply atomically per batch, updating the ordered index, point shards, revision atomic counter, lease index, and emitting compact Watch events without holding any global read lock across disk I/O.

---

## 5. Network, Watch Hub & Lease Subsystems

- **gRPC (`tonic` + `prost`)**: Tuned HTTP/2 initial connection/stream windows (4–16 MiB), `tcp_nodelay(true)`, adaptive flow control, concurrency limits sized for high fan-in, and zero-copy `Bytes` protobuf fields.
- **Internal Peer Transport**: Custom lightweight persistent TCP multiplexed binary protocol (`tokio::net::TcpStream`, `TCP_NODELAY`, length-prefixed compact binary frames, separate send/recv tasks per peer) — eliminating HTTP/2 + protobuf overhead between Raft peers!
- **Sharded Watch Hub**: Sharded exact-key watcher table (`FxHashMap<Bytes, SmallVec<Watcher>>`) + prefix/range watcher radix/list; non-blocking bounded per-stream channels (`try_send` with backpressure / disconnect on slow consumer) so high-fanout Watch broadcasts NEVER stall the MVCC apply loop.
- **Lease Manager**: Deterministic Raft-replicated `LeaseGrant` / `LeaseRevoke` / `LeaseKeepAlive` (or leader-tracked expiry with Raft-replicated `LeaseExpire(id)` so all nodes apply expiry at the exact same Raft index and revision!).

---

## 6. Verification & Anti-Cheating Benchmark Plan

1. **Implicit Invariants Verified Continuously**:
   - Raft Election Safety, Log Matching, Leader Completeness, State Machine Safety.
   - CURP Fast/Slow path conflict recovery & read-your-writes linearizability.
   - MVCC `revision` strict monotonicity; `create_revision`/`mod_revision`/`version` exact etcd v3 semantics.
   - Watch event strict revision monotonicity with zero missed or duplicate events across replay + live handoff.
   - Lease expiration atomicity (all attached keys deleted in one revision with Watch `DELETE` events).
2. **Deterministic Simulation Testing (`kvox-sim`)**:
   - Pure deterministic discrete-event simulator injecting asymmetric network partitions, packet drop/reorder/jitter, leader kills, node crash+restart with WAL replay (including torn tail frames), slow disk writes, and clock drift across **≥ 100 random seeds**.
3. **Linearizability Checker**:
   - Wing & Gong / Porcupine-style concurrent history linearizability checker verifying 0 violations across concurrent `Put`/`Range`/`Delete`/`Txn` under active fault injection and failover.
4. **Real Client Compatibility**:
   - Automated E2E test suite running real `.tools/etcd/etcdctl` against a live 3-node `kvox` cluster covering KV, Txn, Compact, Watch (live + replay + cancel), Lease (grant/attach/keepalive/ttl/revoke/expire), and Maintenance Status.
5. **Iterative Profiling & Optimization Loop (≥ 3 Rounds)**:
   - One-command reproducible `scripts/bench-vs-etcd.sh` testing 3-node `etcd v3.7.4` vs 3-node `kvox` (warm-up + steady-state, QPS, avg/p50/p95/p99/p999, RSS, CPU, fsync count) across all required workloads, with each optimization round measured and logged honestly in `BENCHMARK_REPORT.md`.
6. **Hard Engineering Gates**:
   - `cargo fmt --all -- --check` == 0 diff
   - `cargo clippy --workspace --all-targets -- -D warnings` == 0 warnings
   - `#![deny(unsafe_code)]` workspace-wide (only one tiny isolated `kvox-storage/src/fsync.rs` module allowed `unsafe` for `libc::fcntl(F_FULLFSYNC)` / `F_PREALLOCATE` / `F_NOCACHE` with explicit safety invariants and unit tests)
   - Zero `unwrap()`/`expect()` on request hot paths; `thiserror` typed error hierarchy; `tracing` logs; Prometheus `/metrics`; graceful shutdown.

---

## 7. v0.2 Architecture Evolution: Production Storage Tiering, Tail-Latency Elimination & Kubernetes Compatibility

After v0.1 proved ~1M QPS linearizable reads and 3x+ write throughput under strict `F_FULLFSYNC`, empirical profiling exposed three production-readiness gaps: (1) ~822 MB–1.1 GB 3-node RSS after ~650k uncompacted writes, (2) 84–196 ms `p999` write latency spikes during simultaneous snapshots and WAL rotations, and (3) untested compatibility with a real Kubernetes `kube-apiserver`. v0.2 resolves all three without relaxing `F_FULLFSYNC` durability or regressing hot-path throughput.

### 7.1 Cold/Hot Hybrid MVCC Engine & Memory Ceiling Control
1. **Segmented CRC32C Cold Value & History Log (`kvox-storage/src/cold_log.rs`)**:
   - Abstracts cold storage behind `ColdBackend` (`DiskColdLog` in production, `MemColdLog` with unsynced crash-loss simulation in `kvox-sim`).
   - **Zero-syscall foreground `append()`**: Appends purely into a 256 KiB userspace buffer; a dedicated `kvox-cold-flush` thread asynchronously writes rotated buffers to 16 MiB `.vlog` files with `F_NOCACHE` + `IoPacer` WAL-gap pacing. Reads check LRU cache -> active buffer -> in-flight queue -> lock-free positional `pread` + hardware CRC32C in strict causal order.
   - **Lock-free `sync()`**: Hands off the active tail in <5 µs, drains the flusher, and on macOS APFS uses POSIX `fsync` on prefix dirty segments followed by a single final `F_FULLFSYNC` barrier so every dirty cold segment is persisted to NAND before any snapshot references it without stalling foreground `apply_batch()`.
2. **Tiered `MvccStore` (`kvox-mvcc/src/store.rs`)**:
   - Retains the 64-shard Seqlock point-lookup map (`HotPointEntry::{Inline, Cold}`) so small latest-revision `Range` reads stay ~970k QPS while large values (> 4 KiB) spill directly to `ColdBackend` without bloating RAM.
   - Detaches small values from parent network buffers and reuses canonical key `Bytes` on overwrite, preventing follower `AppendEntries` frames from pinning multi-kilobyte slabs.
   - Spills per-key historical versions beyond `hot_history_spill_len = 12` into compact `ColdChunkMeta` records and spills `rev_events` in blocks of 256 revisions into `RevBlockMeta` records (`hot_ram_bytes` drops to ~220 KiB after `Compact`).
   - `Compact` reads boundary chunks via `read_uncached()` and evicts the cold LRU cache (`clear_cache()`), preventing compaction from populating 3 × cache budget with dead historical data.
3. **Allocator & Quota Enforcement (`mimalloc`, `--quota-backend-bytes`, `NOSPACE`)**:
   - Integrated `mimalloc` as `#[global_allocator]` in `kvox-server` (preserving workspace-wide `#![deny(unsafe_code)]`) for aggressive OS page purging.
   - Implemented `--quota-backend-bytes` (default 2 GiB) aligned with etcd `Alarm` RPCs (`AlarmType::NoSpace`), write rejection (`ResourceExhausted: etcdserver: mvcc: database space exceeded`) on `Put`/`Txn`/`LeaseGrant`, and automatic `NOSPACE` disarming once `Compact` + crash-atomic two-phase `Defragment` (`defragment_rewrite` -> full local snapshot -> `set_pinned_snapshot_segs` GC) brings storage below quota.

### 7.2 Non-Blocking Incremental Snapshots & `p999` Spike Elimination
1. **MVCC-Pinned Micro-Batch Full+Delta Snapshots (`MVC2` / `MVD2`)**:
   - Captures `inner.keys` in 256-key micro-batches (<30 µs read-lock grabs) pinned at `snapshot_pin_rev` so concurrent `Compact` never destroys versions needed by an in-flight snapshot.
   - Incremental `Delta` snapshots serialize only keys dirty since the previous snapshot (~200–400 KiB), chaining up to 16 deltas onto a `Full` base (`SnapshotStore::load_latest_chain()`).
2. **Staggered Scheduling & `IoPacer` Barrier Spacing**:
   - Per-node staggered snapshot thresholds (`slot = (node_id - 1) % num_peers`, default `--snapshot-entries=25000`, keeping `RaftLog`'s `VecDeque` strictly under the $2^{15}$ = 32,768 allocation cliff) prevent co-located nodes from snapshotting simultaneously while capping in-memory `RaftLog` size.
   - `SnapshotStore::save_paced()` writes with `F_NOCACHE` in 64 KiB rate-limited chunks (`--snapshot-rate-mib=16`), spaces background `F_FULLFSYNC` barriers with a 30 ms WAL-busy breather + `IoPacer::wait_for_background_sync_slot`, and `Wal` staggers background `.wal.prep` preallocation (40%/55%/70%) and unlinks purged WAL segments off the WAL I/O thread.

### 7.3 Kubernetes `kube-apiserver` v1.37 Compatibility & Verification
- Audited `.tools/etcd-src` (`v3.7.4`) and aligned all `kube-apiserver` dependencies: exact `rpctypes` gRPC status codes and error messages, HTTP/1.1 `/health`/`/livez`/`/readyz`/`/version`/`/metrics` demuxing on the client port, full RFC 7540 outbound/inbound HTTP/2 flow control (`H2FlowState` with continuous drain loop and per-stream `WINDOW_UPDATE` supporting >4 MiB objects), `Watch` (`ProgressNotify`, `Compacted` with unique `watch_id`, `PrevKV`, `Filters`, `Fragment`), `Range` pagination (`limit`+`more`+`count`), `Txn` (`Compare_VALUE` on missing key = `false`, nested pre-txn compare evaluation, 0-RTT read-only `Txn` fast path), `Maintenance.Defragment`, and `Alarm`.
- Expanded `kvox-sim` DST to **340 random seeds** (320 fault-injection cold-tier + snapshot-chain + historical-MVCC-read seeds + 20 `NOSPACE` quota/compact/defrag recovery seeds, plus permanent regression tests for Seed 16 cold-chunk compact boundary ordering and Seed 1009 crash-atomic defrag snapshot pinning) — 0 violations.
- Added `scripts/test-k8s-apiserver.sh` (`make k8s`) verifying real `kube-apiserver v1.37.0` E2E functionality and head-to-head K8s API performance against 3-node stock `etcd v3.7.4`.

---

## 8. v0.3 Production Operations, Security & Chaos Resilience

v0.3 closes the remaining production-deployment blockers for edge, multi-region, and test/staging Kubernetes control planes: dynamic online Raft membership & fault replacement, zero-OpenSSL full-link TLS/mTLS, offline disaster-recovery snapshots, silent bit-rot startup refusal, and 1,070-seed chaos DST + live multi-process chaos linearizability verification.

### 8.1 Safe Single-Step Raft Membership & Smooth Leadership Transfer (`MoveLeader`)
1. **Raft §4.1 Single-Step Membership (`kvox-consensus/src/raft.rs`, `types.rs`, `wire.rs`)**:
   - Added `EntryType::ConfChange`, `ClusterConfig`, `MemberInfo`, and `ConfChange::{AddNode, RemoveNode, PromoteLearner, UpdatePeer, UpdateMemberAttrs}`.
   - Enforces the strict single-step safety barrier (`pending_conf_index <= commit_index`) and Raft §8 leader-term barrier (`commit_index >= term_start_index`) before accepting any new membership mutation, preventing overlapping quorum changes.
   - Non-voting `Learner` nodes receive log replication and `InstallSnapshotReq` without counting toward election or commit quorums, and `MemberPromote` enforces etcd's catch-up readiness threshold (`check_learner_ready`) before promoting to a voting member.
   - **DST Seed 2007 Livelock Fix**: Randomized mid-ConfChange crash DST caught a classic Raft §4.1 livelock where a newly promoted learner whose local committed config still lagged behind its own `PromoteLearner` refused `PreVote`/`RequestVote` after the old leader removed itself. Fixed by permitting any node to grant `PreVote`/`RequestVote` (subject to persisted single-vote-per-term `voted_for`, `is_up_to_date`, and `!within_leader_lease`), while candidates strictly tally votes only from `cluster_config.is_voter(from)` and learners never initiate elections.
   - Persists committed `ClusterConfig` in both WAL (`RecordKind::ClusterConfig = 7`) and `RCS2` v2 snapshot envelopes (`encode_snapshot_envelope_v2`), dynamically synchronizing `PeerTransport` connections and `MemberList` / `Status.is_learner` / `Curp.FetchCluster`.
2. **Smooth Leadership Transfer (`Maintenance.MoveLeader` + `LeaseRead` Safety Proof)**:
   - Added `RaftMessage::TimeoutNow` and `RequestVoteReq.is_leader_transfer` (allowing an explicit transferee to bypass follower `within_leader_lease`).
   - **Three-Layer `LeaseRead` Safety Barrier**:
     1. `RaftCore::transfer_leadership` immediately sets `lease_valid_until_ms = 0` AND `term_lease_disabled = true` for the remainder of `current_term` so even an arbitrarily delayed `TimeoutNow` can never overlap a renewed leader lease.
     2. `KvoxNode` clears `shared.lease_valid_until_ms = 0` (`Release`) **before** `TimeoutNow` hits the peer socket.
     3. Both `try_inline_fast_get` and `range()` execute a post-read atomic Seqlock barrier (`fence(Acquire)` + re-verify `is_leader && term == term_before && now_ms < lease_valid_until_ms`) after reading `MvccStore`, closing OS thread-preemption windows during `MoveLeader` with ~1 ns overhead.

### 8.2 Full-Link Pure-`rustls` TLS / mTLS (Zero OpenSSL)
- Built `kvox-server/src/tls.rs` strictly on `rustls 0.23` + `tokio-rustls 0.26` + `ring` (zero OpenSSL / C-library runtime dependency), supporting standard etcd flags (`--cert-file`, `--key-file`, `--trusted-ca-file`, `--client-cert-auth`, and `--peer-*` equivalents).
- Monomorphized `h2grpc.rs` (`handle_connection<S: AsyncRead + AsyncWrite + Unpin>`) over `TcpStream` (plaintext) and `TlsStream<TcpStream>` (TLS/mTLS with ALPN `["h2", "http/1.1"]`, supporting both HTTP/1.1 and HTTP/2 `/health`, `/livez`, `/readyz`, `/version`, `/metrics` probes).
- Upgraded binary `PeerTransport` (`peer.rs`) for inbound `TlsAcceptor` + outbound `TlsConnector` (ALPN `kvox-peer/1`, `ServerName::IpAddress` SAN verification) and follower-to-leader `tonic` forwarding over `https://` + `ClientTlsConfig`.
- Empirically measured **-13.1% overhead at 816k QPS** linearizable `Range` (**29.1× faster than mTLS `etcd`**) and **-6.0% overhead on `Put c=256`** (**3.16× faster than mTLS `etcd`**) under identical ECDSA P-256 full-link Client+Peer mTLS + `F_FULLFSYNC`.

### 8.3 Offline Disaster Recovery (`Maintenance.Snapshot` & `kvoxutl`)
- Implemented `KSDB` v1 offline snapshot container (`kvox-server/src/snapshot_io.rs`): 64-byte metadata header + portable `MVCP` state + zero padding to a 512-byte boundary + trailing 32-byte SHA-256 digest (`total_size % 512 == 32`).
- `Maintenance.Snapshot` (both `h2grpc.rs` and `grpc.rs`) streams 32 KiB chunks with exact `remaining_bytes` followed by the trailing SHA-256 chunk — 100% wire-compatible with unmodified `etcdctl snapshot save`.
- Added `kvoxutl` binary (`snapshot status` and `snapshot restore`) which validates SHA-256 integrity, refuses to overwrite non-empty data directories, restores full KV + uncompacted history + leases + exact `revision`/`compact_revision` into fresh `DiskColdLog` + `SnapshotStore` (`RCS2` at index 1, term 1) + `Wal` (`HardState` + new `ClusterConfig`).

### 8.4 Silent Bit-Rot Refusal, Clock-Jump Hardening & 1,070-Seed Chaos DST
- **Storage Bit-Rot Refusal**:
  - `Wal::open`: distinguishes crash torn tails from mid-segment bit-rot via `DecodeOutcome::CrcMismatch` + `has_valid_subsequent_frame()` (caught by randomized DST seed 5048 when bit-rot corrupted a mid-segment frame's `payload_len` header!). Refuses startup with `StorageError::Corruption` on non-tail segment corruption, mid-segment CRC mismatch, corrupted `payload_len` before valid frames, or non-zero bytes after `EofZero`. Rewinds seek position on write/`ENOSPC` failure.
  - `SnapshotStore::load_latest_chain`: refuses startup with `StorageError::InvalidSnapshot` on any CRC32C/header corruption in finalized `snap-*.bin` or `delta-*.bin` files.
  - `DiskColdLog::open`: validates all closed `.vlog` segments on startup (`validate_closed_segment`) and refuses mid-segment bit-rot.
- **Clock Jump Hardening**: `RaftCore::tick` detects both abnormal forward pauses (`> 3 × heartbeat_interval_ms`) and backward clock jumps (`now_ms < last_tick_ms`), immediately revoking leader leases (`lease_valid_until_ms = 0`) and re-anchoring election/heartbeat timers to prevent deadlocks.
- **1,070-Seed Chaos DST & Multi-Process Chaos Script**:
  - Expanded `kvox-sim` to **1,070 randomized seeds** (500 general fault+cold-tier+CURP + 250 dynamic membership/MoveLeader/mid-ConfChange crash + 150 `ENOSPC`/quota + 120 leader clock-jump & extreme `0.5x..2.0x` drift + 50 real-disk bit-rot checksum refusal) + 5 permanent regression tests — 0 violations, 0 deadlocks, 0 split-brain.
  - Enhanced `linearizability.rs` with mathematically exact Indeterminate Overwrite Pruning (forbidding redundant `Indeterminate Put/Delete` chains without losing completeness, while retaining `Indeterminate -> Indeterminate CAS` chains) and target-state prioritization, collapsing failover-burst verification from >500k states to ~40ms.
  - Added `kvox-bench chaos-verify` and `scripts/test-chaos-lifecycle.sh` (`make chaos`) proving both zero-error/zero-violation online node replacement and full multi-process chaos linearizability.

---

## 9. v0.4.0 Open-Source Release & Linux Production Polish

v0.4.0 addresses every Linux production storage primitive, operational certificate-lifecycle gap, Go `etcd` migration path, optional Auth/RBAC requirement, and open-source reproducibility artifact identified in the v0.3 audit — while empirically preserving zero hot-path performance regression.

### 9.1 Linux Native Storage Primitives (`kvox-storage/src/fsync.rs`)
- Under `#[cfg(target_os = "linux")]`, `preallocate(file, size)` now invokes `libc::fallocate(fd, 0, 0, len)` (with `EINTR` retry and safe degradation to `libc::posix_fallocate` → `file.set_len` only on unsupported-filesystem errors `EOPNOTSUPP`/`ENOSYS`/`EINVAL`, never masking real `ENOSPC`/`EIO`/`EFBIG`). This reserves real contiguous zero-filled extents on ext4/XFS/btrfs so subsequent WAL `fdatasync(2)` calls skip inode-size and extent-allocation metadata commits.
- Replaced the no-op Linux `set_nocache` implementation with `libc::posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED)` (and `POSIX_FADV_NORMAL` when disabled), and added post-sync eviction calls in `SnapshotStore::save_paced`, `DiskColdLog::sync`, and WAL background segment preallocation so clean background I/O pages are evicted immediately from the Linux page cache.
- Verified clean compilation of the Linux `#[cfg(target_os = "linux")]` branch alongside macOS Darwin under workspace-wide `#![deny(unsafe_code)]`.

### 9.2 Zero-Downtime TLS / mTLS Certificate & CA Bundle Hot Reload (`tls.rs`, `h2grpc.rs`, `peer.rs`, `node.rs`)
- Introduced `ReloadableTlsAcceptor` and `ReloadableTlsConnector` wrapping `RwLock<TlsAcceptor>` / `RwLock<TlsConnector>` alongside `(mtime, len, sha256)` file fingerprints.
- Chose whole-config atomic `TlsAcceptor` swap on TCP `accept()` over `rustls::server::ResolvesServerCert` alone so **server cert, private key, AND mTLS `WebPkiClientVerifier` CA bundle** all hot-reload atomically together, with ~10ns accept-time cost and zero per-RPC overhead on established connections.
- Background watcher (`spawn_tls_hot_reloader`) triggers on both periodic checks (`--tls-reload-interval-secs`, default 2s) and Unix `SIGHUP`, atomically preserving existing active credentials if a rotation is mid-flight (partial/mismatched files), evicting cached follower-to-leader `tonic` forwarding channels on client TLS reloads, and exporting `kvox_tls_reloads_total` on `/metrics`.
- Verified via both unit tests and a live 3-node mTLS E2E test (`make compat` Section 14) confirming zero-restart cert + CA rotation while a pre-rotation Watch stream and concurrent read/write load continue unbroken.

### 9.3 Consistent Live Migration from Go `etcd` (`kvoxutl migrate`)
- Added `MvccStore::build_portable_snapshot_from_kvs` and `kvox-server/src/migrate.rs` exposed as `kvoxutl migrate --from-endpoints ... [--cacert/--cert/--key] [--user user:pass] [--out snapshot.ksdb] [--to-endpoints ...]`.
- Guarantees a consistent point-in-time export from a live Go `etcd` cluster by pinning `Maintenance.Status` revision, querying active leases, and running a paginated `KV.Range` cursor (`[0x00, +inf)`, `sort_order=ASCEND`, advancing `last_key || 0x00`) strictly at `revision = snap_rev`.
- Writes an atomic SHA-256-protected `KSDB` v1 snapshot directly restorable by `kvoxutl snapshot restore` into a 3-node `kvox` cluster (verified end-to-end against a real 3-node Go `etcd v3.7.4` cluster in `make compat` Section 15 with 100% key/value/count equality including >12 KiB cold blobs and leased keys).

### 9.4 Zero-Overhead Raft-Replicated Auth / RBAC Core Subset
- Implemented `kvox-mvcc/src/auth.rs` + all 17 `etcdserverpb.Auth` RPCs in `grpc.rs` / `h2grpc.rs` / `hpack.rs`.
- **Zero-Regression Architecture**: `MvccStore::is_auth_enabled()` is a single `AtomicBool` checked once on `FRAME_HEADERS` HPACK decode, inline `Range` fast path, and direct `Put`/`Txn` submission. When Auth is disabled (default), zero token strings are allocated and linearizable `Range` hits **980,850 QPS** (plaintext) / **849,388 QPS** (mTLS).
- When enabled, passwords are hashed via standard `PBKDF2-HMAC-SHA256` (100,000 iterations via `ring::pbkdf2`) before Raft proposal (never entering WAL/snapshots), `AuthState` (users, roles, permissions, `auth_revision`, and cluster-wide 32-byte `ring::hmac` HMAC-SHA256 `signing_key`) replicates deterministically through Raft and persists in backward-compatible trailing `AUTH` sections of `MVCP`/`MVC2`/`MVD2` snapshots. Bearer tokens work identically on leader and followers via both `token` (`etcdctl`) and `Authorization: Bearer` headers with constant-time verification (`ring::pbkdf2::verify` / `ring::hmac::verify`) and merged-interval prefix/range RBAC enforcement.

### 9.5 Open-Source Release Infrastructure
- Aligned workspace & CLI versions (`kvox --version`, `kvoxutl --version`) to `0.4.0`; added `LICENSE` (Apache-2.0), `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `scripts/bootstrap-tools.sh` (`make bootstrap`), multi-stage `Dockerfile` (`runtime` + `distroless`), `deploy/docker-compose.yml` + `deploy/prometheus.yml`, and Linux + macOS `.github/workflows/ci.yml`.

---

## 10. v0.5.0 Production Watch Correctness, Transparent CURP Proxy & Cloud-Native Distribution

v0.5.0 closes the largest correctness/scalability gap for multi-thousand-Informer Kubernetes control planes, turns CURP 1-RTT WAN acceleration into a zero-code-change capability for standard etcd clients, completes enterprise mTLS CN RBAC & Auth migration, and adds turn-key release/Helm/observability packaging.

### 10.1 Zero-Drop `synced`/`unsynced` `WatchHub` & $O(|k| + \log W + M)$ Indexing (`watch.rs`, `h2grpc.rs`, `store.rs`)
1. **Eliminating Silent Event Drops**:
   - Previously, `WatchHub::publish` dropped events silently if a watcher's bounded channel returned `TrySendError::Full`, violating etcd/Kubernetes Informer gap-free Watch semantics.
   - Replaced with etcd's two-set `synced` / `unsynced` state machine protected by a strict deadlock-free lock hierarchy (`synced -> unsynced`; `MvccStore` locks are NEVER acquired while holding `WatchHub` locks).
   - On `TrySendError::Full`, `publish()` never blocks the Raft apply loop; it atomically demotes the watcher to `unsynced` at exact `next_rev = revision`. A dedicated async background recovery loop (`spawn_recovery_loop`) detects available channel capacity, replays missing revisions in bounded batches via `MvccStore::events_batch()` (seamlessly spanning both cold `DiskColdLog` `rev_blocks` and hot `rev_events`), and promotes the watcher back to `synced` once caught up.
   - If `Compact` overtakes a lagging watcher's `next_rev`, `events_batch()` returns `MvccError::Compacted(compact_rev)` and the watcher receives `WatchResponse { canceled: true, compact_revision: compact_rev }` so Kubernetes Informers safely fall back to Re-List.
   - Added per-stream HTTP/2 backpressure in `h2grpc.rs` (`OwnedSemaphorePermit` with `WATCH_STREAM_MAX_INFLIGHT = 32` held until `PendingOutItem` bytes actually flush onto TCP/TLS) so slow TCP readers exert real backpressure into `w.tx` instead of ballooning server RAM.
2. **Breaking the $O(W)$ Prefix Scan Bottleneck**:
   - Added zero-allocation `KeyRange::as_prefix()` to identify standard etcd prefix ranges `[p, prefix_end(p))` and all-`0xff` prefixes.
   - Partitioned synced watchers into four dedicated indices: 64-shard `exact_shards` ($O(1)$), cache-local `Vec<RadixNode>` compressed `PrefixRadixTrie` ($O(|k| + M)$), AVL-balanced augmented `IntervalTree` ($O(\log W + M)$ for general non-prefix ranges), and `all_watchers`.
   - Added a zero-allocation single-event fast path in `WatchHub::publish` (`events.len() == 1`, covering all `Put`/single `DeleteRange` commits) that dispatches directly without allocating a temporary `FxHashMap` or cloning `Arc<Watcher>`.
   - Empirically verified at **5,000 prefix watchers**: **5.99x** write/delivery QPS (`129.0k` vs `21.6k` QPS) and **3.78x** lower p99 (`4.70ms` vs `17.78ms`) at high IOPS, and **+22.7%** QPS even under strict single-host Darwin `F_FULLFSYNC`, with 0 dropped and 0 out-of-order events.

### 10.2 Transparent Zero-Code CURP 1-RTT Accelerator (`kvox proxy`, `proxy.rs`, `node.rs`, `raft.rs`)
- Exposed a full etcd v3 gRPC server (`kvox proxy`, reusing `h2grpc.rs` HTTP/2 framing primitives) that speaks plaintext or TLS/mTLS to any unmodified client (`etcdctl`, Go `clientv3`, `kube-apiserver`) while maintaining live `Curp.FetchCluster` topology discovery & automatic failover to a 3-node `kvox` cluster.
- Translates `Put`, `DeleteRange`, and write `Txn`s into parallel CURP 1-RTT broadcasts (fast quorum = Leader + $\lfloor N/2 \rfloor$ conflict-free witnesses in the same term, falling back seamlessly to `WaitSynced` on conflict or witness miss).
- **Atomic Pre-Apply Speculative Evaluation**: During integration testing, evaluating speculative `DeleteRange`/`Txn` results in `grpc.rs` *after* `curp_propose().await` raced with `RaftDriver` applying the entry on fast disks (`SyncMode::None`). Moved speculative result computation (`compute_curp_spec_result`) synchronously onto the single-threaded `RaftDriver` right when `propose_curp` confirms conflict-free status (strictly prior to commit/apply) and guarded it with `RaftCore::last_non_curp_index <= applied_index`, guaranteeing 100% exact etcd v3 `DeleteRange`/`Txn` responses on the 1-RTT fast path.
- Empirically verified with **unmodified official Go `benchmark` & `etcdctl`** at 40ms WAN RTT (`make proxy-wan`): **2.11x** QPS (`151.3` vs `71.8` QPS), **-52.6%** avg latency (`52.5ms` vs `110.7ms`), `99.75%` fast path, and 100% read-your-writes linearizability.

### 10.3 Pure-Rust mTLS Cert CN Auto-RBAC & Auth Migration (`tls.rs`, `h2grpc.rs`, `auth.rs`, `migrate.rs`)
- Implemented a zero-`unsafe`, zero-dependency ASN.1 DER parser (`extract_cert_common_name` in `tls.rs`) walking `Certificate -> TBSCertificate -> Subject -> RDNSequence` for OID `2.5.4.3` (`commonName`), run once per mTLS TCP accept and cached as `Option<Arc<str>>` on the connection context (zero overhead when Auth is disabled).
- When `--client-cert-auth` + Auth/RBAC are enabled and no Bearer token is provided, requests authenticate as the cert `CN` user (rejecting unregistered CNs). Because follower-to-leader forwarding authenticates using the follower's server certificate, `KvoxNode::forward_token` mints a short-lived (60s) cluster-HMAC-signed token for the validated `CN` user (`AuthState::mint_cert_token`) so the leader enforces identical per-user RBAC across all 3 nodes.
- Extended `kvoxutl migrate` (`--include-auth` + automatic `AuthStatus.enabled` detection) to migrate Users, Roles, and Permissions into `KSDB` snapshots or online targets with explicit verification counts.

### 10.4 CI Hygiene, Automated Release Pipeline, Helm Chart & Observability
- Replaced deprecated `AtomicU64::fetch_update` in `cold_log.rs` with a standard `compare_exchange_weak` CAS loop for MSRV 1.85..1.98+ zero-warning compatibility.
- Upgraded `.github/workflows/ci.yml` to Node 24 compatible GitHub Actions (`checkout@v7`, `setup-buildx-action@v4`, `build-push-action@v7`, `rust-cache@v2`), added `helm-lint`, and gated `macos-latest` behind `workflow_dispatch` so private-repo macOS runner capacity timeouts do not fail core Linux CI.
- Added `.github/workflows/release.yml` (automated cross-built `linux-x86_64`, `linux-aarch64`, `darwin-aarch64` archives + `SHA256SUMS.txt` + multi-arch GHCR `runtime`/`distroless` images), production Helm Chart (`charts/kvox/` with DNS-resolving `--peers`), `deploy/grafana-dashboard.json` (18 panels), `deploy/prometheus-alerts.yml` (9 rules), and 10-bucket atomic WAL fsync & request latency histograms.

---

## 11. v0.6.0 Zero-Config OOM Immunity, Production Drop-In Parity & Zero-Error Rolling Hot Upgrade

v0.6.0 enforces a single non-negotiable production iron law: **no kernel OOM Killer termination, no full-disk defragmentation deadlock, and no silent linearizability degradation — all enforced out of the box with zero manual tuning.**

### 11.1 Breaking the "All Live Keys in RAM = OOM" Ceiling (`sys.rs`, `paged.rs`, `store.rs`)
1. **Zero-Config Memory Budget & Allocator Return**:
   - `kvox-storage/src/sys.rs` (isolated alongside `fsync.rs` so the rest of the workspace stays 100% `#![deny(unsafe_code)]`) probes Linux cgroup v2 hierarchy (`memory.max`), cgroup v1 (`memory.limit_in_bytes`), and host physical RAM, defaulting the safe budget to **62% of effective RAM**.
   - Live footprint sampling uses `proc_pid_rusage(RUSAGE_INFO_V4).ri_phys_footprint` on macOS (excluding already-purged `MADV_FREE_REUSABLE` clean pages) and `/proc/self/statm` on Linux.
   - Profiling `oom-stress` with `vmmap` and `MIMALLOC_SHOW_STATS=1` revealed that `mimalloc v3` raised default `mi_option_purge_delay` 100× (from 10ms to 1,000ms), retaining 100+ MiB of cross-thread freed segments across rapid 1 MiB bursts. Adding `configure_allocator_low_rss()` (`mi_option_purge_delay = 50ms`) and `trim_process_allocator()` (`mi_collect(true)` + `malloc_zone_pressure_relief`/`malloc_trim(0)`) immediately returns freed pages to the OS after compaction, snapshots, and defragmentation.
2. **Four-Tier Adaptive Memory Pressure Response**:
   - **Normal (<50%)**: Bounded 64-shard `point_shards` cache (`20%` of budget) serves hot point lookups lock-free at **~950k QPS** (plaintext) / **~825–831k QPS** (mTLS).
   - **Soft Pressure (≥50%)**: Dynamically lowers `ColdLog` value spill threshold from 4 KiB to **0 B**, spilling all live values to disk while retaining only 12-byte `ColdPtr`s in memory.
   - **Paged Spill (≥65%)**: Flushes cold in-memory `BTreeMap` ranges into **`PagedIndex`** — sorted immutable 16 KiB SST blocks stored in `ColdBackend` with sparse in-RAM fence keys and a fixed-capacity userspace Block Cache (`10%` of budget, `pread` on demand), automatically merging runs when `runs.len() > 8` and integrating cleanly with `Compact`, `Defragment`, and streaming `MVC3`/`MVCS` snapshots.
   - **Hard Redline (≥85%)**: Fail-closed `NOSPACE` write rejection (always allowing `Range`, `DeleteRange`, `Compact`, and `Defragment` for self-healing) with hysteresis recovery at `<72%` (or when `logical_bytes == 0` and tracked metadata is negligible, preventing allocator-baseline deadlocks on emptied databases).

### 11.2 Closing All 6 Remaining Resource / Consistency Failure Paths
1. **Dual-Threshold `RaftLog` & WAL `pread` Hydration (`log.rs`, `wal.rs`, `node.rs`)**: Snapshots trigger on `entries >= snapshot_entries || raft_log_bytes >= snapshot_bytes` (default 64 MiB). Persisted+applied cold entries are evicted immediately in `process_ready` whenever `log_in_memory_bytes > max_hot_log`, hydrating transparently from `WalEntryReader` (`pread` across rotated/truncated/purged WAL segments). `Wal::drop` joins background `kvox-wal-unlink`/`kvox-wal-prealloc` threads and `Wal::append_batch` shrinks `self.scratch` back to 256 KiB after multi-MiB batches.
2. **True End-to-End Streaming Snapshots (`snapshot.rs`, `store.rs`, `snapshot_io.rs`, `node.rs`, `wire.rs`)**: Replaced full-DB `BytesMut` assembly across local `MVC3` snapshots, `Maintenance.Snapshot` (`MVCS` -> `KSDB` v1), and peer `InstallSnapshotChunkReq` with 64–128 KiB streaming pipelines with incremental CRC32C/SHA-256.
   - **Point-in-Time Consistency Fix**: Live Phase A chaos testing caught an async streaming `InstallSnapshot` divergence where `snap_idx = applied_index` was captured on `RaftDriver` while `stream_portable_snapshot` read `current_rev` inside `spawn_blocking` after newer entries had applied. Solved via `MvccStore::begin_snapshot` (`SnapshotPointInTime`), pinning exact `(snap_rev, comp_rev, paged_runs, leases, alarms, auth, revlog)` synchronously on `RaftDriver` in <10 µs, narrowing concurrent snapshot pins via `fetch_min`, and decoding straddling boundary cold chunks in `filter_history_at_rev`.
3. **Zero Unbounded Channels + Streaming Byte Admission (`resource.rs`, `h2grpc.rs`, `peer.rs`, `node.rs`, `proxy.rs`)**: Eliminated every `unbounded_channel` across all crates. Enforced `InFlightByteLimiter` incrementally on multi-frame HTTP/2 DATA buffering (closing a real 40×3 MiB trickling-stream bypass caught during `oom-stress`), added 32 MiB drop-oldest `PeerOutQueue` (relying on Raft `match_index` retransmission/snapshot), and disconnected slow clients exceeding 32 MiB outbound pending bytes with `GOAWAY(ENHANCE_YOUR_CALM)`.
4. **Proactive `statvfs` Disk Watermark + Emergency Reserve (`resource.rs`)**: Monitors real filesystem free bytes every 500ms against `min(10%, 512 MiB)`, holding up to 16 MiB emergency ballast released during `Defragment` so nodes proactively trip `NOSPACE` and self-heal without disk expansion.
5. **Single Multiplexed Watch Pump & Hard Limits (`h2grpc.rs`, `store.rs`, `watch.rs`)**: Replaced per-Watcher `tokio::spawn` with a single `StreamMap` event pump per HTTP/2 Watch stream, added global/per-stream Watch quotas (`100,000` / `4,096`), `RLIMIT_NOFILE`-adaptive `max_client_conns`, default 10 MiB `--max-request-bytes`, and non-streaming multi-key `Range` byte fuse (`ResponseTooLarge`).
6. **Adaptive `LeaseRead` Clock Health Self-Check (`raft.rs`, `node.rs`)**: Tracks wall-clock vs monotonic-clock jumps on `RaftDriver`, peer echo clock-rate drift (>5%), and sustained quorum RTT spikes (`high_rtt_streak >= 3`, ignoring out-of-order stale ACKs). Automatically degrades to Batched `ReadIndex` when clock instability is detected and smoothly re-enables 0-RTT `LeaseRead` once healthy heartbeats stabilize — verified across 75 extreme-drift DST seeds with 294 automatic degradations, 3,108 `ReadIndex` fallbacks, and **0 linearizability violations**.

### 11.3 Zero-Error Rolling Hot Upgrade, Peer Wire v2 Handshake & `etcd` Drop-In Parity
- **Automatic `SIGTERM` `MoveLeader` + gRFC A9 Two-Phase `GOAWAY`**: On `SIGTERM`/`SIGINT`, `prepare_graceful_shutdown()` marks `/readyz` unready, invokes `RaftCore::best_transfer_target()` to hand leadership to the healthiest up-to-date voter, forwards any concurrent requests during handoff, and triggers **gRFC A9 two-phase HTTP/2 draining** (`GOAWAY(2^31-1, NO_ERROR) + PING` → `PING ACK` → `GOAWAY(last_stream_id, NO_ERROR)`). Live Phase C chaos testing verified **2,613 concurrent linearizable ops, 0 client errors, 0 linearizability violations** across Follower 1 → Follower 2 → Leader `SIGTERM` rolling restart.
- **Peer Wire Protocol v2 (`KVPX` Handshake)**: Explicit 16-byte `KVPX` + version + capability flags handshake on peer TCP connect with zero-ambiguity fallback to legacy v0.5.0 framing for seamless rolling upgrades.
- **Server Auto-Compaction & Native `etcd` Config**: Added Raft-replicated Leader-driven `--auto-compaction-mode` (`periodic` / `revision`) + `--auto-compaction-retention`, native `etcd` CLI flag aliases, `ETCD_*` env vars, and `--config-file` YAML with strict precedence `CLI > env > YAML > defaults`.
- **Near-Zero-Downtime Blue/Green Migration (`kvoxutl mirror`)**: Consistent paginated initial sync at `snap_rev` (KV + Leases + Auth/RBAC, handling Go `etcd`'s synthetic empty-key `root` role permission cleanly) seamlessly transitioning into live `Watch` streaming from `snap_rev + 1` with real-time `lag_revisions`, throughput reporting, and `--verify` bidirectional SHA-256 verification.
- **DST Regression Fixes (Seed 3028)**: Fixed two subtle `ENOSPC` persistence bugs uncovered by expanding `kvox-sim` to 1,281 seeds (`restore_snapshot_reader` cold-segment preservation + `handle_install_snapshot_req` / `handle_append_entries_req` never advancing `persisted_index` prior to WAL/snapshot sync).

---

## 12. Production Hardening & Adversarial Readiness Audit (Phases 1–5)

To transition `kvox` from a high-performance prototype to a production-ready, adversarial-grade etcd v3 replacement suitable for Kubernetes control planes, we conducted an exhaustive P0/P1 audit and remediated every consensus, storage, security, protocol, semantic, and operational gap with permanent reproduce-first regression tests.

### 12.1 Consensus Safety, Crash Consistency & Resource Self-Healing (Phase 1 — P0)
- **WAL Rotation & `HardState` Durability (`wal.rs`, `codec.rs`, `raft.rs`, `node.rs`)**: `Wal::rotate_segment()` now atomically re-persists current `HardState(term, voted_for)`, `ClusterConfig`, `ClusterID`, and active CURP witness specs into every new segment before closing the old segment (and `RCS3` snapshot envelopes also persist `HardState`). `RaftCore` enforces `current_term >= snap_term`, tracks explicit `persisted_term` / `persisted_voted_for` / `persisted_curp_specs` (replacing `dirty_hard_state: bool`) so no vote/reject/CURP ack leaves the node before physical fsync, versions log truncations via `log_epoch` to prevent stale `on_persisted()` mis-accounting, and enforces **Fail-Closed** node poisoning on any WAL/snapshot persist error.
  - **Real-WAL DST Seed 12009 Discovery**: Upgrading `kvox-sim` to real 2 KiB WAL segments caught a latent bricking bug in `codec::decode_record`: when a preallocated segment filled to `segment_size - 1`, the single remaining `0x00` byte was misclassified as `TornTail` instead of `EofZero`, causing `Wal::open` to fail with `Corruption` on restart. Fixed in `codec.rs` with permanent regression test `test_p0_wal_closed_segment_single_trailing_zero_padding_recovers_cleanly`.
- **Linearizable Reads (`raft.rs`, `grpc.rs`)**: Fixed Batched `ReadIndex` to obey Raft §6.4 strictly (coalescing only requests arriving *before* heartbeat dispatch, never reusing an already-in-flight heartbeat round). Made `--lease-read=false` the **safe default** (explicit opt-in `--lease-read=true` requires bounded clock drift `< 5%` and no unbounded VM pauses) and closed post-read lease verification across `eval_readonly_txn`, `linearizable_barrier`, and `range_stream_page`.
- **Streaming Snapshots, `ColdLog`, `PagedIndex` & `Defragment`**: Fenced streaming `InstallSnapshot` (pausing concurrent apply until local V3 snapshot sync succeeds, capturing `ClusterConfig` at `applied_index`, compacting Raft log before off-thread WAL purge, progress-based timeouts, heartbeat preservation). Fixed `DiskColdLog` monotonicity (`write_gen`/`synced_gen`), `MVC3` `cold.sync()` ordering, `PagedIndex` commit-or-rollback exception safety, `gc_cold_segments()` TOCTOU race, low-memory streaming `Defragment`, incompressible pseudorandom emergency reserve ballast, Linux cgroup v1/v2 `memory.current` accounting, and per-node scoped alarm disarm.
- **CURP 1-RTT Hardening & Opt-In Policy (`raft.rs`, `curp.rs`, `proxy.rs`, `kvox-client`)**: Fixed `fast_quorum` to always compute over total voting cluster members, enforced CURP recovery superquorum filtering (`>= floor(f/2) + 1`), bounded `committed_curp_in_term` with $O(1)$ hash-set snapshot collection, enforced `NOSPACE` on witness inserts, eliminated speculative revision collisions on concurrent writes, and made `--enable-curp` **explicit opt-in** (defaulting to standard 2-RTT Raft).

### 12.2 Security Hardening & RFC-Compliant HTTP/2 + gRPC Migration (Phase 2 — P0)
- **Complete RBAC & Auth Closure (`auth.rs`, `grpc.rs`, `proxy.rs`)**: Fixed the `Watch { key: "", range_end: "\0" }` RBAC bypass in `normalize_half_open_interval`, added missing RBAC checks across `LeaseRevoke`, `LeaseTimeToLive(keys=true)`, `LeaseLeases`, `LeaseKeepAlive` (including mid-stream token/permission revocation), `Put`/`DeleteRange`/`Txn(prev_kv=true)`, `Put(lease!=0)`, `Curp.WaitSynced`/`FetchCluster`, and `Watch.ProgressRequest`. Moved 100k-round PBKDF2 off the global MVCC read lock into `tokio::task::spawn_blocking` with constant-time dummy verification for unknown/passwordless users. Separated Client CA from Peer CA with mTLS SAN/CN identity binding to `sender_id` and eliminated `wire.rs` untrusted `Vec::with_capacity(u32)` remote OOM allocations and all remote panics (`eval_compare` inverted ranges, IPv6 host slicing).
- **Architecture Decision — Migrating Client gRPC & `proxy` to `hyper 1.x` + `h2` + `tonic 0.12` (Option A)**:
  - **Trade-off**: Replacing the hand-rolled `h2grpc.rs`/`hpack.rs` parser with `hyper 1.x` + `h2` + `tonic 0.12` (unified across `kvox` and `kvox proxy`) trades raw single-core prototype microbenchmark peak QPS (~950k custom-H2 + LeaseRead → ~95.9k safe-ReadIndex / ~162.9k opt-in LeaseRead) for **100% RFC 7540/7541 compliance**, unified RBAC enforcement (eliminating dual-track drift), native `gzip` compression, `grpc-timeout`, CVE-2023-44487 Rapid Reset & `CONTINUATION` flood protections, and zero custom protocol parser vulnerabilities.
  - **OOM Immunity Preservation**: Added `ByteLimitedIncomingBody` inside `serve_hyper_grpc` to enforce `max_request_bytes` (mapped to standard gRPC `RESOURCE_EXHAUSTED`) and `InFlightByteLimiter` per arriving HTTP/2 DATA frame before `tonic` buffers multi-MiB bodies, holding permits through unary RPC completion and keeping constrained-memory `oom-stress` peak RSS at **264 MiB** (≤ 280 MiB ceiling; **56 MiB** in redline mode).

### 12.3 Full etcd v3 Semantics, Kubernetes Compatibility & Operational Parity (Phases 3–4 — P1)
- **etcd v3 & K8s Parity**: Complete `Txn` pre-validation and order-independent nested conflict checks, `rpc.proto`-exact `RangeStream` chunk framing, `WithRequireLeader` (`hasleader: true`) stream & unary cancellation, `MVCS` Watch replay consistency, positive 63-bit restart-safe `Lease` IDs, `LeaseCheckpoint`, `NotSupportedForLearner` enforcement, `grpc.health.v1.Health`, `v3lockpb.Lock`, `v3electionpb.Election`, safe single-step `RemoveNode(leader)` handoff, and `--strict-reconfig-check=true` default.
- **K8s Operations, Monitoring & Migration**: DNS-preserving `PeerEndpoint` with deferred startup resolution, dynamic Pod IP re-resolution on reconnect, and `ServerName::DnsName` cert-manager mTLS; non-blocking zero-TOCTOU TLS hot reload (incl. `proxy` backend TLS); multi-URL `--listen-*-urls`; standard fail-closed `serde_norway` YAML parser; standard `etcd_*` & `grpc_server_*` Prometheus metrics; distroless-compatible Helm Chart (`--id=auto`, `kvox healthcheck`, `kvox sleep`, `startupProbe`, `preStop`, real `hard` anti-affinity, `restricted` PSS, deduplicated `ServiceMonitor`); O(page_size) streaming `kvoxutl migrate` preserving leases and propagating auth errors; hardened `kvoxutl mirror` with background target lease keepalive, token re-auth/failover, automatic source compaction resync+prune, strict `lag_revisions == 0` cutover barrier, and `--password-file`/env credential resolution.

### 12.4 Explicit Unsupported Non-Goals (Honest Scope Boundary)
1. Legacy **etcd v2** HTTP/JSON API (rejected fail-closed if `--enable-v2=true`).
2. **gRPC-Gateway** HTTP/JSON REST transcoding.
3. Offline **`bbolt`** binary database file format (use `KSDB` v1 + `kvoxutl migrate`/`mirror`).
4. Raft **Joint Consensus** simultaneous multi-member swaps (strict single-step Raft §4.1 only).
5. External **OIDC / JWKS** identity federation (built-in PBKDF2/HMAC auth + X.509 mTLS CN RBAC only).

---

## 13. v0.6.0 R15–R16 Architecture Leap: `h2spec 146/146` Zero-Mutex `h2core`, Follower `ReadIndex`, Binary `PeerForward` & Modular Decomposition

After Phase 1–5 hardening proved 100% RFC/security/OOM correctness via `hyper` + `h2 0.4` + `tonic`, Full-LTO `sample` flamegraphs revealed that ~85% of user-space CPU on linearizable reads went into `h2 0.4` per-stream `Arc<Mutex<StreamsInner>>` locks, `http::HeaderMap` allocations, and redundant static HPACK encoding — while `kvox`'s MVCC + protobuf layer consumed only ~4% CPU. R16 reclaimed and surpassed pre-hardening performance **without sacrificing a single RFC 7540/7541, RBAC, OOM, or `F_FULLFSYNC` guarantee**.

### 13.1 `h2spec --strict` 146/146 Zero-Mutex HTTP/2 Engine (`kvox-server/src/h2core/`, `hpack.rs`)
- **Architecture**: Built a single-task, zero-mutex HTTP/2 connection engine (`h2core/{mod,frames,fast_kv,bridge}.rs`) paired with a strict RFC 7541 dynamic HPACK + Huffman codec (`hpack.rs`).
- **Key Mechanisms**:
  - Dynamic HPACK header/trailer priming (`[0x88, 0xbf]` 2-byte response headers, `[0xbe]` 1-byte `grpc-status: 0` trailers), 256 KiB coalesced socket writes, and RFC 7540 §8.1 early stream abort draining (`server_reset_ring`).
  - Zero-allocation `SingleKey` ReadIndex batching (`PendingReadKind::SingleKey { key: SmallVec<[u8; 64]>, keys_only }` + lazy fallback payload), `PendingReadBatch` (one `Arc<ReadBatchSlot>` per read wave), and zero-copy streaming `MvccStore::fast_range_with` + `encode_range_slices_into` for K8s `LIST limit=50` and single-key `GET limit=1`.
  - Native batched Watch streaming directly on `h2core` with per-stream `OwnedSemaphorePermit` backpressure (`WATCH_STREAM_MAX_INFLIGHT = 32`).
  - Clean `tonic::Routes` bridge (`h2core/bridge.rs`) for `gzip`-compressed RPCs, streaming RPCs, and control-plane services, preserving unified `KvoxNode` RBAC, `grpc-timeout`, `hasleader`, `NotSupportedForLearner`, up-front 5-byte `InFlightByteLimiter` admission, and CVE-2023-44487 Rapid Reset & `CONTINUATION` flood caps.
- **Mandatory Conformance Gate**: Verified **146/146 passed (0 skipped, 0 failed)** under official `h2spec --strict` in both Plaintext (`h2c`) and TLS (`h2` ALPN), enforced automatically on every push/PR via `make h2spec` (`scripts/test-h2spec.sh`) in `.github/workflows/ci.yml`.

### 13.2 Raft §6.4 Local Follower `ReadIndex` & Zero-Copy Binary `PeerForward` (`KVPX` Wire v2)
- **Local Follower `ReadIndex` (`PEER_FEAT_FOLLOWER_READ_INDEX`)**: Voting Followers coalesce local linearizable reads into a single `ReadIndexReq` to the Leader over the persistent binary `KVPX` channel, receive a quorum-confirmed `(commit_index, term)` (`ReadIndexResp`), wait strictly for local `applied_index >= read_index`, and serve directly from local `MvccStore` (zero cross-node payload forwarding, scaling 3-node cluster reads to **1.55M–1.57M QPS**). When Auth/RBAC is enabled, Followers re-verify permissions *after* `applied_index >= read_index` inside `resolve_pending_reads` so concurrent role revocations are strictly linearizable.
- **Binary `PeerForward` (`PEER_FEAT_PEER_FORWARD`)**: Follower writes (`Put`, `DeleteRange`, write `Txn`) forward over the persistent binary `KVPX` channel (`ForwardProposeReq/Resp`) with zero-protobuf `CommandResult::encode_wire` framing and trailing `auth_rev: u64`. The Leader tracks `last_proposed_auth_index` and rejects forwarded writes with retryable `Canceled` (triggering transparent `tonic` fallback) whenever an Auth mutation is in flight or `auth_rev != mvcc.auth_revision()`, guaranteeing linearizable RBAC without extra round trips.
- **Cross-Version Rolling Upgrade Safety**: Both capabilities are dynamically negotiated via `PeerHandshake` feature bitmasks; pre-R16 peers automatically use `tonic` forwarding until upgraded, verified by automated unit test `test_r16_cross_version_peer_capability_negotiation_legacy_interoperability`.

### 13.3 1-Thread Isolated Raft Runtime, Leader Zero-Double-Decode & Self-Healing Concurrent CURP
- **1-Thread Isolated Raft Runtime**: Dedicated single-threaded Tokio runtime (`raft_rt`) for `RaftDriver` + `PeerTransport` eliminates cross-core wake hops, paired with non-blocking peer fast writes (≤ 128 KiB) and smooth EWMA decay on `est_read_concurrency` (preventing stale concurrency targets from stalling mixed/multi-tenant workloads).
- **Leader Zero-Double-Decode**: Leader caches parsed `StateMachineCommand` payloads (≤ 64 KiB) for `apply_committed_entries`, boosting the fast-disk CPU write ceiling (`--wal-sync-mode=fsync`) **4.32×** over R15 to **171.2k / 177.3k QPS**.
- **Self-Healing Concurrent Disjoint CURP**: Leader tracks `unapplied_rev_deltas` across in-flight disjoint CURP proposals so concurrent WAN writes predict exact MVCC revisions without spurious fallback, restoring **99.75% (`399/400`)** CURP 1-RTT fast-path hit rate (**2.04×–2.09× QPS**) on unmodified Go `benchmark` via `kvox proxy`.

### 13.4 Modular Workspace Decomposition, Dependency Hygiene & Observability
- Decomposed the five largest monolith files (`raft.rs`, `store.rs`, `h2grpc.rs`, `h2core.rs`, `node.rs`) into cohesive submodules (`raft/{mod,handlers,tests}.rs`, `store/{mod,snapshot,tests}.rs`, `h2grpc/{mod,fast_proto,tests}.rs`, `h2core/{mod,frames,fast_kv,bridge}.rs`, `node/{mod,types,driver,tests}.rs`) with zero API breakage and zero performance drift.
- Removed 6 unused direct workspace dependencies (`h2`, `prost-types`, `crc32fast`, `parking_lot`, `tracing` in `kvox-consensus`, `tracing-subscriber` in `kvox-bench`) for clean Rust 1.100+ manifest builds.
- Added 5 R16 Prometheus metrics (`kvox_follower_read_index_total`, `kvox_peer_forward_writes_total`, `kvox_h2_active_connections`, `kvox_h2_active_streams`, `kvox_h2_rapid_reset_rejected_total`), Grafana dashboard panels (`deploy/grafana-dashboard.json`, 20 panels), and alert rule `KvoxH2RapidResetAttack` (`deploy/prometheus-alerts.yml`, 10 rules), verified across **1,820 deterministic chaos DST seeds** (`make sim`).

---

## 14. v0.7.0 Enterprise Production Hardening, Cryptographic Envelopes, 6-Parser Fuzzing & Real Linux Verification (R17)

### 14.1 Pure-Rust AES-256-GCM Encryption-at-Rest & Online Key Rotation (`kvox-storage/src/crypto.rs`)
- **Decision**: Implemented optional envelope encryption (`--encryption-config <yaml>`) using `ring::aead::AES_256_GCM` (100% safe Rust, zero `unsafe`, zero OpenSSL) modeling Kubernetes `EncryptionConfiguration` semantics: `providers[0]` is the active write provider (`aesgcm` key or `identity` plaintext), while all remaining providers act as historical read/decrypt keys for seamless zero-downtime key rotation and rollback.
- **Format & Nonce Discipline**:
  - **Self-describing frame envelopes (`KVE1`)**: Embed `key_id` + unique 96-bit nonce (`[4B CSPRNG random_prefix | 8B monotonic AtomicU64 counter]`, guaranteeing zero nonce reuse across 2^64 records and across process restarts) + domain-separated AAD (`wal`, `cold`, `snap-chunk:<seq>`, `ksdb-chunk:<seq>`) + 16-byte GCM authentication tag. Chunk sequence binding prevents ciphertext chunk reordering/truncation attacks in streaming `MVC4`/`MVD2` snapshots and `KSDB` v2 backups.
  - **Zero-overhead off-by-default path**: When `--encryption-config` is omitted, `Option<Arc<EncryptionProvider>>` is `None`, adding zero heap allocations and zero CPU overhead to the plaintext path.
  - **Zero-downtime online rotation**: `spawn_security_hot_reloader` reloads `--encryption-config` on `SIGHUP` or SHA-256 mtime change, atomically swapping the active `KeyRing` inside `EncryptionProvider`, incrementing `kvox_encryption_key_rotations_total`, emitting an `encryption_key_rotated` audit event, and enabling operators to immediately trigger `Compact + Defragment + Snapshot` (which rewrites ColdLog, rotates WAL segments, and writes a fresh encrypted snapshot under the new KeyID) so retired keys can be deleted safely before restart.
- **Verification**: Real 3-node Linux 6.6 XFS (`fdatasync` + AMD EPYC AES-NI) measured **`-0.20%` to `-0.63%`** `Put c=256` overhead (`95,043` vs `95,436` QPS) and **`0%`** `Range` degradation; 100-seed encryption+rotation+bitflip DST (`1,200` bitflips rejected, `600` rotations) and `make compat` §27 confirmed **0 plaintext occurrences** across `.wal`/`.vlog`/`.snap`/`.ksdb` and fail-closed rejection on 1-byte tamper, wrong KeyID, or missing config.

### 14.2 6-Parser Million-Input Fuzzing & Real DoS Bugs Caught (`fuzz/`, `tests/parser_fuzz_regression.rs`)
- **Decision**: Built dual-mode fuzzing across all 6 parsers exposed to untrusted input (`h2core/frames.rs`, `hpack.rs`, `fast_proto.rs`, `wire.rs`, `codec.rs`, `tls.rs`): native `cargo +nightly fuzz` targets under `fuzz/fuzz_targets/` plus a stable-Rust deterministic structured/mutated fuzz harness (`parser_fuzz_regression.rs`) whose boundary corpus runs permanently in `make check` and scales to `1,000,000` inputs/target (`6,000,000` total) via `make fuzz`.
- **Two Real Production DoS Bugs Discovered & Eliminated Before Release**:
  1. `h2grpc/mod.rs` `parse_grpc_timeout`: `s.split_at(s.len() - 1)` panicked on multi-byte UTF-8 input like `"1é"` because `len - 1` landed inside a multi-byte character; fixed with an upfront `!s.is_ascii()` guard.
  2. `h2core/frames.rs`: `Instant::now() + duration` panicked with arithmetic overflow on extreme `grpc-timeout: 99999999H`; fixed by clamping to 1 year and using `checked_add`.

### 14.3 SRE Offline Diagnostics (`kvoxutl inspect`/`verify`), Quorum-Safe `defrag --cluster` & JSONL Security Audit Log
- **Decision**: Added strictly read-only `kvoxutl inspect --data-dir` (revision span, CRC32C/AEAD health, encryption KeyID inventory, and Top-N key prefix byte distribution) and `kvoxutl verify --data-dir` (full-disk CRC32C/AEAD/snapshot-chain integrity returning exact exit code 0/1) using a dedicated read-only ColdLog reader (`read_cold_record_readonly`) that never acquires write locks or mutates files. Added quorum-safe `kvoxutl defrag --endpoints ... --cluster` that queries `Maintenance.Status` across all endpoints, executes `Defragment` on **Followers first and Leader last**, and aborts immediately on any single-node failure so quorum availability is never risked.
- **Security Audit Log (`audit.rs`)**: Optional (`--audit-log-path`, `--audit-log-max-mb`, disabled by default with zero hot-path overhead) structured JSONL audit log backed by a bounded `4,096`-entry non-blocking `crossbeam_channel` and atomic size rotation (`.jsonl` → `.jsonl.1`..`.10`). Strict redaction policy guarantees passwords, Bearer tokens, and encryption secrets are **never** accepted by the logger API or serialized to disk.

### 14.4 `kvox proxy` Watch Coalescing, Bounded `gzip` Watch Bridge & `grpc.rs` Modular Split
- **Decision**: Implemented zero-loss same-prefix Watch Coalescing in `kvox proxy` (`proxy_watch.rs`): downstream watchers sharing `(WatchPrincipal, key, range_end, filters, prev_kv, fragment)` share a single upstream `Watch` stream with `last_rev + 1` automatic upstream disconnect/leader-failover resumption and compaction cancel propagation.
- **Subtle Protocol Invariant Caught by Verification**: An initial ring-buffer replay fast path for historical `start_revision > 0` bypassed the backend's authoritative `compact_revision` check when keys had already been compacted. Removing the historical ring bypass ensures `start_revision > 0` always opens an authoritative backend stream (still coalescing simultaneous same-rev joiners) and preserves etcd's exact 2-frame compacted cancellation (`created: true`, then `canceled: true, compact_revision`).
- **RBAC Security Boundary**: `WatchPrincipal` strictly partitions coalesced groups by authenticated Bearer token SHA-256 digest / verified mTLS CN — distinct identities never share an upstream Watch stream. Verified **1,000 → 1** upstream watcher compression (≥ 200× target) on both macOS and Linux with 25,000/25,000 lossless events.
- **Modularity & Hygiene**: Replaced the remaining `unimplemented!` in `h2core/bridge.rs` with bounded `flate2` `gzip` Watch decoding (guarded against zip-bombs via `max_request_bytes`), and split the final monolith `crates/kvox-server/src/grpc.rs` (~4,745 LOC) into 10 focused submodules under `crates/kvox-server/src/grpc/`.

### 14.5 Real Linux 6.6 XFS Kernel & cgroup v2 Verification + CI `kube-apiserver` Gate
- **Decision**: Verified every Linux kernel storage primitive (`fallocate`, `fdatasync`, `0` `.wal`/`.vlog` `fsync`, `fadvise64(POSIX_FADV_DONTNEED)`), cgroup v2 hard memory ceiling (`MemoryMax=256M` & `MemoryMax=96M`, `MemorySwapMax=0`, `oom_kill == 0`), `h2spec 147/147`, `make sim` (1,920 seeds), `make fuzz` (6,000,000 inputs), `make compat` (§1–§28), `make chaos` (Phase A–D), `make k8s` (`kube-apiserver v1.37.0`), `make proxy-wan`, and full 3-node benchmarks on real Linux x86\_64 hardware, while hardening `test_p0_wal_persist_failure_poisons_node_fail_closed` to block upcoming WAL segment paths with directories (`EISDIR`) so it passes reliably under both root (`CAP_DAC_OVERRIDE`) and non-root environments.
- **TCP Tuning Evaluation**: Verified `TCP_NODELAY` + `TCP_KEEPALIVE` already active on all client/peer links; declined `SO_REUSEPORT` because long-lived multiplexed HTTP/2 gRPC streams gain 0% steady-state QPS while risking silent port-bind overlap during rolling restarts.
- **CI & Cloud-Native Packaging**: Added a dedicated `k8s-e2e` GitHub Actions job (`ubuntu-latest`, real `kube-apiserver v1.37.0` + `kubectl` cached) and upgraded `charts/kvox` to `0.7.0` with `encryption`, `auditLog` (compatible with `readOnlyRootFilesystem: true`), and optional `backupCronJob` (`kvoxutl migrate` + retention pruning).
