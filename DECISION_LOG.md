# `retcd` Architecture & Engineering Decision Log

> **Contract Lock-In (Phase 0 — Pre-Code Commitment)**  
> This document locks in system goals, boundaries, algorithmic and storage trade-offs, hardware-grounded durability parity, and anti-cheating acceptance criteria prior to writing implementation code.

---

## 1. System Goals & Scope Boundaries

### Core Objective
Design and build **`retcd`** from scratch in Rust: a production-grade, distributed, strongly consistent (linearizable) MVCC key-value store that is **wire-compatible with the etcd v3 gRPC core API subset** (`etcdserverpb` / `mvccpb`), engineered to dramatically outperform stock Go `etcd` (v3.7.4) on throughput, tail latency (p99/p999), WAN write latency, and memory efficiency under **strictly equivalent crash-recovery durability semantics**.

### Quantitative Delusional Targets (3-Node Cluster, Same Apple M1 8C/16GB Host)
Baseline control: Real stock Go **`etcd v3.7.4`** 3-node cluster, measured with official `etcd` `benchmark` binary and unified `retcd-bench` harness.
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
- **Native CURP Extension (`retcd.curp.Curp`)**: 1-RTT speculative fast-path proposal + `WaitSynced` slow-path fallback, consumed by `retcd-client` for WAN benchmarks and DST verification.

### Explicit Non-Goals (Architectural Purity)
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
1. **`retcd` default durability mode (`--wal-sync-mode=full`) MUST execute `fcntl(fd, F_FULLFSYNC)` on macOS** (and `fdatasync` on Linux) on every WAL commit batch before any entry is counted as persisted or acknowledged to a client — matching `etcd` WAL's exact physical non-volatile flush barrier.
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
| Determinism & Verification | Hard (coupled to Tokio/IO) | Hard | **Pure state machine + deterministic `Clock` / `Transport` / `Storage` traits -> `retcd-sim` DST** |

### Architectural Details & Safety Invariants
1. **Pipelined Raft Engine (`retcd-consensus`)**:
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

### `retcd` Storage Architecture (`retcd-storage` + `retcd-mvcc`)
1. **Segmented Preallocated Append-Only WAL (`retcd-storage`)**:
   - Fixed-size preallocated segments (default 64 MiB via `F_PREALLOCATE` on macOS / `fallocate` on Linux) to avoid APFS extent metadata updates on every write.
   - Zero-copy compact binary frame format: `[magic: 2B][kind: 1B][flags: 1B][len: 4B][crc32c: 4B][payload: len B]`, supporting Raft entries, HardState updates, and CURP witness records.
   - **Adaptive Group Commit**: A dedicated writer thread drains all queued WAL write batches into a single reusable aligned write buffer (`Vec<u8>`), issues one contiguous `write_all` + one `F_FULLFSYNC` (or `fsync` in `fsync` mode), and notifies all waiters in the batch simultaneously.
   - **Crash Recovery & Truncation**: On startup, scans segments in order, validates every CRC32C frame, cleanly stops at any torn tail frame (crash mid-write), replays into Raft log + MVCC, and supports atomic Raft log truncation (on conflict) and prefix compaction after Snapshot.
   - **Snapshots**: Periodic background point-in-time MVCC snapshot written to a temporary file with CRC32C footer, `F_FULLFSYNC`'d, and atomically `rename()`d + directory `fsync`'d, allowing safe WAL segment reclamation without 100ms BoltDB micro-stalls.
2. **Lock-Free / Sharded Zero-Copy MVCC Engine (`retcd-mvcc`)**:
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
2. **Deterministic Simulation Testing (`retcd-sim`)**:
   - Pure deterministic discrete-event simulator injecting asymmetric network partitions, packet drop/reorder/jitter, leader kills, node crash+restart with WAL replay (including torn tail frames), slow disk writes, and clock drift across **≥ 100 random seeds**.
3. **Linearizability Checker**:
   - Wing & Gong / Porcupine-style concurrent history linearizability checker verifying 0 violations across concurrent `Put`/`Range`/`Delete`/`Txn` under active fault injection and failover.
4. **Real Client Compatibility**:
   - Automated E2E test suite running real `.tools/etcd/etcdctl` against a live 3-node `retcd` cluster covering KV, Txn, Compact, Watch (live + replay + cancel), Lease (grant/attach/keepalive/ttl/revoke/expire), and Maintenance Status.
5. **Iterative Profiling & Optimization Loop (≥ 3 Rounds)**:
   - One-command reproducible `scripts/bench-vs-etcd.sh` testing 3-node `etcd v3.7.4` vs 3-node `retcd` (warm-up + steady-state, QPS, avg/p50/p95/p99/p999, RSS, CPU, fsync count) across all required workloads, with each optimization round measured and logged honestly in `BENCHMARK_REPORT.md`.
6. **Hard Engineering Gates**:
   - `cargo fmt --all -- --check` == 0 diff
   - `cargo clippy --workspace --all-targets -- -D warnings` == 0 warnings
   - `#![deny(unsafe_code)]` workspace-wide (only one tiny isolated `retcd-storage/src/fsync.rs` module allowed `unsafe` for `libc::fcntl(F_FULLFSYNC)` / `F_PREALLOCATE` / `F_NOCACHE` with explicit safety invariants and unit tests)
   - Zero `unwrap()`/`expect()` on request hot paths; `thiserror` typed error hierarchy; `tracing` logs; Prometheus `/metrics`; graceful shutdown.

---

## 7. v0.2 Architecture Evolution: Production Storage Tiering, Tail-Latency Elimination & Kubernetes Compatibility

After v0.1 proved ~1M QPS linearizable reads and 3x+ write throughput under strict `F_FULLFSYNC`, empirical profiling exposed three production-readiness gaps: (1) ~822 MB–1.1 GB 3-node RSS after ~650k uncompacted writes, (2) 84–196 ms `p999` write latency spikes during simultaneous snapshots and WAL rotations, and (3) untested compatibility with a real Kubernetes `kube-apiserver`. v0.2 resolves all three without relaxing `F_FULLFSYNC` durability or regressing hot-path throughput.

### 7.1 Cold/Hot Hybrid MVCC Engine & Memory Ceiling Control
1. **Segmented CRC32C Cold Value & History Log (`retcd-storage/src/cold_log.rs`)**:
   - Abstracts cold storage behind `ColdBackend` (`DiskColdLog` in production, `MemColdLog` with unsynced crash-loss simulation in `retcd-sim`).
   - **Zero-syscall foreground `append()`**: Appends purely into a 256 KiB userspace buffer; a dedicated `retcd-cold-flush` thread asynchronously writes rotated buffers to 16 MiB `.vlog` files with `F_NOCACHE` + `IoPacer` WAL-gap pacing. Reads check LRU cache -> active buffer -> in-flight queue -> lock-free positional `pread` + hardware CRC32C in strict causal order.
   - **Lock-free `sync()`**: Hands off the active tail in <5 µs, drains the flusher, and on macOS APFS uses POSIX `fsync` on prefix dirty segments followed by a single final `F_FULLFSYNC` barrier so every dirty cold segment is persisted to NAND before any snapshot references it without stalling foreground `apply_batch()`.
2. **Tiered `MvccStore` (`retcd-mvcc/src/store.rs`)**:
   - Retains the 64-shard Seqlock point-lookup map (`HotPointEntry::{Inline, Cold}`) so small latest-revision `Range` reads stay ~970k QPS while large values (> 4 KiB) spill directly to `ColdBackend` without bloating RAM.
   - Detaches small values from parent network buffers and reuses canonical key `Bytes` on overwrite, preventing follower `AppendEntries` frames from pinning multi-kilobyte slabs.
   - Spills per-key historical versions beyond `hot_history_spill_len = 12` into compact `ColdChunkMeta` records and spills `rev_events` in blocks of 256 revisions into `RevBlockMeta` records (`hot_ram_bytes` drops to ~220 KiB after `Compact`).
   - `Compact` reads boundary chunks via `read_uncached()` and evicts the cold LRU cache (`clear_cache()`), preventing compaction from populating 3 × cache budget with dead historical data.
3. **Allocator & Quota Enforcement (`mimalloc`, `--quota-backend-bytes`, `NOSPACE`)**:
   - Integrated `mimalloc` as `#[global_allocator]` in `retcd-server` (preserving workspace-wide `#![deny(unsafe_code)]`) for aggressive OS page purging.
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
- Expanded `retcd-sim` DST to **340 random seeds** (320 fault-injection cold-tier + snapshot-chain + historical-MVCC-read seeds + 20 `NOSPACE` quota/compact/defrag recovery seeds, plus permanent regression tests for Seed 16 cold-chunk compact boundary ordering and Seed 1009 crash-atomic defrag snapshot pinning) — 0 violations.
- Added `scripts/test-k8s-apiserver.sh` (`make k8s`) verifying real `kube-apiserver v1.37.0` E2E functionality and head-to-head K8s API performance against 3-node stock `etcd v3.7.4`.
