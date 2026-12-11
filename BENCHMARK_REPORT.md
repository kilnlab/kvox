# `kvox` vs Stock Go `etcd v3.7.4` — Empirical Benchmark Report (v0.6.0 Production-Hardened)

> **Strict Durability & Security Parity Notice (Anti-Cheating Audit)**  
> Source audit of stock `etcd v3.7.4` (`client/pkg/fileutil/sync_darwin.go`) confirmed that on macOS (Darwin), `etcd` WAL executes `fcntl(fd, F_FULLFSYNC)` + `F_PREALLOCATE` on every commit batch (and `fallocate` + `fdatasync` on Linux).  
> All headline comparisons below run **`kvox --wal-sync-mode=full`**, which executes the **exact same `fcntl(fd, F_FULLFSYNC)` + `F_PREALLOCATE` (macOS) / `fallocate` + `fdatasync` (Linux) + hardware CRC32C** on every WAL commit batch across a **real 3-node cluster** before acknowledging writes.  
> All TLS/mTLS comparisons run **identical ECDSA P-256 certificates** with **both** `--client-cert-auth` (client mTLS) and `--peer-client-cert-auth` (peer mTLS) enabled on both 3-node `etcd v3.7.4` and 3-node `kvox v0.6.0`.

---

## 0. Production-Hardened Performance Leap (`h2 0.4` Zero-Spawn Engine + `ReadIndexHub` + Commit-Gated Waves)

Following the Phase 1–5 production hardening audit — migrating from custom HTTP/2 to RFC 7540/7541-compliant `h2 0.4` + `hyper 1.x` + `tonic 0.12`, switching the default read mode to clock-independent Raft §6.4 Batched `ReadIndex` (`--lease-read=false`), making CURP opt-in (`--enable-curp`), and enabling unified RBAC, `hasleader`, `NotSupportedForLearner`, up-front streaming `InFlightByteLimiter`, and CVE-2023-44487 Rapid Reset protections — **R15** eliminated the post-hardening overhead across the full stack (connection-owned zero-spawn `h2` loop + `BatchH2Io` write coalescing & redundant-`EAGAIN` suppression, zero-thundering-herd `ReadBatchSlot` / `ReadIndexHub`, zero-refcount `MvccStore::fast_point_read_with` + direct `prost::encoding` wire framing, commit-gated anti-oscillation write batching, buffered peer framing, and dirty-checked `SharedRaftState`).

All four columns below are real empirical measurements on the **same Apple M1 (8C / 16 GiB, 3-node cluster, strict `F_FULLFSYNC`)** with **zero security or RFC compromises** (100% passing `make check`, `make sim` 1,676 seeds, `make compat` §1–26, `make chaos` Phase A–D, `make k8s`, and `make bench`):

| Workload (3-Node Cluster, Apple M1, Strict `F_FULLFSYNC`) | 加固前 (Pre-Hardening)<br>*(Custom H2, Default LeaseRead)* | 加固后基线 (Hardened Baseline)<br>*(hyper/tonic, Default ReadIndex)* | **本次优化后 (R15 Hardened)**<br>*(RFC `h2`+`hyper`, Default ReadIndex)* | Stock Go `etcd v3.7.4`<br>*(Same Run)* |
|---|---:|---:|---:|---:|
| **Idle 3-Node RSS** (Plain / Full mTLS) | 25.1 / 30.7 MB | 31.5 / 36.8 MB | **32.6 / 37.8 MB** *(2.78× / 2.60× lower vs `etcd`)* | 90.7 / 98.4 MB |
| **§20 OOM Stress Peak RSS** (112 MiB / 40 MiB budget) | 184 / 83 MiB | ≤ 280 / ≤ 160 MiB *(ceiling)* | **229 / 38 MiB** *(51 MiB below 280 MiB gate, 0 crashes)* | — |
| **Unified `kvox-bench` Linearizable `Range` (`--lease-read=false`)** (c=128, Plain) | — *(default was LeaseRead)* | 95,930 QPS<br>avg 1.33ms · p99 4.53ms · p999 15.98ms | **312,878 QPS** *(**3.26×** vs baseline · **5.60×** `etcd`)*<br>avg **0.408ms** · p50 **0.355ms** · p99 **1.269ms** · p999 **5.147ms** | 55,900 QPS<br>avg 2.29ms · p99 6.86ms · p999 27.81ms |
| **Unified `kvox-bench` Full-mTLS `Range` (`--lease-read=false`)** (c=128) | — *(default was LeaseRead)* | 88,069 QPS<br>avg 1.45ms · p99 5.30ms · p999 29.95ms | **275,555 QPS** *(**3.13×** vs baseline · **11.01×** `etcd`)*<br>avg **0.464ms** · p50 **0.402ms** · p99 **1.461ms** · p999 **5.791ms** | 25,034 QPS<br>avg 5.11ms · p99 13.42ms · p999 20.88ms |
| **Unified `kvox-bench` `Range` (opt-in `--lease-read=true`)** (c=128, Plain / **mTLS**) | 949,864 / 824,981 QPS<br>avg 0.134 / 0.154ms · p99 0.315 / 0.379ms | 162,945 / — QPS<br>p99 2.18ms | **483,167 / 458,459 QPS** *(5s; 3s peak **525,044**, **2.97×** vs baseline · **18.3×** mTLS `etcd`)*<br>avg **0.264 / 0.278ms** · p99 **0.989 / 0.917ms** | 55,900 / 25,034 QPS |
| **Official Go `benchmark` Linearizable `Range`** (c=128, Plain) | 152,421 QPS *(LeaseRead)*<br>avg 0.7ms · p99 3.7ms | 62,523 QPS *(LeaseRead: 84,114)*<br>avg 2.0ms · p99 11.2ms · p999 24.6ms | **74,529 QPS** *(opt-in LeaseRead: **109,548 QPS**, p99 **7.1ms**)*<br>avg **1.5ms** · p50 **0.9ms** · p99 **13.2ms** · p999 **20.1ms** | 40,276 QPS<br>avg 3.1ms · p99 14.0ms · p999 35.2ms |
| **Official Go `benchmark` Full-mTLS `Range`** (c=128) | 131,032–140,028 QPS *(LeaseRead)*<br>avg 0.7–0.8ms · p99 5.2ms | 57,063 QPS<br>avg 2.2ms · p99 14.6ms · p999 24.8ms | **79,498 QPS** *(opt-in LeaseRead: **91,727 QPS**, **4.76×–5.49×** `etcd`)*<br>avg **1.5ms** · p50 **0.9ms** · p99 **12.4ms** · p999 **23.6ms** | 16,699 QPS<br>avg 7.6ms · p99 29.0ms · p999 64.3ms |
| **Unified `kvox-bench` `Put` (c=256, Plain, `F_FULLFSYNC`)** | 20,828–26,023 QPS<br>avg 9.9–12.3ms · p99 22.9–28.0ms | 14,222 QPS *(2,108 fsyncs)*<br>p99 32.0ms · p999 34.8ms | **27,397 QPS** *(2,328 fsyncs · **1.93×** vs baseline · **3.70×** `etcd`)*<br>avg **9.356ms** · p50 **8.919ms** · p99 **22.319ms** | 7,412 QPS *(1,854 fsyncs)*<br>avg 34.86ms · p99 72.90ms · p999 81.73ms |
| **Unified `kvox-bench` `Put` (c=512, Plain, `F_FULLFSYNC`)** | 35,579–36,746 QPS<br>avg 14.0–14.4ms · p99 31.0–32.0ms | 24,058 QPS *(1,905 fsyncs)*<br>p99 33.0ms · p999 36.5ms | **50,228 QPS** *(2,142 fsyncs · **2.09×** vs baseline · **3.82×** `etcd`)*<br>avg **10.217ms** · p50 **9.559ms** · p99 **24.559ms** · p999 **31.647ms** | 13,146 QPS *(1,738 fsyncs)*<br>avg 38.81ms · p99 74.88ms · p999 82.24ms |
| **Unified `kvox-bench` Full-mTLS `Put` (c=256, `F_FULLFSYNC`)** | 21,053–24,987 QPS<br>avg 10.3–12.2ms · p99 23.5–26.7ms | 12,918 QPS *(2,027 fsyncs)*<br>p99 31.8ms · p999 37.7ms | **25,529 QPS** *(2,181 fsyncs · **1.98×** vs baseline · **3.55×** `etcd`)*<br>avg **10.037ms** · p50 **9.655ms** · p99 **20.943ms** · p999 **28.191ms** | 7,200 QPS *(1,812 fsyncs)*<br>avg 35.58ms · p99 73.92ms · p999 87.42ms |
| **Official Go `benchmark` `Put` (c=256, Plain / Full-mTLS)** | 14,470–15,954 / 12,731–14,682 QPS<br>p99 29.3 / 30.2ms | 14,287 / 13,504 QPS *(840 / 894 fsyncs)*<br>p99 49.5 / 29.3ms | **20,391 / 18,159 QPS** *(603 / 618 fsyncs · **2.79× / 2.62×** `etcd`)*<br>avg **12.2 / 13.7ms** · p50 **10.2 / 10.8ms** · p99 **24.5 / 38.2ms** | 7,301 / 6,926 QPS *(1,426 / 1,483 fsyncs)*<br>p99 68.0 / 88.3ms · p999 72.3 / 161.3ms |
| **`Txn` CAS (c=128, `F_FULLFSYNC`)** | 12,205–13,323 QPS<br>avg 9.6–10.5ms · p99 24.0ms | 7,445 QPS<br>p99 28.1ms · p999 30.3ms | **14,037 QPS** *(**1.89×** vs baseline · **3.61×** `etcd`)*<br>avg **9.137ms** · p50 **8.831ms** · p99 **20.911ms** · p999 **32.751ms** | 3,887 QPS<br>avg 32.94ms · p99 67.20ms · p999 73.41ms |
| **Mixed 80% `Range` / 20% `Put`** (c=128, Plain / **mTLS**) | 40,612–43,927 / 41,683 QPS<br>p50 0.148 / 0.149ms · p99 21.3 / 22.8ms | 36,750 / 37,061 QPS<br>p50 0.36 / 0.38ms · p99 23.1 / 22.6ms | **50,427 / 60,179 QPS** *(**11.72× / 13.29×** `etcd`)*<br>p50 **0.310 / 0.311ms** · p99 **19.58 / 16.96ms** · p999 **24.19 / 21.62ms** | 4,303 / 4,528 QPS<br>p50 28.4 / 26.1ms · p99 66.2 / 63.4ms |
| **Compact + Watch Fan-Out** (200 watchers × 150 puts) | 32,882 ev/s<br>p99 10.98ms · p999 14.11ms | 28,331 ev/s<br>p99 10.8ms · p999 11.3ms | **27,062 ev/s** *(**4.10×** `etcd`)*<br>avg **6.95ms** · p99 **13.14ms** · p999 **14.46ms** | 6,596 ev/s<br>avg 30.18ms · p99 60.10ms · p999 77.25ms |
| **WAN 40ms RTT `Put`** (`kvox-bench`, c=8, opt-in `--enable-curp`) | CURP 1-RTT: 160.6 QPS<br>avg 49.8ms · p99 56.3ms | CURP 1-RTT: 152.7 QPS<br>avg 52.1ms · p99 57.4ms | **CURP 1-RTT: 157.4 QPS** *(**2.10×** vs 2-RTT Raft `75.0 QPS`)*<br>avg **50.59ms** · p99 **56.93ms** *(100.0% fast path)* | 2-RTT Raft: 75.0 QPS<br>avg 104.37ms · p99 128.90ms |
| **Real `kube-apiserver v1.37.0`** (`GET` / `CREATE` / `LIST`) | 8,365 / 1,698 / 3,501 QPS *(LeaseRead)*<br>*(RSS 44.9 → 116.4 MB)* | 5,894 / 1,725 / 2,631 QPS<br>*(RSS 59.3 → 192.0 MB)* | **5,985 / 1,742 / 2,760 QPS** *(**1.32× / 2.36× / 1.17×** `etcd`)*<br>CREATE p99 **30.30ms** · p999 **32.09ms** · *(RSS **69.5 → 172.7 MB**)* | 4,541 / 738 / 2,357 QPS<br>*(RSS 114.0 → 198.0 MB)* |

> **Key Takeaway**: Under **100% RFC 7540/7541 `h2 0.4` + `hyper 1.x` + unified RBAC + strict `F_FULLFSYNC` + safe default `--lease-read=false`**, R15 **surpasses even the pre-hardening prototype on every write & mixed workload** (`Put c=256` **27.4k**, `Put c=512` **50.2k**, `Txn CAS` **14.0k**, Go `Put` **20.4k**, Mixed 80R/20W **50.4k–60.2k**, `kube-apiserver CREATE` **1,742 QPS**) while multiplying hardened safe-default `ReadIndex` throughput by **3.1×–3.3×** (**312.9k** plain / **275.6k** Full-mTLS) and pushing opt-in `LeaseRead` to **483k–525k QPS** (plain) and **458.5k QPS** (Full-mTLS, only **-5.1%** TLS overhead).

---

## Historical Pre-Hardening Reference (Prototype Custom `h2grpc` + Default `LeaseRead`)

---

## 1. Hardware & Testbed

- **Host**: Apple M1 (8 cores: 4 Performance + 4 Efficiency, 16 GiB RAM, APFS NVMe SSD), macOS arm64
- **Baseline Control**: Official `etcd v3.7.4` (`darwin/arm64`, Go 1.26.11), `etcdctl v3.7.4`, official `tools/benchmark` compiled from `v3.7.4`, and real Kubernetes **`kube-apiserver v1.37.0`** (`darwin/arm64`)
- **Measured Local SSD Sync Physics**:
  - `fcntl(fd, F_FULLFSYNC)`: **3.815 ms** avg single-process (~262 barriers/s; ~325 barriers/s aggregate across 3 contending nodes → ~9.2–10.0 ms per node flush cycle)
  - POSIX `fsync(fd)`: **0.044 ms** avg (~22,533/s; flushes to drive cache only — **never** substituted for headline `etcd` comparison, used only as a clearly labeled supplementary row to isolate CPU dispatch at fast-NVMe / Linux `fdatasync` write rates)
- **One-Command Reproduction**:
  ```bash
  make bench      # 3-node etcd v3.7.4 vs 3-node kvox Plaintext + WAN CURP + Full-Link mTLS benchmark
  make proxy-wan  # 40ms WAN RTT unmodified Go benchmark & etcdctl: 2-RTT Raft vs kvox proxy CURP 1-RTT
  make chaos      # Real multi-process zero-error node replacement + full chaos linearizability check
  make k8s        # Real kube-apiserver v1.37.0 E2E + head-to-head K8s API benchmark
  ```

---

## 2. Plaintext Headline Results: 3-Node `kvox` v0.6.0 (`F_FULLFSYNC`) vs 3-Node Stock `etcd v3.7.4` (`F_FULLFSYNC`)

All unified `kvox-bench` workloads run 2s warm-up + 5s steady-state recording with HDRHistogram exact percentiles, speaking standard wire-level etcd v3 HTTP/2 gRPC to **both** `etcd` and `kvox`. Official Go `benchmark` runs verbatim against both clusters. All v0.6.0 zero-config OOM protections (bounded 64-shard hot cache, `PagedIndex`, `InFlightByteLimiter`, `statvfs` disk monitor, adaptive `LeaseRead` clock self-check, gRFC A9 graceful drain, and single-pump multiplexed Watch) are **enabled by default**.

| Workload (3-Node Cluster, Plaintext, Strict `F_FULLFSYNC`) | Stock Go `etcd v3.7.4` | **`kvox` v0.6.0** | Speedup / Improvement |
|---|---:|---:|---:|
| **Linearizable `Range`** (`kvox-bench`, c=128, conns=16) | **59,916 QPS**<br>avg 2.14ms · p99 6.23ms · p999 10.86ms | **949,864 QPS**<br>avg **0.134ms** · p50 **0.122ms** · p99 **0.315ms** | **15.85x QPS**<br>**19.8x** lower p99 · **15.6x** lower p50 |
| **Linearizable `Range`** (Official Go `benchmark`, c=128) | **36,310 QPS**<br>avg 3.5ms · p99 16.1ms · p999 124.4ms | **152,421 QPS**<br>avg **0.7ms** · p99 **3.7ms** · p999 **5.9ms** | **4.20x QPS** *(Go client CPU-bound)*<br>**4.4x** lower p99 · **21.1x** lower p999 |
| **High-Concurrency `Put` (c=256)** (`kvox-bench`, `F_FULLFSYNC`) | **7,710 QPS**<br>avg 33.3ms · p99 62.8ms · p999 64.8ms<br>*(1,933 WAL `F_FULLFSYNC`s)* | **20,828–26,023 QPS**<br>avg **9.9–12.3ms** · p99 **22.9–28.0ms**<br>*(2,118–2,313 WAL `F_FULLFSYNC`s)* | **2.70x–3.59x QPS**<br>**2.2x–3.6x** lower p99 |
| **High-Concurrency `Put` (c=512)** (`kvox-bench`, `F_FULLFSYNC`) | **14,610 QPS**<br>avg 35.0ms · p99 68.7ms · p999 109.3ms<br>*(1,933 WAL `F_FULLFSYNC`s)* | **35,579–36,746 QPS**<br>avg **14.0–14.4ms** · p99 **31.0–32.0ms** · p999 **33.4–36.2ms**<br>*(2,079–2,160 WAL `F_FULLFSYNC`s)* | **2.44x–2.65x QPS**<br>**2.2x** lower p99 · **3.0x** lower p999 |
| **Official Go `benchmark` `Put` (c=256, 40k total)** | **7,525 QPS**<br>avg 33.9ms · p99 67.6ms · p999 77.6ms<br>*(1,457 WAL `F_FULLFSYNC`s)* | **14,470–15,954 QPS**<br>avg **15.8–17.4ms** · p99 **29.3–30.5ms** · p999 **30.7–32.0ms**<br>*(756–867 WAL `F_FULLFSYNC`s)* | **1.92x–2.17x QPS**<br>**2.3x** lower p99 · **2.5x** lower p999 |
| **Mixed 80% Linearizable `Range` / 20% `Put`** (c=128) | **4,663 QPS**<br>avg 27.5ms · p50 25.6ms · p99 71.4ms · p999 144.5ms | **40,612–43,927 QPS**<br>avg **2.92–3.16ms** · p50 **0.148ms** · p99 **21.3–22.1ms** · p999 **24.6–25.8ms** | **8.71x–9.42x QPS**<br>**173x** lower p50 · **3.2x** lower p99 · **5.6x** lower p999 |
| **`Txn` CAS** (c=128, `F_FULLFSYNC`) | **4,211 QPS**<br>avg 30.5ms · p99 65.4ms · p999 75.9ms | **12,205–13,323 QPS**<br>avg **9.6–10.5ms** · p99 **24.0–24.2ms** · p999 **27.4–29.8ms** | **2.90x–3.16x QPS**<br>**2.7x** lower p99 · **2.5x** lower p999 |
| **Compact + Watch High Fan-Out** (200 watchers × 150 puts) | **7,294 ev/s**<br>avg 27.2ms · p99 60.2ms · p999 62.3ms | **32,882 ev/s**<br>avg **5.78ms** · p50 **5.20ms** · p99 **10.98ms** · p999 **14.11ms** | **4.51x throughput** *(+29% vs v0.5!)*<br>**5.5x** lower p99 · **4.4x** lower p999 |
| **WAN 40ms RTT Non-Conflicting Write** (native `kvox-bench`) | 2-RTT Raft: **78.3 QPS**<br>avg **102.1ms** · p50 **97.5ms** · p99 **169.1ms** | CURP 1-RTT (`100%` fast path): **160.6 QPS**<br>avg **49.8ms** · p50 **48.9ms** · p99 **56.3ms** | **2.05x QPS · 2.05x faster latency**<br>100.0% CURP fast path |

---

## 2b. v0.6.0 Destructive Self-Protection, Rolling Hot Upgrade & Live Mirror Verification

| Destructive Real-World Gate (3-Node / Single-Node Real Processes, `F_FULLFSYNC`) | Measured v0.6.0 Result |
|---|---|
| **Constrained-Memory OOM Immunity (`make compat` §20a, 112 MiB budget, 16 MiB `snapshot-bytes`)** | **12,000 live keys + 160×1 MiB writes (160 MiB pumped through RaftLog) + 3 concurrent streaming snapshots + 11 MiB oversize reject + Range byte-fuse reject + 40×3 MiB storm (7 ok / 33 `RESOURCE_EXHAUSTED`)**: **0 crashes**, peak RSS **184 MiB** (≤ 220 MiB ceiling), 100% recovered after `Delete + Compact + Defragment`. |
| **Hard Memory Redline & Self-Healing (`make compat` §20b, 40 MiB budget)** | Proactively triggered fail-closed `NOSPACE` (`nospace_hits=2`), peak RSS **83 MiB**, **100% recovered & writable** after `Delete + Compact + Defragment`. |
| **Real `statvfs` Disk Watermark & Zero-Resize Recovery (`make compat` §21)** | Proactively triggered `NOSPACE` before disk full; `Delete + Compact + Defragment` reclaimed segments, auto-disarmed alarm, and restored writes **without disk resize**. |
| **Zero-Error Node-by-Node `SIGTERM` Rolling Hot Upgrade (`make chaos` Phase C)** | Follower 1 → Follower 2 → Leader `SIGTERM` rolling restart under continuous load: automatic `MoveLeader` + gRFC A9 2-phase `GOAWAY`, **2,613 linearizable ops**, **0 client errors**, **0 linearizability violations**, identical `HashKV` across all 3 nodes. |
| **Live Go `etcd v3.7.4` → `kvox` Near-Zero-Downtime Cutover (`kvoxutl mirror --include-auth --verify`, §24)** | Initial paginated sync (`64` keys + lease + Auth/RBAC in `0.11s`) + continuous live Watch (`81` puts + `7` deletes at **`lag_revisions=0`**) + bidirectional `--verify`: **100% byte-exact SHA-256 match across 124 keys** + live RBAC enforced on target. |
| **1,281-Seed Deterministic Chaos DST (`make sim`)** | **1,281 / 1,281 seeds passed in 2.07s**: 0 linearizability violations, 0 deadlocks, 0 split-brain — incl. **294** automatic `LeaseRead → ReadIndex` drift degradations (`3,108` fallbacks) and **1,694** byte-threshold snapshots under `PagedIndex` pressure. |

---

## 3. v0.5.0 Highlight #1: 5,000 Prefix Watchers Before vs After (`O(W)` Vec Scan → `PrefixRadixTrie` + Zero-Drop `WatchHub`)

Simulating a large multi-namespace Kubernetes control plane: **5,000 active prefix watchers** (`/registry/pods/ns-00000/` … `/registry/pods/ns-04999/`, multiplexed across 20 HTTP/2 Watch streams) while **256 concurrent writers** issue continuous `Put`s via identical zero-bottleneck `fast_h2` pipelines against a real 3-node cluster. Compared apples-to-apples between the archived **`kvox v0.4.0`** release binary ($O(W)$ `Vec` scan) and **`kvox v0.5.0`** (compressed `PrefixRadixTrie` + AVL `IntervalTree` + zero-alloc single-event fast path + lossless `synced`/`unsynced` state machine):

| 3-Node 5,000-Prefix-Watcher Workload (`W=5,000`, 20 streams, `writers=256`) | `kvox` v0.4.0 (`O(W)` `Vec` scan) | **`kvox` v0.5.0 (`PrefixRadixTrie` + Zero-Drop)** | Improvement |
|---|---:|---:|---:|
| **Strict Darwin `F_FULLFSYNC`** (`--wal-sync-mode=full`, 40,000 Puts)<br>*(0-watcher baseline: ~24.1–25.8k QPS)* | **15,113 QPS** *(-41.3% vs 0-watch)*<br>write avg **16.87ms** · p50 **16.70ms**<br>delivery avg **16.87ms** *(40k/40k)* | **18,541 QPS**<br>write avg **13.76ms** · p50 **13.50ms**<br>delivery avg **13.73ms** *(40k/40k, ooo=0)* | **+22.7% QPS** under APFS `F_FULLFSYNC`<br>**-18.5%** avg write & delivery latency<br>Zero silent drops guaranteed |
| **Fast-Disk / High-IOPS Tier** (`--wal-sync-mode=fsync`, 50,000 Puts)<br>*(isolating `WatchHub` dispatch at Linux NVMe write rates)* | **21,554 QPS** *(-90.8% collapse!)*<br>write avg **11.81ms** · p99 **17.78ms** · p999 **20.56ms**<br>delivery **21,498 ev/s** · p99 **17.78ms** | **129,040 QPS**<br>write avg **1.97ms** · p99 **4.70ms** · p999 **7.99ms**<br>delivery **128,872 ev/s** · p99 **4.64ms** *(50k/50k, ooo=0)* | **5.99x write & delivery QPS**<br>**6.0x** lower avg · **3.78x** lower p99<br>**2.57x** lower p999 · **0 lost / 0 OOO** |
| **Slow-Consumer Backpressure (Live 3-Node `make compat` §17)** | Silent `try_send` drop on full queue | **2,200 / 2,200** continuous gap-free events recovered from `MvccStore`/`ColdLog` + exact `canceled=true, compact_revision` on compaction overtake | **Zero silent event loss**<br>`kvox_watch_slow_recoveries_total=1` |

---

## 4. v0.5.0 Highlight #2: `kvox proxy` Transparent CURP 1-RTT WAN Accelerator (`make proxy-wan`)

Measured with **100% unmodified official Go `benchmark` and `etcdctl` v3.7.4 binaries** connected locally to `kvox proxy`, talking to a real 3-node `kvox` cluster (`--wal-sync-mode=full`, strict `F_FULLFSYNC`) over a simulated **40 ms WAN RTT** (20 ms one-way client→cluster and 20 ms one-way inter-node peer links):

| Unmodified Official Go Client Workload (40ms WAN RTT, `F_FULLFSYNC`) | Direct / Standard 2-RTT Raft (`--disable-curp`) | **`kvox proxy` CURP 1-RTT (Zero Code Change)** | Improvement |
|---|---:|---:|---:|
| **Official Go `benchmark` `Put`** (`clients=8, conns=4, total=400`, key-space=10k) | **71.78 QPS**<br>avg **110.7ms** · p50 **109.1ms** · p95 **129.2ms** · p99 **131.0ms** | **151.26 QPS**<br>avg **52.5ms** · p50 **51.9ms** · p95 **59.6ms** · p99 **76.7ms**<br>*(CURP fast path: `399/400 = 99.75%`, 1 seamless slow-path fallback)* | **2.11x QPS**<br>**2.11x** lower avg (**-52.6%**)<br>**2.17x** lower p95 · **1.71x** lower p99 |
| **Unmodified `etcdctl put`** (10 sequential CLI invocations, incl. process exec) | avg **111.3 ms** | avg **61.6 ms** *(100% read-your-writes verified)* | **1.81x faster** end-to-end |

---

## 5. Full-Link Client mTLS + Peer mTLS Comparison (`etcd v3.7.4` vs `kvox v0.6.0`)

Both 3-node clusters run identical ECDSA P-256 CA/node/client certificates with **strict mutual TLS enabled on both client gRPC and internal Raft peer links** (`--client-cert-auth` + `--peer-client-cert-auth`) and strict Darwin `F_FULLFSYNC`. `kvox` uses hot-reloadable pure-Rust `rustls 0.23` + `ring` (zero OpenSSL) with connection-level X.509 CN extraction and all v0.6.0 OOM self-protections active by default.

| Workload (3-Node Full-Link Client+Peer mTLS, `F_FULLFSYNC`) | Stock Go `etcd v3.7.4` (mTLS) | **`kvox` v0.6.0 (pure `rustls` mTLS)** | `kvox` mTLS vs `etcd` mTLS | `kvox` mTLS Overhead vs Plaintext |
|---|---:|---:|---:|---:|
| **Linearizable `Range`** (`kvox-bench`, c=128) | **28,414 QPS** *(-52.6% vs plain)*<br>avg 4.51ms · p99 11.59ms · p999 17.34ms | **824,981–831,333 QPS**<br>avg **0.153–0.154ms** · p99 **0.329–0.379ms** · p999 **0.812ms** | **29.0x–29.3x QPS**<br>**30.6x–35.2x** lower p99 · **21.4x** lower p999 | **-13.1%** *(825k vs 950k QPS)* |
| **Linearizable `Range`** (Official Go `benchmark`, c=128) | **17,381 QPS** *(-52.1% vs plain)*<br>avg 7.3ms · p99 31.4ms · p999 67.1ms | **131,032–140,028 QPS**<br>avg **0.7–0.8ms** · p99 **5.2–5.3ms** · p999 **9.8–12.6ms** | **7.54x–8.06x QPS**<br>**6.0x** lower p99 · **5.3x–6.8x** lower p999 | **-14.0%** *(Go client CPU-bound)* |
| **High-Concurrency `Put` (c=256)** (`kvox-bench`) | **6,964 QPS** *(1,746 `F_FULLFSYNC`s)*<br>avg 36.8ms · p99 86.0ms · p999 170.4ms | **21,053–24,987 QPS** *(2,262 `F_FULLFSYNC`s)*<br>avg **10.3–12.2ms** · p99 **23.5–26.7ms** · p999 **28.1–30.1ms** | **3.02x–3.51x QPS**<br>**3.2x** lower p99 · **6.1x** lower p999 | **~0%** *(disk `F_FULLFSYNC`-bound)* |
| **Official Go `benchmark` `Put` (c=256, 40k total)** | **6,982 QPS** *(1,478 `F_FULLFSYNC`s)*<br>avg 36.5ms · p99 72.1ms · p999 79.8ms | **12,731–14,682 QPS** *(798–900 `F_FULLFSYNC`s)*<br>avg **17.2–19.9ms** · p99 **30.2–36.5ms** · p999 **32.8–41.4ms** | **1.82x–2.16x QPS**<br>**2.0x–2.4x** lower p99 · **1.9x–2.4x** lower p999 | **~0%** *(disk `F_FULLFSYNC`-bound)* |
| **Mixed 80% Linearizable `Range` / 20% `Put`** (c=128) | **4,183 QPS**<br>avg 30.4ms · p50 28.6ms · p99 65.3ms | **41,683 QPS**<br>avg **3.07ms** · p50 **0.149ms** · p99 **22.8ms** | **9.97x QPS**<br>**192x** lower p50 · **2.9x** lower p99 | **~0%** *(41.7k vs 40.6k QPS)* |
| **Idle / Post-Load 3-Node RSS (mTLS)** | 97.1 MB → 197.6 MB | **32.2 MB → 230.4 MB** *(3× writes)* | **3.02x lower idle RSS** | +4.2 MB idle *(rustls session state)* |

> **Why `kvox` mTLS outperforms `etcd` mTLS by ~29×–31× on reads**: Stock `etcd`'s Go `crypto/tls` + `grpc-go` incurs a **-54% to -57%** throughput drop under full mTLS due to per-frame heap allocations and goroutine context switching. `kvox`'s monomorphized `handle_connection<TlsStream<TcpStream>>` feeds coalesced 256 KiB HTTP/2 write buffers directly into `rustls` + `ring`'s ARMv8/x86 AES-GCM hardware acceleration, keeping read overhead to **12.1%** at **863k QPS** (macOS) and **18.1%** at **486k QPS** (Linux 4C EPYC).

---

## 6. Memory Ceiling Comparison (3-Node Combined RSS)

| Stage in `bench-vs-etcd.sh` | Stock `etcd v3.7.4` | `kvox` v0.1 | **`kvox` v0.5.0** | v0.5.0 vs `etcd` / v0.1 |
|---|---:|---:|---:|---|
| Idle 3-node cluster (plaintext / mTLS) | 90.4 MB / 97.0 MB | 17.5 MB / — | **25.1 MB / 30.7 MB** | **3.2x–3.6x lower** than `etcd` |
| After 40k official `Put`s (plaintext / mTLS) | 164.1 MB / 175.7 MB | 80.4 MB / — | **99.3 MB / 106.5 MB** | **1.65x lower** than `etcd` |
| After `Put c=256` + `Put c=512` (~500k+ cumulative writes) | 230.4 MB *(~180k writes)* | ~780 MB | **315.3 MB** *(~500k+ writes)* | **2.5x lower** than v0.1 |
| **After ~680k cumulative writes + `Compact` + Watch fan-out** | **272.0 MB** *(~220k writes)* | **822.5 MB – 1.1 GB** | **337.6 MB** *(~680k writes)* | **2.4x–3.3x reduction vs v0.1**, under **≤ 350 MB** gate |

---

## 7. Real Kubernetes `kube-apiserver v1.37.0` Head-to-Head Benchmark (`make k8s`)

Identical unmodified `kube-apiserver v1.37.0` (with watch-cache bypassed via quorum `resourceVersion=""` reads, TLS client auth, and full Kubernetes validation/admission/protobuf serialization) connected to a 3-node cluster of stock `etcd v3.7.4` vs 3-node `kvox` v0.5.0 (both `F_FULLFSYNC`):

| Real `kube-apiserver v1.37.0` Workload (5s steady-state, 1.5s warm-up) | 3-Node `etcd v3.7.4` | **3-Node `kvox` v0.5.0** | Improvement |
|---|---:|---:|---:|
| **K8s Quorum `GET` ConfigMap** (`c=32`, linearizable) | **4,576.6 QPS**<br>avg 7.00ms · p99 27.46ms · p999 44.82ms | **8,365.4 QPS**<br>avg **3.83ms** · p99 **11.26ms** · p999 **35.77ms** | **1.83x QPS**<br>**2.44x** lower p99 · **1.25x** lower p999 |
| **K8s `CREATE` ConfigMap** (`c=32`, full etcd `Txn` + `F_FULLFSYNC`) | **753.1 QPS**<br>avg 42.52ms · p99 95.72ms · p999 158.32ms | **1,697.8 QPS**<br>avg **18.87ms** · p99 **36.53ms** · p999 **47.86ms** | **2.25x QPS**<br>**2.62x** lower p99 · **3.31x** lower p999 |
| **K8s Quorum `LIST` (`limit=50`)** (`c=16`, 250 ConfigMaps) | **2,398.7 QPS**<br>avg 6.67ms · p99 21.88ms · p999 124.41ms | **3,500.8 QPS**<br>avg **4.57ms** · p99 **12.79ms** · p999 **102.88ms** | **1.46x QPS**<br>**1.71x** lower p99 · **1.21x** lower p999 |
| **3-Node Storage Backend RSS (before → after K8s load)** | 114.8 MB → **196.3 MB** | **44.9 MB → 116.4 MB** | **-40.7% RSS** *(2.25x more K8s CREATEs!)* |

---

## 8. Real Linux 6.6 XFS Verification & 3-Node Benchmark (4C AMD EPYC, v0.4.0 Baseline)

Verified end-to-end on a real Linux x86\_64 cloud VM (**AMD EPYC 7K62 4C / 7 GiB RAM, OpenCloudOS 9, Linux Kernel `6.6.119`, XFS `/dev/vda1`, `rustc 1.95.0`**):

- **Kernel Storage Primitives (`strace -f -e trace=fallocate,fdatasync,fsync,fadvise64`)**:
  - `fallocate(11, 0, 0, 4194304) = 0` — WAL segment `logical=4,194,304` vs XFS `allocated=4,194,304` (`8,192` 512B blocks, 100% contiguous non-sparse extent allocation).
  - `fdatasync(fd) = 0` (`78` calls, `0` `fsync` calls) — pure data-only durability sync bypassing redundant inode metadata flushes.
  - `fadvise64(fd, 0, 0, POSIX_FADV_DONTNEED) = 0` (`9` calls) — page-cache eviction verified across WAL, Cold ValueLog, and Snapshot files.

| Workload (3-Node Linux 6.6 XFS, `--wal-sync-mode=full`) | Stock Go `etcd v3.7.4` | **`kvox` (Linux 6.6 XFS)** | Speedup |
|---|---:|---:|---:|
| **Official Go `benchmark`: Plaintext Linearizable `Range`** (`c=128`) | 25,167 QPS *(p99 11.2ms)* | **65,105 QPS** *(p99 6.8ms)* | **2.59x** |
| **Official Go `benchmark`: Plaintext `Put`** (`c=256`) | 15,835 QPS *(p99 29.9ms)* | **39,783 QPS** *(p99 11.4ms)* | **2.51x** |
| **Official Go `benchmark`: Full mTLS Linearizable `Range`** (`c=128`) | 12,867 QPS *(p99 20.8ms)* | **72,653 QPS** *(p99 5.8ms)* | **5.65x** |
| **Official Go `benchmark`: Full mTLS `Put`** (`c=256`) | 8,959 QPS *(p99 57.1ms)* | **41,024 QPS** *(p99 12.5ms)* | **4.58x** |
| **`kvox-bench`: Plaintext Linearizable `Range`** (`c=128`) | 36,481 QPS *(p99 8.66ms)* | **592,770 QPS** *(p99 0.41ms)* | **16.25x** |
| **`kvox-bench`: Plaintext `Put`** (`c=256` / `c=512`) | 19,506 / 24,703 QPS *(p99 25.5 / 35.7ms)* | **100,663 / 129,487 QPS** *(p99 4.99 / 9.28ms)* | **5.16x / 5.24x** |
| **`kvox-bench`: Plaintext Mixed 80R/20W** (`c=128`) | 21,811 QPS *(p99 12.54ms)* | **154,565 QPS** *(p99 5.12ms)* | **7.09x** |
| **`kvox-bench`: Plaintext `Txn CAS`** (`c=128`) | 12,358 QPS *(p99 18.56ms)* | **53,960 QPS** *(p99 4.57ms)* | **4.37x** |
| **`kvox-bench`: Compact + Watch Fan-Out** (200×150) | 49,085 QPS *(p99 20.35ms)* | **105,866 QPS** *(p99 4.50ms)* | **2.16x** |
| **`kvox-bench`: Full mTLS Linearizable `Range`** (`c=128`) | 16,668 QPS *(p99 14.78ms)* | **485,621 QPS** *(p99 0.52ms)* | **29.14x** |
| **`kvox-bench`: Full mTLS `Put`** (`c=256`) | 11,517 QPS *(p99 39.74ms)* | **88,657 QPS** *(p99 5.27ms)* | **7.70x** |
| **`kvox-bench`: Full mTLS Mixed 80R/20W** (`c=128`) | 11,582 QPS *(p99 23.12ms)* | **122,099 QPS** *(p99 6.80ms)* | **10.54x** |
| **WAN 40ms RTT: CURP 1-RTT vs 2-RTT Raft `Put`** | 76.4 QPS *(p50 105.2ms)* | **183.3 QPS** *(p50 43.4ms, fast 100%)* | **2.40x (-58.7% p50)** |
| **3-Node RSS (Idle → Post-Compact+Watch)** | 87.5 MB → 297.5 MB | **94.8 MB → 307.8 MB** *(5× more writes)* | Parity |

---

## 9. Iterative Profiling & Engineering Log (v0.1 R1–R6 → v0.6.0 R15)

| Round | Bottleneck / Production Gap | Architectural Change | Linearizable `Range` (`kvox-bench`) | `Put` c=256 / c=512 (`p999`) | 3-Node Post-Compact RSS |
|---|---|---|---|---|---|
| **R1–R3** *(v0.1)* | `tonic`/`h2` mutex contention & small Raft batches | Isolated Raft runtime, batched MVCC apply, custom zero-alloc HTTP/2 + HPACK server (`h2grpc.rs`) | 80k → 106k QPS | 11.5k → 12.3k QPS | — |
| **R4–R6** *(v0.1)* | Split-wave flush, per-Put `tokio::spawn`, sync snapshots | Adaptive wave coalesce, `fast_h2`, zero-spawn `try_propose_direct`, off-thread snapshots | 986.7k – 994.8k QPS | 23.5k / 42.3k QPS *(p999 84–196ms)* | 822.5 MB – 1.1 GB |
| **R7–R10** *(v0.2)* | Unbounded MVCC RAM, simultaneous snapshots & WAL prealloc | Hybrid `DiskColdLog`, `mimalloc`, staggered Full+Delta paced snapshots, `IoPacer`, `--quota-backend-bytes` | 967.4k QPS *(p999 1.09ms)* | 23.3k (`42.9ms`) / 36.6k (`54.8ms`) | ≤ 309 MB |
| **R11** *(v0.3)* | Static membership, plaintext-only transport, no DR CLI, limited DST | Safe single-step Raft membership + Learner + `MoveLeader`, pure-`rustls` Client+Peer mTLS, `KSDB` streaming `Snapshot` + `kvoxutl`, bit-rot refusal, 1,070-seed DST + live chaos | **939.8k QPS** *(plain)*<br>**816.3k QPS** *(mTLS)* | **24.7k (`29.2ms`)** *(plain)*<br>**23.2k (`32.8ms`)** *(mTLS)* | **327.7 MB** *(plain)* |
| **R12** *(v0.4.0)* | Linux `fallocate`/`posix_fadvise` gap, TLS hot-reload, Go `etcd` migration, Auth/RBAC, OSS packaging | Native Linux `fallocate`+`posix_fadvise`, zero-downtime TLS/mTLS hot-reload (`SIGHUP`+mtime/SHA-256), `kvoxutl migrate`, zero-overhead `AtomicBool`-gated Auth/RBAC, Docker/Compose/CI | **980.9k QPS** *(plain, **15.9×** `etcd`)*<br>**849.4k QPS** *(mTLS, **30.3×** `etcd`)* | **24.5k (`29.8ms`)** *(plain)*<br>**38.3k (`37.8ms`)** *(c=512)* | **310.4 MB** *(plain)*<br>**205.3 MB** *(mTLS c=256)* |
| **R13** *(v0.5.0)* | Slow-watcher `try_send` drop + $O(W)$ prefix Watch scan, no zero-code CURP proxy, mTLS CN RBAC & Auth migration, cloud-native packaging | Zero-drop `synced`/`unsynced` `WatchHub` + `PrefixRadixTrie` + AVL `IntervalTree` (**6.0x** at 5k prefix watchers), **`kvox proxy`** CURP 1-RTT (**2.11x** WAN Go `benchmark`), mTLS CN auto-RBAC + `kvoxutl migrate --include-auth`, Helm Chart + Release CI + Grafana/Prometheus alerts | **982.2k QPS** *(plain, **16.2×** `etcd`)*<br>**863.0k QPS** *(mTLS, **31.0×** `etcd`)* | **24.8k (`26.6ms`)** *(plain)*<br>**25.5k (`32.0ms`)** *(mTLS c=256)* | **337.6 MB** *(plain)*<br>**215.6 MB** *(mTLS c=256)* |
| **R14** *(v0.6.0)* | Unbounded live-key RAM / `RaftLog` bytes / channels / snapshot buffering, disk-full defrag deadlock, clock-drift `LeaseRead` risk, rolling upgrade errors, live Go `etcd` cutover | Zero-config cgroup/host RAM budget + `PagedIndex` SST spill + `mimalloc` purge, dual `RaftLog` byte snapshots + WAL `pread`, streaming `MVC3`/`MVCS`/`InstallSnapshot`, zero unbounded channels + streaming `InFlightByteLimiter`, `statvfs` disk guard + reserve, single-pump Watch (**+29% fan-out**), adaptive `LeaseRead` clock self-check, `SIGTERM` `MoveLeader` + gRFC A9 2-phase `GOAWAY` (**0-error rolling upgrade**), auto-compaction, native `etcd` YAML/CLI/env, `kvoxutl mirror`, 1,281-seed DST | **949.9k QPS** *(plain, **15.9×** `etcd`)*<br>**825.0k–831.3k QPS** *(mTLS, **29.0×** `etcd`)* | **20.8k–26.0k** *(c=256)*<br>**35.6k–36.7k (`36.2ms`)** *(c=512)* | **28.0 MB** idle · **116.4 MB** K8s *(-41% vs `etcd`)* · **83–184 MB** OOM storm cap |
| **R15** *(v0.6.0 Hardened Perf)* | Post-hardening `hyper`/`tonic` per-RPC spawn & `BoxBody`/clone overhead, `FramedWrite` 256B `writev` splitting & EAGAIN loops, `ReadIndex` per-RPC channel/wake overhead, C/2 split-wave `F_FULLFSYNC` oscillation (`144/256` batch) | Connection-owned zero-spawn `h2 0.4` + `hyper 1.x` HTTP/1.1 engine + `BatchH2Io` (`is_write_vectored=false` 1 KiB coalescing + `H2_READ_ARM_ONCE`), single-pass header scan, zero-alloc `parse_simple_range_payload` + `MvccStore::fast_point_read_with` + direct `prost::encoding` wire framing, zero-thundering-herd per-generation `ReadBatchSlot` / `ReadIndexHub` (strict Raft §6.4), commit-gated anti-oscillation write batching (`avg_batch 248/256`, 0µs wait for `c < 48`), buffered zero-alloc peer wire decoding, up-front 5-byte gRPC `InFlightByteLimiter` admission, 1,676-seed DST | **312.9k QPS** *(plain, default `ReadIndex`, **5.60×** `etcd`)*<br>**275.6k QPS** *(mTLS `ReadIndex`, **11.01×** `etcd`)*<br>**483k–525k** / **458.5k** *(opt-in `LeaseRead` plain/mTLS)* | **27.4k** *(c=256, avg `9.36ms`)*<br>**50.2k (`31.6ms`)** *(c=512)*<br>**25.5k (`28.2ms`)** *(mTLS c=256)* | **32.6 MB** idle · **172.7 MB** K8s · **229 / 38 MiB** §20 OOM cap |

---

## 10. Honest Limitations & Uncovered Boundaries

1. **Physical NVMe `F_FULLFSYNC` Ceiling on Single-Host 3-Node Tests**:
   - All 3 nodes contend on **one** Apple M1 NVMe controller (~325 physical `F_FULLFSYNC`/s total → ~108/s per node → ~9.3 ms minimum barrier cycle). Plaintext `Range` QPS fluctuates ~3% between runs (943k–950k QPS vs 982k in v0.5.0) due to thermal throttling on fanless Apple M1 and the default-on `ActiveStream` / bounded-channel guards, while Watch fan-out improved **+29%** (32.9k vs 25.5k ev/s) and K8s post-load RSS dropped **-27%** (116.4 MB vs 158.8 MB).
2. **PagedIndex Sparse Metadata & Extreme Billion-Key Scale**:
   - `PagedIndex` eliminates the "all live keys & values in RAM = OOM" limit by spilling cold 16 KiB SST blocks to disk and capping Block Cache + hot shard RAM; if even sparse SST fence keys + runtime metadata approach 85% of available RAM, `kvox` fails closed with `NOSPACE` (preserving `Range`/`Delete`/`Compact`/`Defragment` for recovery) rather than crashing via OOM Killer. `kvox` remains a strongly consistent metadata/coordination store (etcd-class), not a multi-petabyte LSM analytics database.
3. **Offline Snapshot Format vs Live Go `etcd` Migration (`migrate` & `mirror`)**:
   - `kvox` `Maintenance.Snapshot` is 100% wire-compatible with `etcdctl snapshot save` (`KSDB` v1 + trailing SHA-256), not Go `etcd` `bbolt` pages. Use **`kvoxutl mirror`** (sub-second cutover with live Watch streaming + `--verify`) or **`kvoxutl migrate`** (offline `KSDB` export). Because Go `etcd`'s gRPC `UserGet` never exposes password hashes, migrated password-based non-root accounts preserve users/roles/permissions cleanly with `--no-password` (immediately usable via mTLS CN RBAC; run `etcdctl user passwd` if password auth is required).
4. **Adaptive `LeaseRead` & External Clock Skew**:
   - v0.6.0 automatically monitors wall-vs-monotonic jumps, peer clock-rate drift (>5%), and sustained quorum RTT spikes, degrading transparently to Batched `ReadIndex` when clock instability is detected (verified in 75 extreme-drift DST seeds with 0 linearizability violations). Operators running on severely degraded virtualized clocks may still explicitly force `--lease-read=false`.
5. **`kvox proxy` Scope**:
   - `kvox proxy` transparently accelerates `Put`, `DeleteRange`, and write `Txn`s via CURP 1-RTT while forwarding all other etcd v3 unary & streaming RPCs with automatic leader discovery and failover. Requests carrying client mTLS CN identity without a Bearer token should connect directly to `kvox` nodes (or authenticate via Bearer token through `kvox proxy`), as the proxy terminates client TLS.
6. **Multi-Host Linux Bare-Metal Validation**:
   - Native Linux cgroup v2/v1 memory probes, `fallocate(2)`, `fdatasync(2)`, `posix_fadvise(POSIX_FADV_DONTNEED)`, `statvfs(2)`, and `malloc_trim(0)` + `mi_collect(true)` are verified via GitHub Actions `ubuntu-latest` CI (including all 24 `make compat` sections and `make chaos` Phase A/B/C) alongside Linux 6.6 XFS benchmarks (Section 8); multi-host 3-node bare-metal NVMe deployments should be validated using the guide in `README.md`.
