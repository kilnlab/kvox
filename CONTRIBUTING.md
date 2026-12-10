# Contributing to `retcd`

Thank you for your interest in contributing to `retcd`!

## Development Prerequisites

- **Rust**: stable toolchain (`>= 1.85.0`) with `rustfmt` and `clippy`
- **Protocol Buffers compiler**: `protoc` (for building `retcd-proto`)
- **OpenSSL CLI**: `openssl` (used by mTLS and TLS hot-reload tests)
- **Python 3**: `python3` (used by compatibility and benchmark verification scripts)
- **External compatibility tools** (auto-installed via `make bootstrap`):
  - `etcd`, `etcdctl`, `benchmark` (`v3.7.4`)
  - Optional for `make k8s`: `kube-apiserver`, `kubectl` (`v1.37.0`)

## Quick Start

```bash
# 1. Fetch external verification binaries into .tools/
make bootstrap

# 2. Format, strict clippy (-D warnings), and full unit + property + DST tests
make check

# 3. 1,070-seed release-mode deterministic chaos simulation
make sim

# 4. Real etcdctl compatibility suite (KV, Txn, Watch, Lease, mTLS, TLS hot reload,
#    Go etcd -> retcd migration, Auth/RBAC, offline DR, bit-rot refusal)
make compat

# 5. Live multi-process chaos lifecycle & Wing & Gong linearizability check
make chaos
```

## Engineering Standards

1. **Memory Safety (`#![deny(unsafe_code)]`)**:
   - The workspace enforces `unsafe_code = "deny"`.
   - The **only** permitted `unsafe` module is `crates/retcd-storage/src/fsync.rs`, strictly scoped to minimal POSIX/Darwin/Linux file syscall wrappers (`fcntl`, `fsync`, `fallocate`, `posix_fadvise`) with explicit `// SAFETY:` comments.
2. **Strict Linting & Formatting**:
   - All PRs must pass `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings`.
3. **Durability Parity & Zero-Regression Discipline**:
   - Never bypass WAL durability barriers (`--wal-sync-mode=full`) in default paths or benchmark comparisons.
   - Changes touching `h2grpc.rs`, `hpack.rs`, `retcd-mvcc`, or `retcd-consensus` hot paths should include before/after `make bench` evidence confirming zero regression.
4. **Correctness & Determinism**:
   - Consensus and storage changes must preserve Sans-IO determinism in `retcd-consensus` and pass `make sim` (≥ 1,070 seeds with 0 linearizability violations).
   - New features require unit tests and, where applicable, end-to-end verification in `scripts/test-etcdctl-compat.sh`.

## Submitting a Pull Request

1. Fork the repository and create a feature branch from `main`.
2. Keep commits focused with clear, descriptive messages (Conventional Commits preferred).
3. Run `make check && make sim && make compat` locally before opening a PR.
4. In your PR description, summarize the motivation, architectural trade-offs, and test/benchmark evidence.

## License

By contributing to `retcd`, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
