.PHONY: check fmt clippy test sim compat bench build-release clean

check: fmt clippy test

fmt:
	cargo fmt --all -- --check

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace

build-release:
	cargo build --release --workspace

sim:
	cargo test --release -p retcd-sim -- --nocapture

compat: build-release
	bash scripts/test-etcdctl-compat.sh

bench: build-release
	bash scripts/bench-vs-etcd.sh

clean:
	cargo clean
