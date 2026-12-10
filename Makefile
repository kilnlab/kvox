.PHONY: bootstrap check fmt clippy test sim compat chaos k8s bench build-release clean

bootstrap:
	bash scripts/bootstrap-tools.sh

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

chaos: build-release
	bash scripts/test-chaos-lifecycle.sh

k8s: build-release
	bash scripts/test-k8s-apiserver.sh

bench: build-release
	bash scripts/bench-vs-etcd.sh

clean:
	cargo clean
