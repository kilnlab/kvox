.PHONY: bootstrap check fmt clippy test sim h2spec compat chaos k8s bench proxy-wan helm-lint build-release clean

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
	cargo test --release -p kvox-sim -- --nocapture

h2spec: build-release
	bash scripts/test-h2spec.sh

compat: build-release
	bash scripts/test-etcdctl-compat.sh

chaos: build-release
	bash scripts/test-chaos-lifecycle.sh

k8s: build-release
	bash scripts/test-k8s-apiserver.sh

bench: build-release
	bash scripts/bench-vs-etcd.sh

proxy-wan: build-release
	bash scripts/test-proxy-wan.sh

helm-lint:
	@HELM_BIN="$$(command -v helm || echo .tools/helm/helm)"; \
	"$$HELM_BIN" lint charts/kvox && "$$HELM_BIN" template kvox charts/kvox >/dev/null

clean:
	cargo clean
