.PHONY: bootstrap check fmt clippy test fuzz sim h2spec compat chaos k8s bench proxy-wan helm-lint build-release clean

bootstrap:
	bash scripts/bootstrap-tools.sh

check: fmt clippy test

fmt:
	cargo fmt --all -- --check

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace

fuzz:
	KVOX_FUZZ_ITERS=1000000 cargo test --release -p kvox-server --test parser_fuzz_regression -- --nocapture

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
	"$$HELM_BIN" lint charts/kvox && \
	"$$HELM_BIN" template kvox charts/kvox >/dev/null && \
	"$$HELM_BIN" template kvox charts/kvox \
		--set tls.client.enabled=true \
		--set tls.client.clientCertAuth=true \
		--set tls.peer.enabled=true \
		--set tls.peer.clientCertAuth=true \
		--set tls.certManager.enabled=true \
		--set encryption.enabled=true \
		--set encryption.existingSecret=kvox-enc-secret \
		--set auditLog.enabled=true \
		--set backupCronJob.enabled=true \
		--set backupCronJob.existingClaim=kvox-backups \
		--set backupCronJob.authSecretName=kvox-backup-auth \
		--set metrics.serviceMonitor.enabled=true \
		--set podDisruptionBudget.enabled=true >/dev/null

clean:
	cargo clean
