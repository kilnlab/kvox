#!/usr/bin/env bash
set -euo pipefail

# Official RFC 7540 (HTTP/2) + RFC 7541 (HPACK) strict compliance gate using `h2spec --strict`.
# Runs ALL 146 test cases against kvox's native zero-mutex `h2core` engine in BOTH:
#   1. Cleartext HTTP/2 (h2c, prior knowledge)
#   2. TLS HTTP/2 (h2 over ALPN)
# Requires 146 passed, 0 skipped, 0 failed in BOTH modes.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KVOX="$ROOT/target/release/kvox"
H2SPEC_DIR="$ROOT/.tools/h2spec"
H2SPEC_VERSION="${H2SPEC_VERSION:-v2.6.0}"

if [[ ! -x "$KVOX" ]]; then
  echo "ERROR: $KVOX not found; run 'make build-release' first." >&2
  exit 1
fi

ensure_h2spec() {
  if [[ -x "$H2SPEC_DIR/h2spec" ]]; then
    echo "$H2SPEC_DIR/h2spec"
    return 0
  fi
  if command -v h2spec >/dev/null 2>&1; then
    command -v h2spec
    return 0
  fi
  mkdir -p "$H2SPEC_DIR"
  local os arch
  case "$(uname -s)" in
    Linux)  os="linux" ;;
    Darwin) os="darwin" ;;
    *)      echo "ERROR: unsupported OS for h2spec auto-install: $(uname -s)" >&2; exit 1 ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64)  arch="amd64" ;;
    arm64|aarch64) arch="arm64" ;;
    *)             echo "ERROR: unsupported arch for h2spec auto-install: $(uname -m)" >&2; exit 1 ;;
  esac

  if [[ "$arch" == "amd64" ]]; then
    local url="https://github.com/summerwind/h2spec/releases/download/${H2SPEC_VERSION}/h2spec_${os}_amd64.tar.gz"
    echo "==> Downloading h2spec ${H2SPEC_VERSION} (${os}/amd64)..." >&2
    local tmp_dl
    tmp_dl="$(mktemp -d "${TMPDIR:-/tmp}/h2spec-dl.XXXXXX")"
    curl -fSL --retry 3 --retry-delay 2 -o "$tmp_dl/h2spec.tar.gz" "$url"
    tar -xzf "$tmp_dl/h2spec.tar.gz" -C "$H2SPEC_DIR" h2spec
    chmod +x "$H2SPEC_DIR/h2spec"
    rm -rf "$tmp_dl"
    echo "$H2SPEC_DIR/h2spec"
    return 0
  fi

  if command -v go >/dev/null 2>&1; then
    echo "==> Building h2spec ${H2SPEC_VERSION} (${os}/${arch}) via Go..." >&2
    GOBIN="$H2SPEC_DIR" go install "github.com/summerwind/h2spec/cmd/h2spec@${H2SPEC_VERSION}"
    chmod +x "$H2SPEC_DIR/h2spec"
    echo "$H2SPEC_DIR/h2spec"
    return 0
  fi

  echo "ERROR: h2spec not found and cannot auto-install on ${os}/${arch} without Go." >&2
  exit 1
}

H2SPEC="$(ensure_h2spec)"
TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/kvox-h2spec.XXXXXX")"
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do
    kill -9 "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

wait_metrics_health() {
  local mport="$1"
  for _ in $(seq 1 60); do
    if curl -fsS "http://127.0.0.1:${mport}/livez" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "ERROR: kvox node failed to start (metrics port $mport)" >&2
  return 1
}

run_h2spec_check() {
  local label="$1"
  shift
  echo "==> Running h2spec --strict (${label})..."
  local out
  if ! out="$("$H2SPEC" "$@" --strict -o 2 2>&1)"; then
    echo "$out"
    echo "FAIL: h2spec --strict (${label}) failed!" >&2
    exit 1
  fi
  local summary
  summary="$(echo "$out" | grep -E "[0-9]+ tests, [0-9]+ passed, [0-9]+ skipped, [0-9]+ failed" | tail -n 1 || true)"
  echo "    ${label}: ${summary}"
  if ! echo "$summary" | awk '
    match($0, /([0-9]+) tests, ([0-9]+) passed, ([0-9]+) skipped, ([0-9]+) failed/, m) {
      if (m[1] + 0 >= 146 && m[1] == m[2] && m[3] + 0 == 0 && m[4] + 0 == 0) exit 0
    }
    { exit 1 }
  ' 2>/dev/null; then
    # Fallback for BSD/macOS awk (which lacks 3-arg match)
    if ! python3 -c '
import re, sys
m = re.search(r"(\d+) tests, (\d+) passed, (\d+) skipped, (\d+) failed", sys.argv[1])
sys.exit(0 if m and int(m.group(1)) >= 146 and m.group(1) == m.group(2) and int(m.group(3)) == 0 and int(m.group(4)) == 0 else 1)
' "$summary"; then
      echo "$out"
      echo "FAIL: expected >=146 tests with 100% passed, 0 skipped, 0 failed for ${label}, got: '${summary}'" >&2
      exit 1
    fi
  fi
}

echo "======================================================================"
echo " kvox RFC 7540 / RFC 7541 Strict HTTP/2 Compliance Gate (h2spec)"
echo " Binary: $H2SPEC ($("$H2SPEC" --version 2>&1 | head -n 1))"
echo "======================================================================"

# 1. Plaintext (h2c)
PLAIN_PPORT=29101
PLAIN_CPORT=29201
PLAIN_MPORT=29301
"$KVOX" \
  --id 1 \
  --listen-peer-addr "127.0.0.1:${PLAIN_PPORT}" \
  --listen-client-addr "127.0.0.1:${PLAIN_CPORT}" \
  --metrics-addr "127.0.0.1:${PLAIN_MPORT}" \
  --data-dir "$TMPDIR/plain-n1" \
  --peers "1=127.0.0.1:${PLAIN_PPORT}|127.0.0.1:${PLAIN_CPORT}" \
  --wal-sync-mode none \
  >"$TMPDIR/plain-n1.log" 2>&1 &
PIDS+=($!)
wait_metrics_health "$PLAIN_MPORT"

run_h2spec_check "Plaintext h2c" -h 127.0.0.1 -p "$PLAIN_CPORT"

kill -9 "${PIDS[0]}" 2>/dev/null || true
wait "${PIDS[0]}" 2>/dev/null || true
PIDS=()

# 2. TLS (h2 over ALPN)
CERT_DIR="$TMPDIR/certs"
mkdir -p "$CERT_DIR"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$CERT_DIR/server.key" -out "$CERT_DIR/server.crt" \
  -days 1 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" 2>/dev/null

TLS_PPORT=29102
TLS_CPORT=29202
TLS_MPORT=29302
"$KVOX" \
  --id 1 \
  --listen-peer-addr "127.0.0.1:${TLS_PPORT}" \
  --listen-client-addr "127.0.0.1:${TLS_CPORT}" \
  --metrics-addr "127.0.0.1:${TLS_MPORT}" \
  --data-dir "$TMPDIR/tls-n1" \
  --peers "1=127.0.0.1:${TLS_PPORT}|127.0.0.1:${TLS_CPORT}" \
  --wal-sync-mode none \
  --cert-file "$CERT_DIR/server.crt" \
  --key-file "$CERT_DIR/server.key" \
  >"$TMPDIR/tls-n1.log" 2>&1 &
PIDS+=($!)
wait_metrics_health "$TLS_MPORT"

run_h2spec_check "TLS h2 (ALPN)" -h 127.0.0.1 -p "$TLS_CPORT" -t -k

echo "======================================================================"
echo " ALL h2spec --strict CHECKS PASSED (146/146 Plaintext + 146/146 TLS)!"
echo "======================================================================"
