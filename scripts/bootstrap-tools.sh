#!/usr/bin/env bash
set -euo pipefail

# Cross-platform external tool bootstrapper for retcd verification & benchmarking.
# Auto-detects OS (darwin/linux) and CPU arch (amd64/arm64) and installs:
#   - .tools/etcd/{etcd,etcdctl,etcdutl,benchmark}
#   - .tools/k8s/{kube-apiserver,kubectl}
#
# Usage:
#   scripts/bootstrap-tools.sh [--all | --etcd | --k8s] [--force]
# Environment overrides:
#   ETCD_VERSION=v3.7.4
#   K8S_VERSION=v1.37.0

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLS_DIR="$ROOT/.tools"
ETCD_DIR="$TOOLS_DIR/etcd"
K8S_DIR="$TOOLS_DIR/k8s"

ETCD_VERSION="${ETCD_VERSION:-v3.7.4}"
K8S_VERSION="${K8S_VERSION:-v1.37.0}"

WANT_ETCD=1
WANT_K8S=1
FORCE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --all)
      WANT_ETCD=1
      WANT_K8S=1
      ;;
    --etcd)
      WANT_ETCD=1
      WANT_K8S=0
      ;;
    --k8s)
      WANT_ETCD=0
      WANT_K8S=1
      ;;
    --force)
      FORCE=1
      ;;
    -h|--help)
      sed -n '3,14p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
  shift
done

detect_os() {
  case "$(uname -s)" in
    Darwin) echo "darwin" ;;
    Linux)  echo "linux" ;;
    *)      echo "Unsupported OS: $(uname -s)" >&2; exit 1 ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)   echo "amd64" ;;
    arm64|aarch64)  echo "arm64" ;;
    *)              echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
  esac
}

OS="$(detect_os)"
ARCH="$(detect_arch)"

echo "==> retcd tool bootstrapper (os=${OS}, arch=${ARCH}, etcd=${ETCD_VERSION}, k8s=${K8S_VERSION})"
mkdir -p "$ETCD_DIR" "$K8S_DIR"

TMP_DL="$(mktemp -d "${TMPDIR:-/tmp}/retcd-bootstrap.XXXXXX")"
cleanup() { rm -rf "$TMP_DL"; }
trap cleanup EXIT

fetch() {
  local url="$1"
  local dst="$2"
  echo "    downloading ${url}"
  curl -fSL --retry 3 --retry-delay 2 -o "$dst" "$url"
}

install_etcd() {
  if [[ "$FORCE" == "0" && -x "$ETCD_DIR/etcd" && -x "$ETCD_DIR/etcdctl" && -x "$ETCD_DIR/etcdutl" ]]; then
    echo "==> etcd binaries already present in $ETCD_DIR (use --force to reinstall)"
  else
    local base="etcd-${ETCD_VERSION}-${OS}-${ARCH}"
    local ext="tar.gz"
    if [[ "$OS" == "darwin" ]]; then
      ext="zip"
    fi
    local url="https://github.com/etcd-io/etcd/releases/download/${ETCD_VERSION}/${base}.${ext}"
    local archive="$TMP_DL/${base}.${ext}"
    fetch "$url" "$archive"

    mkdir -p "$TMP_DL/etcd-unpack"
    if [[ "$ext" == "zip" ]]; then
      unzip -q -o "$archive" -d "$TMP_DL/etcd-unpack"
    else
      tar -xzf "$archive" -C "$TMP_DL/etcd-unpack"
    fi

    for bin in etcd etcdctl etcdutl; do
      cp "$TMP_DL/etcd-unpack/${base}/${bin}" "$ETCD_DIR/${bin}"
      chmod +x "$ETCD_DIR/${bin}"
    done
    echo "    installed etcd, etcdctl, etcdutl (${ETCD_VERSION}) -> $ETCD_DIR"
  fi

  # Optional official etcd benchmark tool (used by `make bench`; built via Go if available).
  if [[ "$FORCE" == "0" && -x "$ETCD_DIR/benchmark" ]]; then
    echo "==> etcd benchmark binary already present in $ETCD_DIR/benchmark"
  elif command -v go >/dev/null 2>&1; then
    echo "==> Building official etcd benchmark tool (${ETCD_VERSION}) via Go..."
    local src_dir="$TMP_DL/etcd-src"
    if git clone --depth 1 --branch "$ETCD_VERSION" https://github.com/etcd-io/etcd.git "$src_dir" >/dev/null 2>&1; then
      (
        cd "$src_dir/tools/benchmark"
        go build -o "$ETCD_DIR/benchmark" .
      )
      chmod +x "$ETCD_DIR/benchmark"
      echo "    built benchmark (${ETCD_VERSION}) -> $ETCD_DIR/benchmark"
    else
      echo "    WARN: could not clone etcd ${ETCD_VERSION} to build benchmark; 'make compat' and 'make chaos' do not require it." >&2
    fi
  else
    echo "    NOTE: 'go' not found; skipping optional .tools/etcd/benchmark build (required only for 'make bench')."
  fi
}

install_k8s() {
  if [[ "$FORCE" == "0" && -x "$K8S_DIR/kubectl" ]]; then
    echo "==> kubectl already present in $K8S_DIR/kubectl"
  else
    local kubectl_url="https://dl.k8s.io/release/${K8S_VERSION}/bin/${OS}/${ARCH}/kubectl"
    fetch "$kubectl_url" "$K8S_DIR/kubectl"
    chmod +x "$K8S_DIR/kubectl"
    echo "    installed kubectl (${K8S_VERSION}) -> $K8S_DIR/kubectl"
  fi

  if [[ "$FORCE" == "0" && -x "$K8S_DIR/kube-apiserver" ]]; then
    echo "==> kube-apiserver already present in $K8S_DIR/kube-apiserver"
  elif [[ "$OS" == "linux" ]]; then
    local api_url="https://dl.k8s.io/release/${K8S_VERSION}/bin/linux/${ARCH}/kube-apiserver"
    fetch "$api_url" "$K8S_DIR/kube-apiserver"
    chmod +x "$K8S_DIR/kube-apiserver"
    echo "    installed kube-apiserver (${K8S_VERSION}) -> $K8S_DIR/kube-apiserver"
  else
    # On macOS (Darwin), upstream Kubernetes does not publish standalone kube-apiserver binaries
    # on dl.k8s.io; kubebuilder / controller-tools envtest publishes signed darwin/arm64 & amd64 builds.
    local k8s_ver_no_v="${K8S_VERSION#v}"
    local envtest_url="https://github.com/kubernetes-sigs/controller-tools/releases/download/envtest-v${k8s_ver_no_v}/envtest-v${k8s_ver_no_v}-${OS}-${ARCH}.tar.gz"
    local archive="$TMP_DL/envtest.tar.gz"
    if fetch "$envtest_url" "$archive" 2>/dev/null; then
      mkdir -p "$TMP_DL/k8s-unpack"
      tar -xzf "$archive" -C "$TMP_DL/k8s-unpack"
      local found
      found="$(find "$TMP_DL/k8s-unpack" -name kube-apiserver -type f | head -n 1)"
      if [[ -n "$found" ]]; then
        cp "$found" "$K8S_DIR/kube-apiserver"
        chmod +x "$K8S_DIR/kube-apiserver"
        echo "    installed kube-apiserver (${K8S_VERSION} via envtest) -> $K8S_DIR/kube-apiserver"
      else
        echo "    WARN: kube-apiserver not found in envtest archive; set K8S_VERSION to a published envtest release." >&2
      fi
    else
      echo "    WARN: could not download Darwin envtest archive for ${K8S_VERSION}." >&2
      echo "          On macOS, install via 'setup-envtest' or pass an available K8S_VERSION (e.g. K8S_VERSION=v1.32.0)." >&2
    fi
  fi
}

if [[ "$WANT_ETCD" == "1" ]]; then
  install_etcd
fi
if [[ "$WANT_K8S" == "1" ]]; then
  install_k8s
fi

echo "==> Bootstrap complete! Installed tools:"
ls -lh "$ETCD_DIR" "$K8S_DIR" 2>/dev/null || true
