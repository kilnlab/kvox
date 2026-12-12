#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KVOX="$ROOT/target/release/kvox"
KVOX_BENCH="$ROOT/target/release/kvox-bench"
ETCD="$ROOT/.tools/etcd/etcd"
ETCDCTL="$ROOT/.tools/etcd/etcdctl"
KUBE_APISERVER="$ROOT/.tools/k8s/kube-apiserver"
KUBECTL="$ROOT/.tools/k8s/kubectl"

K8S_E2E_ONLY="${K8S_E2E_ONLY:-0}"

REQ_BINS=("$KVOX" "$KVOX_BENCH" "$ETCDCTL" "$KUBE_APISERVER" "$KUBECTL")
if [[ "$K8S_E2E_ONLY" != "1" ]]; then
  REQ_BINS+=("$ETCD")
fi
for bin in "${REQ_BINS[@]}"; do
  if [[ ! -x "$bin" ]]; then
    echo "ERROR: required binary missing or not executable: $bin" >&2
    exit 1
  fi
done

TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/kvox-k8s.XXXXXX")"
STORE_PIDS=()
API_PID=""

cleanup() {
  if [[ -n "${API_PID:-}" ]]; then
    kill -9 "$API_PID" 2>/dev/null || true
    wait "$API_PID" 2>/dev/null || true
  fi
  for p in "${STORE_PIDS[@]:-}"; do
    kill -9 "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

stop_all() {
  if [[ -n "${API_PID:-}" ]]; then
    kill -9 "$API_PID" 2>/dev/null || true
    wait "$API_PID" 2>/dev/null || true
    API_PID=""
  fi
  for p in "${STORE_PIDS[@]:-}"; do
    kill -9 "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  STORE_PIDS=()
}

sum_store_rss_mb() {
  local total_kb=0
  for p in "${STORE_PIDS[@]:-}"; do
    local kb
    kb=$(ps -o rss= -p "$p" 2>/dev/null | tr -d ' ' || echo 0)
    total_kb=$((total_kb + ${kb:-0}))
  done
  awk "BEGIN { printf \"%.1f\", $total_kb / 1024.0 }"
}

# Generate self-signed CA, admin client cert (system:masters), and service account key.
mkdir -p "$TMPDIR/certs"
openssl genrsa -out "$TMPDIR/certs/ca.key" 2048 2>/dev/null
openssl req -x509 -new -nodes -key "$TMPDIR/certs/ca.key" -subj "/CN=kvox-k8s-ca" \
  -days 1 -out "$TMPDIR/certs/ca.crt" 2>/dev/null
openssl genrsa -out "$TMPDIR/certs/admin.key" 2048 2>/dev/null
openssl req -new -key "$TMPDIR/certs/admin.key" -subj "/CN=admin/O=system:masters" \
  -out "$TMPDIR/certs/admin.csr" 2>/dev/null
openssl x509 -req -in "$TMPDIR/certs/admin.csr" -CA "$TMPDIR/certs/ca.crt" \
  -CAkey "$TMPDIR/certs/ca.key" -CAcreateserial -days 1 \
  -out "$TMPDIR/certs/admin.crt" 2>/dev/null
openssl genrsa -out "$TMPDIR/certs/sa.key" 2048 2>/dev/null
openssl rsa -in "$TMPDIR/certs/sa.key" -pubout -out "$TMPDIR/certs/sa.pub" 2>/dev/null

KUBE_PORT=16443
KUBECONFIG="$TMPDIR/kubeconfig"
cat >"$KUBECONFIG" <<EOF
apiVersion: v1
kind: Config
clusters:
- cluster:
    insecure-skip-tls-verify: true
    server: https://127.0.0.1:${KUBE_PORT}
  name: local
contexts:
- context:
    cluster: local
    user: admin
  name: local
current-context: local
users:
- name: admin
  user:
    client-certificate: $TMPDIR/certs/admin.crt
    client-key: $TMPDIR/certs/admin.key
EOF
export KUBECONFIG

kctl() {
  "$KUBECTL" --kubeconfig="$KUBECONFIG" "$@"
}

start_kvox_node() {
  local id="$1"
  local tag="$2"
  local pport=$((27100 + id))
  local cport=$((27200 + id))
  local mport=$((27300 + id))
  local peers="1=127.0.0.1:27101|127.0.0.1:27201,2=127.0.0.1:27102|127.0.0.1:27202,3=127.0.0.1:27103|127.0.0.1:27203"
  "$KVOX" \
    --id "$id" \
    --listen-peer-addr "127.0.0.1:${pport}" \
    --listen-client-addr "127.0.0.1:${cport}" \
    --metrics-addr "127.0.0.1:${mport}" \
    --data-dir "$TMPDIR/kvox-${tag}-n${id}" \
    --peers "$peers" \
    --wal-sync-mode full \
    >"$TMPDIR/kvox-${tag}-n${id}.log" 2>&1 &
  STORE_PIDS[$id]=$!
}

start_kvox_cluster() {
  local tag="$1"
  STORE_PIDS=()
  start_kvox_node 1 "$tag"
  start_kvox_node 2 "$tag"
  start_kvox_node 3 "$tag"
  for _ in $(seq 1 60); do
    if "$ETCDCTL" --endpoints=127.0.0.1:27201,127.0.0.1:27202,127.0.0.1:27203 endpoint health >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "ERROR: kvox cluster failed to become healthy" >&2
  cat "$TMPDIR/kvox-${tag}-n1.log" >&2 || true
  exit 1
}

start_etcd_cluster() {
  local tag="$1"
  local init="etcd1=http://127.0.0.1:28101,etcd2=http://127.0.0.1:28102,etcd3=http://127.0.0.1:28103"
  STORE_PIDS=()
  for id in 1 2 3; do
    local pport=$((28100 + id))
    local cport=$((28200 + id))
    "$ETCD" \
      --name "etcd${id}" \
      --data-dir "$TMPDIR/etcd-${tag}-n${id}" \
      --listen-peer-urls "http://127.0.0.1:${pport}" \
      --initial-advertise-peer-urls "http://127.0.0.1:${pport}" \
      --listen-client-urls "http://127.0.0.1:${cport}" \
      --advertise-client-urls "http://127.0.0.1:${cport}" \
      --initial-cluster "$init" \
      --initial-cluster-token "k8s-etcd-${tag}" \
      --initial-cluster-state new \
      --log-level error \
      >"$TMPDIR/etcd-${tag}-n${id}.log" 2>&1 &
    STORE_PIDS[$id]=$!
  done
  for _ in $(seq 1 60); do
    if "$ETCDCTL" --endpoints=127.0.0.1:28201,127.0.0.1:28202,127.0.0.1:28203 endpoint health >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "ERROR: etcd cluster failed to become healthy" >&2
  exit 1
}

start_kube_apiserver() {
  local etcd_servers="$1"
  local tag="$2"
  "$KUBE_APISERVER" \
    --etcd-servers="$etcd_servers" \
    --bind-address=127.0.0.1 \
    --secure-port="$KUBE_PORT" \
    --cert-dir="$TMPDIR/certs-${tag}" \
    --client-ca-file="$TMPDIR/certs/ca.crt" \
    --service-account-key-file="$TMPDIR/certs/sa.pub" \
    --service-account-signing-key-file="$TMPDIR/certs/sa.key" \
    --service-account-issuer="https://kubernetes.default.svc" \
    --service-cluster-ip-range="10.96.0.0/12" \
    --authorization-mode=AlwaysAllow \
    --disable-admission-plugins=ServiceAccount \
    --max-requests-inflight=1000 \
    --max-mutating-requests-inflight=500 \
    --v=2 \
    >"$TMPDIR/kube-apiserver-${tag}.log" 2>&1 &
  API_PID=$!

  for _ in $(seq 1 120); do
    if curl -sk --cert "$TMPDIR/certs/admin.crt" --key "$TMPDIR/certs/admin.key" \
      "https://127.0.0.1:${KUBE_PORT}/readyz" 2>/dev/null | grep -q "^ok$"; then
      return 0
    fi
    if ! kill -0 "$API_PID" 2>/dev/null; then
      echo "ERROR: kube-apiserver exited prematurely!" >&2
      tail -n 60 "$TMPDIR/kube-apiserver-${tag}.log" >&2 || true
      exit 1
    fi
    sleep 0.25
  done
  echo "ERROR: kube-apiserver failed to become ready in 30s" >&2
  tail -n 60 "$TMPDIR/kube-apiserver-${tag}.log" >&2 || true
  exit 1
}

# Build a compact zero-dependency Go harness for concurrency, watch resume, 409 OCC, and K8s API bench!
cat >"$TMPDIR/k8s_harness.go" <<'GOEOF'
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func newClient(certFile, keyFile string, maxConns int) *http.Client {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		panic(err)
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			Certificates:       []tls.Certificate{cert},
		},
		MaxIdleConns:        maxConns,
		MaxIdleConnsPerHost: maxConns,
		MaxConnsPerHost:     maxConns,
		ForceAttemptHTTP2:   true,
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

func doReq(c *http.Client, method, url string, body []byte) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

func runFunctional(c *http.Client, base string) {
	// 1. Create dedicated test namespace
	ns := "kvox-k8s-e2e"
	code, body, err := doReq(c, "POST", base+"/api/v1/namespaces",
		[]byte(fmt.Sprintf(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"%s"}}`, ns)))
	if err != nil || (code != 201 && code != 409) {
		panic(fmt.Sprintf("create namespace failed: code=%d err=%v body=%s", code, err, string(body)))
	}

	// 2. Concurrent CRUD across ConfigMap, Secret, Pod, Lease!
	var wg sync.WaitGroup
	var errCount atomic.Int64
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			// ConfigMap
			cmName := fmt.Sprintf("cm-%02d", idx)
			cmBody := fmt.Sprintf(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"%s","namespace":"%s"},"data":{"k":"v-%d"}}`, cmName, ns, idx)
			if st, _, e := doReq(c, "POST", base+"/api/v1/namespaces/"+ns+"/configmaps", []byte(cmBody)); e != nil || st != 201 {
				fmt.Fprintf(os.Stderr, "cm create err: st=%d err=%v\n", st, e)
				errCount.Add(1)
				return
			}
			// Secret
			secName := fmt.Sprintf("sec-%02d", idx)
			secBody := fmt.Sprintf(`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"%s","namespace":"%s"},"stringData":{"token":"tok-%d"}}`, secName, ns, idx)
			if st, _, e := doReq(c, "POST", base+"/api/v1/namespaces/"+ns+"/secrets", []byte(secBody)); e != nil || st != 201 {
				fmt.Fprintf(os.Stderr, "secret create err: st=%d err=%v\n", st, e)
				errCount.Add(1)
				return
			}
			// Pod
			podName := fmt.Sprintf("pod-%02d", idx)
			podBody := fmt.Sprintf(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"%s","namespace":"%s"},"spec":{"containers":[{"name":"app","image":"busybox:1.36"}]}}`, podName, ns)
			if st, _, e := doReq(c, "POST", base+"/api/v1/namespaces/"+ns+"/pods", []byte(podBody)); e != nil || st != 201 {
				fmt.Fprintf(os.Stderr, "pod create err: st=%d err=%v\n", st, e)
				errCount.Add(1)
				return
			}
			// Lease
			leaseName := fmt.Sprintf("lease-%02d", idx)
			leaseBody := fmt.Sprintf(`{"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":"%s","namespace":"%s"},"spec":{"holderIdentity":"node-%d","leaseDurationSeconds":30}}`, leaseName, ns, idx)
			if st, _, e := doReq(c, "POST", base+"/apis/coordination.k8s.io/v1/namespaces/"+ns+"/leases", []byte(leaseBody)); e != nil || st != 201 {
				fmt.Fprintf(os.Stderr, "lease create err: st=%d err=%v\n", st, e)
				errCount.Add(1)
				return
			}
		}(i)
	}
	wg.Wait()
	if errCount.Load() != 0 {
		panic(fmt.Sprintf("concurrent CRUD failed with %d errors", errCount.Load()))
	}
	fmt.Println("  [OK] Concurrent CRUD (Namespace, 12x ConfigMap, 12x Secret, 12x Pod, 12x Lease)")

	// 3. List Pagination (limit=10 + continue token across 35 ConfigMaps!)
	pageNS := "kvox-k8s-page"
	doReq(c, "POST", base+"/api/v1/namespaces",
		[]byte(fmt.Sprintf(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"%s"}}`, pageNS)))
	for i := 0; i < 35; i++ {
		b := fmt.Sprintf(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"p-%03d","namespace":"%s"},"data":{"n":"%d"}}`, i, pageNS, i)
		if st, _, e := doReq(c, "POST", base+"/api/v1/namespaces/"+pageNS+"/configmaps", []byte(b)); e != nil || st != 201 {
			panic(fmt.Sprintf("page cm %d failed: st=%d err=%v", i, st, e))
		}
	}
	seen := make(map[string]bool)
	cont := ""
	pages := 0
	for {
		u := fmt.Sprintf("%s/api/v1/namespaces/%s/configmaps?limit=10", base, pageNS)
		if cont != "" {
			u += "&continue=" + cont
		}
		st, b, e := doReq(c, "GET", u, nil)
		if e != nil || st != 200 {
			panic(fmt.Sprintf("paginated list failed: st=%d err=%v body=%s", st, e, string(b)))
		}
		var list struct {
			Metadata struct {
				Continue        string `json:"continue"`
				ResourceVersion string `json:"resourceVersion"`
			} `json:"metadata"`
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
			} `json:"items"`
		}
		if err := json.Unmarshal(b, &list); err != nil {
			panic(err)
		}
		pages++
		for _, it := range list.Items {
			if seen[it.Metadata.Name] {
				panic("duplicate item in paginated list: " + it.Metadata.Name)
			}
			seen[it.Metadata.Name] = true
		}
		if list.Metadata.Continue == "" {
			break
		}
		cont = list.Metadata.Continue
	}
	if len(seen) != 35 || pages != 4 {
		panic(fmt.Sprintf("expected 35 unique items across 4 pages, got %d items in %d pages", len(seen), pages))
	}
	fmt.Printf("  [OK] List Pagination (35 ConfigMaps across %d pages with limit=10 + continue)\n", pages)

	// 4. Optimistic Concurrency Control (409 Conflict verification under 8 concurrent PUTs!)
	occBody := fmt.Sprintf(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"occ-target","namespace":"%s"},"data":{"ver":"init"}}`, ns)
	st, b, e := doReq(c, "POST", base+"/api/v1/namespaces/"+ns+"/configmaps", []byte(occBody))
	if e != nil || st != 201 {
		panic(fmt.Sprintf("occ create failed: st=%d err=%v", st, e))
	}
	var created struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(b, &created); err != nil {
		panic(err)
	}
	rv := created.Metadata.ResourceVersion
	var ok200, conflict409, otherSt atomic.Int64
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			upd := fmt.Sprintf(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"occ-target","namespace":"%s","resourceVersion":"%s"},"data":{"ver":"winner-%d"}}`, ns, rv, idx)
			code, _, err := doReq(c, "PUT", base+"/api/v1/namespaces/"+ns+"/configmaps/occ-target", []byte(upd))
			if err != nil {
				otherSt.Add(1)
				return
			}
			if code == 200 {
				ok200.Add(1)
			} else if code == 409 {
				conflict409.Add(1)
			} else {
				otherSt.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if ok200.Load() != 1 || conflict409.Load() != 7 || otherSt.Load() != 0 {
		panic(fmt.Sprintf("OCC failed: expected 1x200 & 7x409, got 200=%d 409=%d other=%d", ok200.Load(), conflict409.Load(), otherSt.Load()))
	}
	fmt.Println("  [OK] Optimistic Concurrency Control (8 concurrent CAS updates -> exactly 1x 200 OK, 7x 409 Conflict)")

	// 5. ResourceVersion Watch + Disconnect & Resume without missed events!
	watchNS := "kvox-k8s-watch"
	doReq(c, "POST", base+"/api/v1/namespaces",
		[]byte(fmt.Sprintf(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"%s"}}`, watchNS)))
	st, listB, e := doReq(c, "GET", base+"/api/v1/namespaces/"+watchNS+"/configmaps", nil)
	if e != nil || st != 200 {
		panic(fmt.Sprintf("watch init list failed: st=%d", st))
	}
	var initList struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	_ = json.Unmarshal(listB, &initList)
	startRV := initList.Metadata.ResourceVersion

	// Create 2 objects BEFORE connecting watch (tests historical RV replay), then disconnect at RV2,
	// mutate 2 more while disconnected, then resume from RV2!
	doReq(c, "POST", base+"/api/v1/namespaces/"+watchNS+"/configmaps",
		[]byte(fmt.Sprintf(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"w1","namespace":"%s"},"data":{"step":"1"}}`, watchNS)))
	doReq(c, "POST", base+"/api/v1/namespaces/"+watchNS+"/configmaps",
		[]byte(fmt.Sprintf(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"w2","namespace":"%s"},"data":{"step":"2"}}`, watchNS)))

	watchClient := newClient(flag.Lookup("cert").Value.String(), flag.Lookup("key").Value.String(), 4)
	watchClient.Timeout = 10 * time.Second
	readWatchN := func(rv string, want int) (string, []string) {
		u := fmt.Sprintf("%s/api/v1/namespaces/%s/configmaps?watch=true&resourceVersion=%s&timeoutSeconds=5", base, watchNS, rv)
		resp, err := watchClient.Get(u)
		if err != nil || resp.StatusCode != 200 {
			panic(fmt.Sprintf("watch get failed: err=%v status=%v", err, resp))
		}
		defer resp.Body.Close()
		sc := bufio.NewScanner(resp.Body)
		var evs []string
		lastRV := rv
		for sc.Scan() {
			var wev struct {
				Type   string `json:"type"`
				Object struct {
					Metadata struct {
						Name            string `json:"name"`
						ResourceVersion string `json:"resourceVersion"`
					} `json:"metadata"`
				} `json:"object"`
			}
			if err := json.Unmarshal(sc.Bytes(), &wev); err == nil && wev.Type != "" && wev.Type != "BOOKMARK" {
				evs = append(evs, wev.Type+":"+wev.Object.Metadata.Name)
				lastRV = wev.Object.Metadata.ResourceVersion
				if len(evs) >= want {
					break
				}
			}
		}
		return lastRV, evs
	}

	rvMid, evs1 := readWatchN(startRV, 2)
	if len(evs1) != 2 || evs1[0] != "ADDED:w1" || evs1[1] != "ADDED:w2" {
		panic(fmt.Sprintf("watch phase 1 mismatch: %v", evs1))
	}
	// Disconnect occurred; now update w1 & delete w2 while disconnected!
	st, w1b, _ := doReq(c, "GET", base+"/api/v1/namespaces/"+watchNS+"/configmaps/w1", nil)
	if st != 200 {
		panic("get w1 failed")
	}
	var w1Obj struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	_ = json.Unmarshal(w1b, &w1Obj)
	doReq(c, "PUT", base+"/api/v1/namespaces/"+watchNS+"/configmaps/w1",
		[]byte(fmt.Sprintf(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"w1","namespace":"%s","resourceVersion":"%s"},"data":{"step":"1-mod"}}`, watchNS, w1Obj.Metadata.ResourceVersion)))
	doReq(c, "DELETE", base+"/api/v1/namespaces/"+watchNS+"/configmaps/w2", nil)

	_, evs2 := readWatchN(rvMid, 2)
	if len(evs2) != 2 || evs2[0] != "MODIFIED:w1" || evs2[1] != "DELETED:w2" {
		panic(fmt.Sprintf("watch resume mismatch: %v", evs2))
	}
	fmt.Printf("  [OK] ResourceVersion Watch Replay & Disconnect/Resume (%v -> disconnect -> %v)\n", evs1, evs2)

	// 6. Large ~768 KiB ConfigMap via kube-apiserver (near K8s 1 MiB ConfigMap limit!)
	bigData := strings.Repeat("K8S_KVOX_DATA_", 50000) // ~750 KiB
	bigBody := fmt.Sprintf(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"big-cm","namespace":"%s"},"data":{"blob":"%s"}}`, ns, bigData)
	if st, b, e := doReq(c, "POST", base+"/api/v1/namespaces/"+ns+"/configmaps", []byte(bigBody)); e != nil || st != 201 {
		panic(fmt.Sprintf("large ConfigMap failed: st=%d err=%v body=%s", st, e, string(b[:min(len(b), 200)])))
	}
	if st, b, e := doReq(c, "GET", base+"/api/v1/namespaces/"+ns+"/configmaps/big-cm", nil); e != nil || st != 200 || !strings.Contains(string(b), bigData[:1000]) {
		panic(fmt.Sprintf("large ConfigMap GET verification failed: st=%d err=%v len=%d", st, e, len(b)))
	}
	fmt.Println("  [OK] Large ConfigMap (~750 KiB) Create & Read through kube-apiserver")
}

func runBench(c *http.Client, base, label string, clients, durSecs int) {
	benchNS := "kvox-k8s-bench"
	benchWriteNS := "kvox-k8s-bench-writes"
	doReq(c, "POST", base+"/api/v1/namespaces",
		[]byte(fmt.Sprintf(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"%s"}}`, benchNS)))
	doReq(c, "POST", base+"/api/v1/namespaces",
		[]byte(fmt.Sprintf(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"%s"}}`, benchWriteNS)))

	// Seed 250 identical ConfigMaps in benchNS so Quorum GET & Quorum LIST benchmark the exact same dataset!
	for i := 0; i < 250; i++ {
		b := fmt.Sprintf(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"b-%03d","namespace":"%s"},"data":{"payload":"%s"}}`,
			i, benchNS, strings.Repeat("v", 256))
		doReq(c, "POST", base+"/api/v1/namespaces/"+benchNS+"/configmaps", []byte(b))
	}

	measure := func(name string, conc int, op func(worker, iter int) error) {
		var lats []float64
		var mu sync.Mutex
		var ops atomic.Int64
		var errs atomic.Int64
		var recording atomic.Bool
		var stop atomic.Bool
		var wg sync.WaitGroup

		for w := 0; w < conc; w++ {
			wg.Add(1)
			go func(wid int) {
				defer wg.Done()
				local := make([]float64, 0, 2048)
				iter := 0
				for !stop.Load() {
					t0 := time.Now()
					err := op(wid, iter)
					iter++
					dtMs := float64(time.Since(t0).Microseconds()) / 1000.0
					if recording.Load() {
						if err != nil {
							errs.Add(1)
						} else {
							ops.Add(1)
							local = append(local, dtMs)
						}
					}
				}
				mu.Lock()
				lats = append(lats, local...)
				mu.Unlock()
			}(w)
		}

		time.Sleep(1500 * time.Millisecond) // warmup
		tStart := time.Now()
		recording.Store(true)
		time.Sleep(time.Duration(durSecs) * time.Second)
		stop.Store(true)
		wg.Wait()
		elapsed := time.Since(tStart).Seconds()

		sort.Float64s(lats)
		pct := func(p float64) float64 {
			if len(lats) == 0 {
				return 0
			}
			idx := int(math.Ceil(p/100.0*float64(len(lats)))) - 1
			if idx < 0 {
				idx = 0
			}
			if idx >= len(lats) {
				idx = len(lats) - 1
			}
			return lats[idx]
		}
		sum := 0.0
		for _, v := range lats {
			sum += v
		}
		avg := 0.0
		if len(lats) > 0 {
			avg = sum / float64(len(lats))
		}
		qps := float64(ops.Load()) / elapsed
		fmt.Printf("  [%s] %-34s QPS=%7.1f | avg=%6.2fms p50=%6.2fms p99=%6.2fms p999=%6.2fms | errs=%d\n",
			label, name, qps, avg, pct(50), pct(99), pct(99.9), errs.Load())
	}

	// 1. Quorum Linearizable GET (resourceVersion="" bypasses watch cache and hits etcd linearizable Range!)
	measure(fmt.Sprintf("K8s Quorum GET ConfigMap (c=%d)", clients), clients, func(wid, iter int) error {
		k := (wid*7 + iter) % 250
		st, _, err := doReq(c, "GET", fmt.Sprintf("%s/api/v1/namespaces/%s/configmaps/b-%03d", base, benchNS, k), nil)
		if err != nil || st != 200 {
			return fmt.Errorf("st=%d err=%v", st, err)
		}
		return nil
	})

	// 2. K8s CREATE ConfigMap (isolated namespace so LIST dataset stays identical between etcd & kvox!)
	var seq atomic.Int64
	measure(fmt.Sprintf("K8s CREATE ConfigMap (c=%d)", clients), clients, func(wid, iter int) error {
		id := seq.Add(1)
		b := fmt.Sprintf(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"w-%d","namespace":"%s"},"data":{"payload":"%s"}}`,
			id, benchWriteNS, strings.Repeat("w", 256))
		st, _, err := doReq(c, "POST", fmt.Sprintf("%s/api/v1/namespaces/%s/configmaps", base, benchWriteNS), []byte(b))
		if err != nil || st != 201 {
			return fmt.Errorf("st=%d err=%v", st, err)
		}
		return nil
	})

	// 3. K8s Quorum LIST (paginated limit=50)
	listConc := 16
	if clients < listConc {
		listConc = clients
	}
	measure(fmt.Sprintf("K8s Quorum LIST limit=50 (c=%d)", listConc), listConc, func(wid, iter int) error {
		st, _, err := doReq(c, "GET", fmt.Sprintf("%s/api/v1/namespaces/%s/configmaps?limit=50", base, benchNS), nil)
		if err != nil || st != 200 {
			return fmt.Errorf("st=%d err=%v", st, err)
		}
		return nil
	})
}

func main() {
	mode := flag.String("mode", "functional", "functional | bench")
	server := flag.String("server", "https://127.0.0.1:16443", "apiserver URL")
	cert := flag.String("cert", "", "client cert")
	key := flag.String("key", "", "client key")
	label := flag.String("label", "kvox", "bench label")
	clients := flag.Int("clients", 32, "concurrency")
	dur := flag.Int("dur", 5, "bench duration secs")
	flag.Parse()

	c := newClient(*cert, *key, *clients*2)
	if *mode == "functional" {
		runFunctional(c, *server)
	} else {
		runBench(c, *server, *label, *clients, *dur)
	}
}
GOEOF

echo "=== Building K8s API Go test & benchmark harness ==="
if [[ -n "${K8S_HARNESS_BIN:-}" && -x "$K8S_HARNESS_BIN" ]]; then
  cp "$K8S_HARNESS_BIN" "$TMPDIR/k8s_harness"
  chmod +x "$TMPDIR/k8s_harness"
else
  (cd "$TMPDIR" && go build -o "$TMPDIR/k8s_harness" k8s_harness.go)
fi

echo ""
echo "======================================================================"
echo " [PART 1] Real Kubernetes kube-apiserver E2E Verification on 3-Node kvox"
echo "======================================================================"
start_kvox_cluster "e2e"
KVOX_EPS="http://127.0.0.1:27201,http://127.0.0.1:27202,http://127.0.0.1:27203"
KVOX_CTL_EPS="127.0.0.1:27201,127.0.0.1:27202,127.0.0.1:27203"

echo "=== 1. Verifying HTTP/1.1 /health & /version on kvox client port ==="
curl -sf http://127.0.0.1:27201/health | grep -q '"health":"true"'
curl -sf http://127.0.0.1:27201/version | grep -q '"etcdserver"'

echo "=== 2. Starting real Kubernetes $("$KUBE_APISERVER" --version) against 3-node kvox ==="
start_kube_apiserver "$KVOX_EPS" "kvox-e2e"
echo "  [OK] kube-apiserver is /readyz against 3-node kvox!"
kctl get namespaces

echo "=== 3. Running K8s Functional Suite (CRUD, Pagination, 409 OCC, Watch Resume, Large CM) ==="
"$TMPDIR/k8s_harness" \
  --mode=functional \
  --server="https://127.0.0.1:${KUBE_PORT}" \
  --cert="$TMPDIR/certs/admin.crt" \
  --key="$TMPDIR/certs/admin.key"

echo "=== 4. Verifying >4 MiB Object Storage directly on 3-node kvox (Cold ValueLog + HTTP/2 Flow Control) ==="
"$KVOX_BENCH" --endpoints="$KVOX_CTL_EPS" large-kv --size-bytes=5242880 --key="k8s/large/5mb"
echo "  [OK] 5 MiB value round-tripped across follower->leader->follower via HTTP/2 flow control & ColdLog"

echo "=== 5. Compact + List/Watch Recovery through kube-apiserver ==="
OLD_RV=$(curl -sk --cert "$TMPDIR/certs/admin.crt" --key "$TMPDIR/certs/admin.key" \
  "https://127.0.0.1:${KUBE_PORT}/api/v1/namespaces/kvox-k8s-e2e/configmaps" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['metadata']['resourceVersion'])")
kctl -n kvox-k8s-e2e create configmap post-old-rv --from-literal=a=1 >/dev/null
CUR_REV=$("$ETCDCTL" --endpoints=127.0.0.1:27201 endpoint status --write-out=json | python3 -c "import sys,json; print(json.load(sys.stdin)[0]['Status']['header']['revision'])")
"$ETCDCTL" --endpoints=127.0.0.1:27201 compact "$CUR_REV" --physical >/dev/null
# Fresh List + Create + Get after Compact must succeed cleanly!
kctl -n kvox-k8s-e2e get configmap post-old-rv -o jsonpath='{.data.a}' | grep -q "^1$"
NEW_RV=$(curl -sk --cert "$TMPDIR/certs/admin.crt" --key "$TMPDIR/certs/admin.key" \
  "https://127.0.0.1:${KUBE_PORT}/api/v1/namespaces/kvox-k8s-e2e/configmaps" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['metadata']['resourceVersion'])")
[[ -n "$OLD_RV" && -n "$NEW_RV" ]] || { echo "FAIL: missing OLD_RV='$OLD_RV' or NEW_RV='$NEW_RV'"; exit 1; }
# Start a fresh Watch at post-compact NEW_RV and verify live event delivery!
WATCH_OUT="$TMPDIR/post_compact_watch.out"
curl -sk --cert "$TMPDIR/certs/admin.crt" --key "$TMPDIR/certs/admin.key" \
  "https://127.0.0.1:${KUBE_PORT}/api/v1/namespaces/kvox-k8s-e2e/configmaps?watch=true&resourceVersion=${NEW_RV}&timeoutSeconds=2" \
  >"$WATCH_OUT" 2>/dev/null &
WPID=$!
sleep 0.25
kctl -n kvox-k8s-e2e create configmap post-compact-ok --from-literal=ok=yes >/dev/null
wait "$WPID" 2>/dev/null || true
grep -q "post-compact-ok" "$WATCH_OUT" || { echo "FAIL: post-compact Watch missed live event"; cat "$WATCH_OUT"; exit 1; }
kctl -n kvox-k8s-e2e get configmap post-compact-ok -o jsonpath='{.data.ok}' | grep -q "^yes$"
echo "  [OK] Compact (rev=$CUR_REV, old_rv=$OLD_RV -> new_rv=$NEW_RV) + post-compaction List/Create/Watch recovery verified"

echo "=== 6. Killing 1 kvox Node (Live Leader Kill!) -> Seamless K8s Control-Plane Failover ==="
LEADER_ID=1
for id in 1 2 3; do
  cport=$((27200 + id))
  if "$ETCDCTL" --endpoints="127.0.0.1:${cport}" endpoint status --write-out=simple 2>/dev/null | grep -q ", true,"; then
    LEADER_ID="$id"
    break
  fi
done
echo "  Killing kvox leader node ${LEADER_ID} (pid=${STORE_PIDS[$LEADER_ID]})..."
kill -9 "${STORE_PIDS[$LEADER_ID]}" 2>/dev/null || true
wait "${STORE_PIDS[$LEADER_ID]}" 2>/dev/null || true

# Verify kube-apiserver seamlessly fails over to the remaining 2-node quorum!
FAILOVER_OK=0
for _ in $(seq 1 30); do
  if kctl -n kvox-k8s-e2e create configmap after-leader-kill --from-literal=survived=true >/dev/null 2>&1; then
    FAILOVER_OK=1
    break
  fi
  sleep 0.25
done
if [[ "$FAILOVER_OK" != "1" ]]; then
  echo "FAIL: kube-apiserver could not write after killing kvox leader node $LEADER_ID" >&2
  exit 1
fi
kctl -n kvox-k8s-e2e get configmap after-leader-kill -o jsonpath='{.data.survived}' | grep -q "^true$"
# Restart the killed node and verify cluster rejoins cleanly!
start_kvox_node "$LEADER_ID" "e2e"
sleep 1.2
"$ETCDCTL" --endpoints="$KVOX_CTL_EPS" endpoint health >/dev/null
echo "  [OK] Killed leader node ${LEADER_ID}, kube-apiserver seamlessly survived failover, restarted node rejoined!"

echo "=== 7. Verifying Standard etcd_* & grpc_server_* Prometheus Metrics on /metrics ==="
METRICS_BODY="$(curl -sf "http://127.0.0.1:27301/metrics")"
for metric in \
  "etcd_server_has_leader" \
  "etcd_server_is_leader" \
  "etcd_server_leader_changes_seen_total" \
  "etcd_disk_wal_fsync_duration_seconds_bucket" \
  "etcd_disk_backend_commit_duration_seconds_bucket" \
  "etcd_mvcc_db_total_size_in_bytes" \
  "etcd_debugging_mvcc_watcher_total" \
  "grpc_server_started_total" \
  "grpc_server_handled_total" \
  "grpc_server_handling_seconds_bucket"; do
  if ! grep -q "^${metric}" <<<"$METRICS_BODY"; then
    echo "FAIL: /metrics missing required standard Prometheus metric '${metric}'!" >&2
    exit 1
  fi
done
echo "  [OK] All 10 standard etcd_* & grpc_server_* Prometheus metrics present on /metrics!"

echo "=== 8. Verifying WithRequireLeader (hasleader: true) Watch Disconnect on Quorum Loss ==="
# Stop kube-apiserver cleanly before isolating node 1 (killing nodes 2 & 3 -> quorum loss)
kill -9 "$API_PID" 2>/dev/null || true
wait "$API_PID" 2>/dev/null || true
API_PID=""

python3 - "127.0.0.1:27201" "${STORE_PIDS[2]}" "${STORE_PIDS[3]}" "$ETCDCTL" <<'PY'
import os, signal, subprocess, sys, time
ep, p2, p3, etcdctl = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
# Start an active watch on node 1 with etcdctl (uses Watch stream) and verify it fails/exits
# or verify via raw gRPC/go-client `hasleader: true` header once quorum is lost!
# Here we invoke a minimal Go snippet or raw HTTP/2 Watch with `hasleader: true` header!
import socket, struct
host, port = ep.split(":")
port = int(port)

def send_h2(sock, ftype, flags, sid, payload):
    hdr = struct.pack(">I", len(payload))[1:] + struct.pack(">BBI", ftype, flags, sid & 0x7FFFFFFF)
    sock.sendall(hdr + payload)

def read_h2(sock):
    hdr = b""
    while len(hdr) < 9:
        c = sock.recv(9 - len(hdr))
        if not c:
            return None
        hdr += c
    length = int.from_bytes(hdr[:3], "big")
    ftype, flags, sid = struct.unpack(">BBI", hdr[3:])
    sid &= 0x7FFFFFFF
    payload = b""
    while len(payload) < length:
        c = sock.recv(length - len(payload))
        if not c:
            break
        payload += c
    return (ftype, flags, sid, payload)

def enc_hdr(k, v):
    kb, vb = k.encode(), v.encode()
    return bytes([0x00, len(kb)]) + kb + bytes([len(vb)]) + vb

s = socket.create_connection((host, port), timeout=5)
s.settimeout(6.0)
s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
send_h2(s, 0x4, 0x0, 0, b"")
for _ in range(4):
    fr = read_h2(s)
    if fr and fr[0] == 0x4 and (fr[1] & 0x1) == 0:
        send_h2(s, 0x4, 0x1, 0, b"")
        break

hdrs = (
    bytes([0x83, 0x86])
    + enc_hdr(":path", "/etcdserverpb.Watch/Watch")
    + enc_hdr(":authority", f"{host}:{port}")
    + enc_hdr("content-type", "application/grpc")
    + enc_hdr("te", "trailers")
    + enc_hdr("hasleader", "true")
)
send_h2(s, 0x1, 0x4, 1, hdrs)
# WatchRequest { create_request: WatchCreateRequest { key: "k8s-rl/", range_end: "k8s-rl0" } }
wcr = b"\x0a\x07k8s-rl/\x12\x07k8s-rl0"
wreq = b"\x0a" + bytes([len(wcr)]) + wcr
send_h2(s, 0x0, 0x0, 1, struct.pack(">BI", 0, len(wreq)) + wreq)

# Read initial WatchResponse(created=true) before killing quorum!
got_created = False
for _ in range(10):
    fr = read_h2(s)
    assert fr is not None, "watch closed prematurely before quorum loss"
    if fr[0] == 0x0 and fr[2] == 1 and len(fr[3]) >= 5:
        got_created = True
        break
assert got_created, "did not receive Watch created response"

# Now kill nodes 2 & 3 -> node 1 loses quorum & steps down!
for pid in (p2, p3):
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass

# Active Watch stream with `hasleader: true` MUST receive trailers/END_STREAM within 5s (not hang)!
terminated = False
deadline = time.time() + 5.5
while time.time() < deadline:
    fr = read_h2(s)
    if fr is None:
        terminated = True
        break
    if fr[2] == 1 and ((fr[0] == 0x1 and (fr[1] & 0x1)) or fr[0] == 0x3):
        terminated = True
        break
s.close()
assert terminated, "FAIL: Watch stream with hasleader:true hung instead of disconnecting on quorum loss!"
print("  [OK] Active Watch with hasleader:true disconnected promptly upon quorum loss!")
PY

stop_all

echo "=== 9. Verifying DNS SAN-Only Full-Link mTLS (DNS:localhost, ZERO IP SANs!) ==="
DNS_DIR="$TMPDIR/dns-mtls"
mkdir -p "$DNS_DIR"
openssl genrsa -out "$DNS_DIR/ca.key" 2048 2>/dev/null
openssl req -x509 -new -nodes -key "$DNS_DIR/ca.key" -subj "/CN=kvox-dns-ca" -days 1 -out "$DNS_DIR/ca.crt" 2>/dev/null
cat >"$DNS_DIR/ext.cnf" <<'EOF'
subjectAltName = DNS:localhost
extendedKeyUsage = serverAuth,clientAuth
EOF
for name in node1 node2 node3 client; do
  openssl genrsa -out "$DNS_DIR/${name}.key" 2048 2>/dev/null
  openssl req -new -key "$DNS_DIR/${name}.key" -subj "/CN=${name}" -out "$DNS_DIR/${name}.csr" 2>/dev/null
  openssl x509 -req -in "$DNS_DIR/${name}.csr" -CA "$DNS_DIR/ca.crt" -CAkey "$DNS_DIR/ca.key" \
    -CAcreateserial -days 1 -extfile "$DNS_DIR/ext.cnf" -out "$DNS_DIR/${name}.crt" 2>/dev/null
done
DNS_PEERS="1=localhost:27601|localhost:27701,2=localhost:27602|localhost:27702,3=localhost:27603|localhost:27703"
STORE_PIDS=()
for id in 1 2 3; do
  "$KVOX" \
    --id "$id" --name "node${id}" \
    --listen-peer-urls "https://127.0.0.1:$((27600 + id))" \
    --listen-client-urls "https://127.0.0.1:$((27700 + id))" \
    --data-dir "$TMPDIR/dns-n${id}" \
    --peers "$DNS_PEERS" \
    --wal-sync-mode full \
    --cert-file "$DNS_DIR/node${id}.crt" \
    --key-file "$DNS_DIR/node${id}.key" \
    --trusted-ca-file "$DNS_DIR/ca.crt" \
    --client-cert-auth \
    --peer-cert-file "$DNS_DIR/node${id}.crt" \
    --peer-key-file "$DNS_DIR/node${id}.key" \
    --peer-trusted-ca-file "$DNS_DIR/ca.crt" \
    --peer-client-cert-auth \
    >"$TMPDIR/dns-n${id}.log" 2>&1 &
  STORE_PIDS[$id]=$!
done
DNS_OK=0
for _ in $(seq 1 60); do
  if "$ETCDCTL" \
    --endpoints="https://localhost:27701,https://localhost:27702,https://localhost:27703" \
    --cacert="$DNS_DIR/ca.crt" --cert="$DNS_DIR/client.crt" --key="$DNS_DIR/client.key" \
    endpoint health >/dev/null 2>&1; then
    DNS_OK=1
    break
  fi
  sleep 0.25
done
if [[ "$DNS_OK" != "1" ]]; then
  echo "FAIL: 3-node DNS-SAN-only mTLS cluster failed to become healthy!" >&2
  cat "$TMPDIR/dns-n1.log" >&2 || true
  exit 1
fi
"$ETCDCTL" \
  --endpoints="https://localhost:27701,https://localhost:27702,https://localhost:27703" \
  --cacert="$DNS_DIR/ca.crt" --cert="$DNS_DIR/client.crt" --key="$DNS_DIR/client.key" \
  put dns-mtls/check "verified-dns-san" >/dev/null
[[ "$("$ETCDCTL" --endpoints="https://localhost:27702" --cacert="$DNS_DIR/ca.crt" --cert="$DNS_DIR/client.crt" --key="$DNS_DIR/client.key" get dns-mtls/check --print-value-only)" == "verified-dns-san" ]]
echo "  [OK] 3-node DNS SAN-only (DNS:localhost, zero IP SANs) full-link Peer + Client mTLS verified!"

stop_all

if [[ "$K8S_E2E_ONLY" == "1" ]]; then
  echo ""
  echo "======================================================================"
  echo " ALL REAL kube-apiserver PART 1 E2E CHECKS PASSED 100%! (K8S_E2E_ONLY=1)"
  echo "======================================================================"
  exit 0
fi

echo ""
echo "======================================================================"
echo " [PART 2] Real kube-apiserver Benchmark: 3-Node etcd v3.7.4 vs 3-Node kvox"
echo "======================================================================"

echo ">>> [A] kube-apiserver + 3-Node Stock Go etcd v3.7.4 (F_FULLFSYNC)..."
start_etcd_cluster "bench"
start_kube_apiserver "http://127.0.0.1:28201,http://127.0.0.1:28202,http://127.0.0.1:28203" "etcd-bench"
echo "    [etcd] 3-node RSS before K8s load: $(sum_store_rss_mb) MB"
"$TMPDIR/k8s_harness" \
  --mode=bench \
  --label="etcd" \
  --clients=32 \
  --dur=5 \
  --server="https://127.0.0.1:${KUBE_PORT}" \
  --cert="$TMPDIR/certs/admin.crt" \
  --key="$TMPDIR/certs/admin.key"
echo "    [etcd] 3-node RSS after K8s load:  $(sum_store_rss_mb) MB"
stop_all

echo ""
echo ">>> [B] kube-apiserver + 3-Node kvox (--wal-sync-mode=full, F_FULLFSYNC)..."
start_kvox_cluster "bench"
start_kube_apiserver "http://127.0.0.1:27201,http://127.0.0.1:27202,http://127.0.0.1:27203" "kvox-bench"
echo "    [kvox] 3-node RSS before K8s load: $(sum_store_rss_mb) MB"
"$TMPDIR/k8s_harness" \
  --mode=bench \
  --label="kvox" \
  --clients=32 \
  --dur=5 \
  --server="https://127.0.0.1:${KUBE_PORT}" \
  --cert="$TMPDIR/certs/admin.crt" \
  --key="$TMPDIR/certs/admin.key"
echo "    [kvox] 3-node RSS after K8s load:  $(sum_store_rss_mb) MB"
stop_all

echo ""
echo "======================================================================"
echo " ALL REAL kube-apiserver E2E & BENCHMARK CHECKS PASSED 100%!"
echo "======================================================================"
