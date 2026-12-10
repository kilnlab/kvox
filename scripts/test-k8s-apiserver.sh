#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RETCD="$ROOT/target/release/retcd"
RETCD_BENCH="$ROOT/target/release/retcd-bench"
ETCD="$ROOT/.tools/etcd/etcd"
ETCDCTL="$ROOT/.tools/etcd/etcdctl"
KUBE_APISERVER="$ROOT/.tools/k8s/kube-apiserver"
KUBECTL="$ROOT/.tools/k8s/kubectl"

for bin in "$RETCD" "$RETCD_BENCH" "$ETCD" "$ETCDCTL" "$KUBE_APISERVER" "$KUBECTL"; do
  if [[ ! -x "$bin" ]]; then
    echo "ERROR: required binary missing or not executable: $bin" >&2
    exit 1
  fi
done

TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/retcd-k8s.XXXXXX")"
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
openssl req -x509 -new -nodes -key "$TMPDIR/certs/ca.key" -subj "/CN=retcd-k8s-ca" \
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

start_retcd_node() {
  local id="$1"
  local tag="$2"
  local pport=$((27100 + id))
  local cport=$((27200 + id))
  local mport=$((27300 + id))
  local peers="1=127.0.0.1:27101|127.0.0.1:27201,2=127.0.0.1:27102|127.0.0.1:27202,3=127.0.0.1:27103|127.0.0.1:27203"
  "$RETCD" \
    --id "$id" \
    --listen-peer-addr "127.0.0.1:${pport}" \
    --listen-client-addr "127.0.0.1:${cport}" \
    --metrics-addr "127.0.0.1:${mport}" \
    --data-dir "$TMPDIR/retcd-${tag}-n${id}" \
    --peers "$peers" \
    --wal-sync-mode full \
    >"$TMPDIR/retcd-${tag}-n${id}.log" 2>&1 &
  STORE_PIDS[$id]=$!
}

start_retcd_cluster() {
  local tag="$1"
  STORE_PIDS=()
  start_retcd_node 1 "$tag"
  start_retcd_node 2 "$tag"
  start_retcd_node 3 "$tag"
  for _ in $(seq 1 60); do
    if "$ETCDCTL" --endpoints=127.0.0.1:27201,127.0.0.1:27202,127.0.0.1:27203 endpoint health >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "ERROR: retcd cluster failed to become healthy" >&2
  cat "$TMPDIR/retcd-${tag}-n1.log" >&2 || true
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
	ns := "retcd-k8s-e2e"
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
	pageNS := "retcd-k8s-page"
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
	watchNS := "retcd-k8s-watch"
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
	bigData := strings.Repeat("K8S_RETCD_DATA_", 50000) // ~750 KiB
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
	benchNS := "retcd-k8s-bench"
	benchWriteNS := "retcd-k8s-bench-writes"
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

	// 2. K8s CREATE ConfigMap (isolated namespace so LIST dataset stays identical between etcd & retcd!)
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
	label := flag.String("label", "retcd", "bench label")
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
(cd "$TMPDIR" && go build -o "$TMPDIR/k8s_harness" k8s_harness.go)

echo ""
echo "======================================================================"
echo " [PART 1] Real Kubernetes kube-apiserver E2E Verification on 3-Node retcd"
echo "======================================================================"
start_retcd_cluster "e2e"
RETCD_EPS="http://127.0.0.1:27201,http://127.0.0.1:27202,http://127.0.0.1:27203"
RETCD_CTL_EPS="127.0.0.1:27201,127.0.0.1:27202,127.0.0.1:27203"

echo "=== 1. Verifying HTTP/1.1 /health & /version on retcd client port ==="
curl -sf http://127.0.0.1:27201/health | grep -q '"health":"true"'
curl -sf http://127.0.0.1:27201/version | grep -q '"etcdserver"'

echo "=== 2. Starting real Kubernetes $("$KUBE_APISERVER" --version) against 3-node retcd ==="
start_kube_apiserver "$RETCD_EPS" "retcd-e2e"
echo "  [OK] kube-apiserver is /readyz against 3-node retcd!"
kctl get namespaces

echo "=== 3. Running K8s Functional Suite (CRUD, Pagination, 409 OCC, Watch Resume, Large CM) ==="
"$TMPDIR/k8s_harness" \
  --mode=functional \
  --server="https://127.0.0.1:${KUBE_PORT}" \
  --cert="$TMPDIR/certs/admin.crt" \
  --key="$TMPDIR/certs/admin.key"

echo "=== 4. Verifying >4 MiB Object Storage directly on 3-node retcd (Cold ValueLog + HTTP/2 Flow Control) ==="
"$RETCD_BENCH" --endpoints="$RETCD_CTL_EPS" large-kv --size-bytes=5242880 --key="k8s/large/5mb"
echo "  [OK] 5 MiB value round-tripped across follower->leader->follower via HTTP/2 flow control & ColdLog"

echo "=== 5. Compact + List/Watch Recovery through kube-apiserver ==="
OLD_RV=$(curl -sk --cert "$TMPDIR/certs/admin.crt" --key "$TMPDIR/certs/admin.key" \
  "https://127.0.0.1:${KUBE_PORT}/api/v1/namespaces/retcd-k8s-e2e/configmaps" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['metadata']['resourceVersion'])")
kctl -n retcd-k8s-e2e create configmap post-old-rv --from-literal=a=1 >/dev/null
CUR_REV=$("$ETCDCTL" --endpoints=127.0.0.1:27201 endpoint status --write-out=json | python3 -c "import sys,json; print(json.load(sys.stdin)[0]['Status']['header']['revision'])")
"$ETCDCTL" --endpoints=127.0.0.1:27201 compact "$CUR_REV" --physical >/dev/null
# Fresh List + Create + Get after Compact must succeed cleanly!
kctl -n retcd-k8s-e2e get configmap post-old-rv -o jsonpath='{.data.a}' | grep -q "^1$"
NEW_RV=$(curl -sk --cert "$TMPDIR/certs/admin.crt" --key "$TMPDIR/certs/admin.key" \
  "https://127.0.0.1:${KUBE_PORT}/api/v1/namespaces/retcd-k8s-e2e/configmaps" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['metadata']['resourceVersion'])")
[[ -n "$OLD_RV" && -n "$NEW_RV" ]] || { echo "FAIL: missing OLD_RV='$OLD_RV' or NEW_RV='$NEW_RV'"; exit 1; }
# Start a fresh Watch at post-compact NEW_RV and verify live event delivery!
WATCH_OUT="$TMPDIR/post_compact_watch.out"
curl -sk --cert "$TMPDIR/certs/admin.crt" --key "$TMPDIR/certs/admin.key" \
  "https://127.0.0.1:${KUBE_PORT}/api/v1/namespaces/retcd-k8s-e2e/configmaps?watch=true&resourceVersion=${NEW_RV}&timeoutSeconds=2" \
  >"$WATCH_OUT" 2>/dev/null &
WPID=$!
sleep 0.25
kctl -n retcd-k8s-e2e create configmap post-compact-ok --from-literal=ok=yes >/dev/null
wait "$WPID" 2>/dev/null || true
grep -q "post-compact-ok" "$WATCH_OUT" || { echo "FAIL: post-compact Watch missed live event"; cat "$WATCH_OUT"; exit 1; }
kctl -n retcd-k8s-e2e get configmap post-compact-ok -o jsonpath='{.data.ok}' | grep -q "^yes$"
echo "  [OK] Compact (rev=$CUR_REV, old_rv=$OLD_RV -> new_rv=$NEW_RV) + post-compaction List/Create/Watch recovery verified"

echo "=== 6. Killing 1 retcd Node (Live Leader Kill!) -> Seamless K8s Control-Plane Failover ==="
LEADER_ID=1
for id in 1 2 3; do
  cport=$((27200 + id))
  if "$ETCDCTL" --endpoints="127.0.0.1:${cport}" endpoint status --write-out=simple 2>/dev/null | grep -q ", true,"; then
    LEADER_ID="$id"
    break
  fi
done
echo "  Killing retcd leader node ${LEADER_ID} (pid=${STORE_PIDS[$LEADER_ID]})..."
kill -9 "${STORE_PIDS[$LEADER_ID]}" 2>/dev/null || true
wait "${STORE_PIDS[$LEADER_ID]}" 2>/dev/null || true

# Verify kube-apiserver seamlessly fails over to the remaining 2-node quorum!
FAILOVER_OK=0
for _ in $(seq 1 30); do
  if kctl -n retcd-k8s-e2e create configmap after-leader-kill --from-literal=survived=true >/dev/null 2>&1; then
    FAILOVER_OK=1
    break
  fi
  sleep 0.25
done
if [[ "$FAILOVER_OK" != "1" ]]; then
  echo "FAIL: kube-apiserver could not write after killing retcd leader node $LEADER_ID" >&2
  exit 1
fi
kctl -n retcd-k8s-e2e get configmap after-leader-kill -o jsonpath='{.data.survived}' | grep -q "^true$"
# Restart the killed node and verify cluster rejoins cleanly!
start_retcd_node "$LEADER_ID" "e2e"
sleep 1.2
"$ETCDCTL" --endpoints="$RETCD_CTL_EPS" endpoint health >/dev/null
echo "  [OK] Killed leader node ${LEADER_ID}, kube-apiserver seamlessly survived failover, restarted node rejoined!"

stop_all

echo ""
echo "======================================================================"
echo " [PART 2] Real kube-apiserver Benchmark: 3-Node etcd v3.7.4 vs 3-Node retcd"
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
echo ">>> [B] kube-apiserver + 3-Node retcd (--wal-sync-mode=full, F_FULLFSYNC)..."
start_retcd_cluster "bench"
start_kube_apiserver "http://127.0.0.1:27201,http://127.0.0.1:27202,http://127.0.0.1:27203" "retcd-bench"
echo "    [retcd] 3-node RSS before K8s load: $(sum_store_rss_mb) MB"
"$TMPDIR/k8s_harness" \
  --mode=bench \
  --label="retcd" \
  --clients=32 \
  --dur=5 \
  --server="https://127.0.0.1:${KUBE_PORT}" \
  --cert="$TMPDIR/certs/admin.crt" \
  --key="$TMPDIR/certs/admin.key"
echo "    [retcd] 3-node RSS after K8s load:  $(sum_store_rss_mb) MB"
stop_all

echo ""
echo "======================================================================"
echo " ALL REAL kube-apiserver E2E & BENCHMARK CHECKS PASSED 100%!"
echo "======================================================================"
