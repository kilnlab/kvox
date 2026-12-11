#![allow(clippy::result_large_err)]
//! Zero-code-change CURP 1-RTT transparent etcd v3 gRPC accelerator proxy (`kvox proxy`).
//!
//! Exposes a 100% standard etcd v3 gRPC endpoint (plaintext or hot-reloadable rustls TLS/mTLS)
//! so unmodified `etcdctl`, Go `clientv3`, `benchmark`, or `kube-apiserver` can connect locally
//! and automatically achieve **1-RTT WAN linearizable writes** against a geo-distributed
//! `kvox` cluster:
//! - Automatically discovers cluster membership, leader ID, and Raft term via `Curp.FetchCluster`
//!   (refreshing periodically and immediately upon leadership/topology changes).
//! - Translates mutating `KV.Put`, `KV.DeleteRange`, and `KV.Txn` into parallel broadcast
//!   `Curp.Propose` (1-RTT Fast Path when conflict-free on Leader + Witness quorum; seamless
//!   `Curp.WaitSynced` Raft slow-path fallback on conflict, witness loss, or `prev_kv` / lease ops).
//! - Transparently routes `Range`, `Compact`, `Watch`, `Lease`, `Maintenance`, `Cluster`, and
//!   `Auth` RPCs with automatic failover across cluster nodes.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures::stream::{FuturesUnordered, StreamExt};
use kvox_mvcc::TxnCmd;
use kvox_proto::curppb;
use kvox_proto::curppb::curp_client::CurpClient;
use kvox_proto::etcdserverpb;
use kvox_proto::etcdserverpb::auth_client::AuthClient;
use kvox_proto::etcdserverpb::cluster_client::ClusterClient;
use kvox_proto::etcdserverpb::kv_client::KvClient;
use kvox_proto::etcdserverpb::lease_client::LeaseClient;
use kvox_proto::etcdserverpb::maintenance_client::MaintenanceClient;
use kvox_proto::etcdserverpb::watch_client::WatchClient;
use parking_lot::RwLock;
use prost::Message;
use rand::RngCore;
use rustc_hash::FxHashMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch as tokio_watch, Notify, Semaphore};
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Status};

use crate::config::{TlsConfig, DEFAULT_TLS_RELOAD_INTERVAL_SECS};
use crate::grpc::ETCD_COMPAT_VERSION;
use crate::h2grpc::{
    encode_conn_out, extract_grpc_payload_owned, extract_grpc_payload_slice, flush_write_buf,
    strip_data_padding, strip_header_padding_and_priority, write_frame_header, write_goaway,
    write_server_settings, write_settings_ack, write_unary_error, write_window_update, ConnOut,
    H2FlowState, CLIENT_PREFACE, CONN_WINDOW_INC, FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM,
    FRAME_CONTINUATION, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_PING, FRAME_PRIORITY,
    FRAME_RST_STREAM, FRAME_SETTINGS, FRAME_WINDOW_UPDATE, MAX_CONN_PENDING_OUT_BYTES,
    MAX_FORWARD_MSG_BYTES, WATCH_STREAM_MAX_INFLIGHT,
};
use crate::hpack::{HpackDecoder, RpcMethod, HTTP_503_JSON_HEADERS, HTTP_JSON_RESP_HEADERS};
use crate::tls::{
    build_tonic_client_tls, install_crypto_provider, spawn_tls_hot_reloader, ReloadableTlsAcceptor,
};

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen_addr: SocketAddr,
    pub endpoints: Vec<String>,
    pub client_tls: TlsConfig,
    pub backend_tls: TlsConfig,
    pub metrics_addr: Option<SocketAddr>,
    pub topology_refresh_ms: u64,
    pub tls_reload_interval_secs: u64,
    /// Optional per-member simulated one-way WAN latency (ms) for reproducible A/B WAN benchmarks.
    pub wan_one_way_ms: Vec<u64>,
    /// When `true`, bypasses CURP 1-RTT and forwards writes via standard etcd v3 2-RTT Raft
    /// (for apples-to-apples WAN latency comparisons using unmodified Go `benchmark`/`etcdctl`).
    pub disable_curp: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 23790)),
            endpoints: Vec::new(),
            client_tls: TlsConfig::default(),
            backend_tls: TlsConfig::default(),
            metrics_addr: None,
            topology_refresh_ms: 2_000,
            tls_reload_interval_secs: DEFAULT_TLS_RELOAD_INTERVAL_SECS,
            wan_one_way_ms: Vec::new(),
            disable_curp: false,
        }
    }
}

#[derive(Debug, Default)]
pub struct ProxyMetrics {
    pub curp_fast_path_total: AtomicU64,
    pub curp_slow_path_total: AtomicU64,
    pub direct_write_total: AtomicU64,
    pub forwarded_unary_total: AtomicU64,
    pub forwarded_stream_total: AtomicU64,
    pub topology_refreshes_total: AtomicU64,
    pub failover_retries_total: AtomicU64,
}

impl ProxyMetrics {
    pub fn render_prometheus(&self, leader_id: u64, member_count: usize) -> String {
        format!(
            "# TYPE kvox_proxy_curp_fast_path_total counter\n\
             kvox_proxy_curp_fast_path_total {}\n\
             # TYPE kvox_proxy_curp_slow_path_total counter\n\
             kvox_proxy_curp_slow_path_total {}\n\
             # TYPE kvox_proxy_direct_write_total counter\n\
             kvox_proxy_direct_write_total {}\n\
             # TYPE kvox_proxy_forwarded_unary_total counter\n\
             kvox_proxy_forwarded_unary_total {}\n\
             # TYPE kvox_proxy_forwarded_stream_total counter\n\
             kvox_proxy_forwarded_stream_total {}\n\
             # TYPE kvox_proxy_topology_refreshes_total counter\n\
             kvox_proxy_topology_refreshes_total {}\n\
             # TYPE kvox_proxy_failover_retries_total counter\n\
             kvox_proxy_failover_retries_total {}\n\
             # TYPE kvox_proxy_leader_id gauge\n\
             kvox_proxy_leader_id {}\n\
             # TYPE kvox_proxy_members_count gauge\n\
             kvox_proxy_members_count {}\n",
            self.curp_fast_path_total.load(Ordering::Relaxed),
            self.curp_slow_path_total.load(Ordering::Relaxed),
            self.direct_write_total.load(Ordering::Relaxed),
            self.forwarded_unary_total.load(Ordering::Relaxed),
            self.forwarded_stream_total.load(Ordering::Relaxed),
            self.topology_refreshes_total.load(Ordering::Relaxed),
            self.failover_retries_total.load(Ordering::Relaxed),
            leader_id,
            member_count,
        )
    }
}

#[derive(Clone)]
struct BackendMember {
    id: u64,
    endpoint: String,
    channel: Channel,
    one_way_ms: u64,
}

#[derive(Default)]
struct ClusterTopology {
    term: u64,
    leader_id: u64,
    members: Vec<BackendMember>,
}

pub struct ProxyEngine {
    client_id: u64,
    seq: AtomicU64,
    seed_endpoints: Vec<String>,
    backend_tls: TlsConfig,
    wan_one_way_ms: Vec<u64>,
    disable_curp: bool,
    topo: RwLock<Arc<ClusterTopology>>,
    refresh_notify: Notify,
    pub metrics: Arc<ProxyMetrics>,
    rr: AtomicUsize,
}

impl ProxyEngine {
    pub async fn connect(cfg: &ProxyConfig) -> Result<Arc<Self>, String> {
        if cfg.endpoints.is_empty() {
            return Err("kvox proxy requires at least one --endpoints address".into());
        }
        install_crypto_provider();
        let mut seed_endpoints = Vec::with_capacity(cfg.endpoints.len());
        let use_tls = cfg.backend_tls.is_configured();
        for raw in &cfg.endpoints {
            let trimmed = raw.trim().trim_end_matches('/');
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                seed_endpoints.push(trimmed.to_string());
            } else if use_tls {
                seed_endpoints.push(format!("https://{trimmed}"));
            } else {
                seed_endpoints.push(format!("http://{trimmed}"));
            }
        }

        let client_id = rand::thread_rng().next_u64().max(1);
        let engine = Arc::new(Self {
            client_id,
            seq: AtomicU64::new(1),
            seed_endpoints,
            backend_tls: cfg.backend_tls.clone(),
            wan_one_way_ms: cfg.wan_one_way_ms.clone(),
            disable_curp: cfg.disable_curp,
            topo: RwLock::new(Arc::new(ClusterTopology::default())),
            refresh_notify: Notify::new(),
            metrics: Arc::new(ProxyMetrics::default()),
            rr: AtomicUsize::new(0),
        });

        engine.refresh_topology().await?;
        Ok(engine)
    }

    fn one_way_for_idx(&self, idx: usize) -> u64 {
        if self.wan_one_way_ms.is_empty() {
            0
        } else if self.wan_one_way_ms.len() == 1 {
            self.wan_one_way_ms[0]
        } else {
            self.wan_one_way_ms.get(idx).copied().unwrap_or(0)
        }
    }

    async fn connect_channel(&self, uri: &str) -> Result<Channel, String> {
        let domain = extract_host(uri);
        let mut ep = Endpoint::from_shared(uri.to_string())
            .map_err(|e| format!("invalid backend URI '{uri}': {e}"))?
            .tcp_nodelay(true)
            .connect_timeout(Duration::from_secs(3))
            .initial_connection_window_size(16 * 1024 * 1024)
            .initial_stream_window_size(4 * 1024 * 1024);
        if uri.starts_with("https://") || self.backend_tls.is_configured() {
            if let Some(tls) = build_tonic_client_tls(&self.backend_tls, &domain)? {
                ep = ep
                    .tls_config(tls)
                    .map_err(|e| format!("backend TLS error for '{uri}': {e}"))?;
            }
        }
        ep.connect()
            .await
            .map_err(|e| format!("connect backend '{uri}' failed: {e}"))
    }

    fn normalize_backend_url(&self, raw: &str) -> String {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed.to_string()
        } else if self.backend_tls.is_configured()
            || self
                .seed_endpoints
                .first()
                .is_some_and(|s| s.starts_with("https://"))
        {
            format!("https://{trimmed}")
        } else {
            format!("http://{trimmed}")
        }
    }

    /// Discovers current cluster members, leader, and term via `Curp.FetchCluster`.
    pub async fn refresh_topology(&self) -> Result<(), String> {
        let existing_channels: FxHashMap<String, Channel> = {
            let cur = self.topo.read();
            cur.members
                .iter()
                .map(|m| (m.endpoint.clone(), m.channel.clone()))
                .collect()
        };

        let mut probe_urls: Vec<String> = existing_channels.keys().cloned().collect();
        for s in &self.seed_endpoints {
            if !probe_urls.contains(s) {
                probe_urls.push(s.clone());
            }
        }

        let mut fetched: Option<curppb::FetchClusterResponse> = None;
        let mut last_err = String::new();
        for url in &probe_urls {
            let ch = match existing_channels.get(url) {
                Some(c) => c.clone(),
                None => match self.connect_channel(url).await {
                    Ok(c) => c,
                    Err(e) => {
                        last_err = e;
                        continue;
                    }
                },
            };
            let mut client = CurpClient::new(ch);
            match tokio::time::timeout(
                Duration::from_secs(2),
                client.fetch_cluster(curppb::FetchClusterRequest {}),
            )
            .await
            {
                Ok(Ok(resp)) => {
                    let body = resp.into_inner();
                    if !body.members.is_empty() {
                        fetched = Some(body);
                        break;
                    }
                }
                Ok(Err(e)) => last_err = format!("FetchCluster on '{url}': {e}"),
                Err(_) => last_err = format!("FetchCluster timeout on '{url}'"),
            }
        }

        let Some(cluster) = fetched else {
            return Err(format!(
                "unable to discover kvox cluster topology: {last_err}"
            ));
        };

        let mut sorted_members = cluster.members;
        sorted_members.sort_by_key(|m| m.id);

        let mut new_members = Vec::with_capacity(sorted_members.len());
        for (idx, m) in sorted_members.into_iter().enumerate() {
            if m.client_addr.is_empty() {
                continue;
            }
            let url = self.normalize_backend_url(&m.client_addr);
            let ch = if let Some(c) = existing_channels.get(&url) {
                c.clone()
            } else {
                match self.connect_channel(&url).await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::debug!(member_id = m.id, url = %url, error = %e, "skipping unreachable cluster member");
                        continue;
                    }
                }
            };
            new_members.push(BackendMember {
                id: m.id,
                endpoint: url,
                channel: ch,
                one_way_ms: self.one_way_for_idx(idx),
            });
        }

        if new_members.is_empty() {
            return Err("FetchCluster returned no reachable members".into());
        }

        let new_topo = Arc::new(ClusterTopology {
            term: cluster.term,
            leader_id: cluster.leader_id,
            members: new_members,
        });
        *self.topo.write() = new_topo;
        self.metrics
            .topology_refreshes_total
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn spawn_topology_refresher(
        self: &Arc<Self>,
        interval_ms: u64,
        mut shutdown: tokio_watch::Receiver<bool>,
    ) {
        let engine = Arc::clone(self);
        let period = Duration::from_millis(interval_ms.max(200));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = engine.refresh_notify.notified() => {
                        let _ = engine.refresh_topology().await;
                    }
                    _ = ticker.tick() => {
                        let _ = engine.refresh_topology().await;
                    }
                }
            }
        });
    }

    fn snapshot_topo(&self) -> Arc<ClusterTopology> {
        Arc::clone(&self.topo.read())
    }

    pub fn leader_id(&self) -> u64 {
        self.topo.read().leader_id
    }

    pub fn member_count(&self) -> usize {
        self.topo.read().members.len()
    }

    fn pick_leader(&self) -> Result<BackendMember, Status> {
        let topo = self.snapshot_topo();
        if topo.members.is_empty() {
            return Err(Status::unavailable("etcdserver: no leader"));
        }
        if let Some(m) = topo.members.iter().find(|m| m.id == topo.leader_id) {
            return Ok(m.clone());
        }
        let idx = self.rr.fetch_add(1, Ordering::Relaxed) % topo.members.len();
        Ok(topo.members[idx].clone())
    }

    fn pick_nearest_or_rr(&self) -> Result<BackendMember, Status> {
        let topo = self.snapshot_topo();
        if topo.members.is_empty() {
            return Err(Status::unavailable("etcdserver: no leader"));
        }
        if let Some(min_delay) = topo.members.iter().map(|m| m.one_way_ms).min() {
            let nearest: Vec<&BackendMember> = topo
                .members
                .iter()
                .filter(|m| m.one_way_ms == min_delay)
                .collect();
            if !nearest.is_empty() {
                let idx = self.rr.fetch_add(1, Ordering::Relaxed) % nearest.len();
                return Ok(nearest[idx].clone());
            }
        }
        let idx = self.rr.fetch_add(1, Ordering::Relaxed) % topo.members.len();
        Ok(topo.members[idx].clone())
    }

    /// Executes a mutating command (`Put`, `DeleteRange`, `Txn`) through CURP 1-RTT Fast Path
    /// with seamless `WaitSynced` fallback and automatic failover on leader crashes.
    async fn execute_curp_cmd(
        &self,
        cmd: curppb::curp_propose_request::Cmd,
        auth_token: Option<&str>,
    ) -> Result<curppb::curp_propose_response::Result, Status> {
        let seq_num = self.seq.fetch_add(1, Ordering::Relaxed);
        let req_template = curppb::CurpProposeRequest {
            client_id: self.client_id,
            seq_num,
            cmd: Some(cmd),
        };

        for attempt in 0..3u8 {
            if attempt > 0 {
                self.metrics
                    .failover_retries_total
                    .fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(120 * u64::from(attempt))).await;
                let _ = self.refresh_topology().await;
            }

            let topo = self.snapshot_topo();
            let n = topo.members.len();
            if n == 0 {
                continue;
            }
            let f = (n.saturating_sub(1)) / 2;
            let fast_quorum = f + (f / 2) + 1;

            let mut futs = FuturesUnordered::new();
            for (idx, m) in topo.members.iter().enumerate() {
                let mut client = CurpClient::new(m.channel.clone())
                    .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                    .max_encoding_message_size(MAX_FORWARD_MSG_BYTES);
                let r = req_template.clone();
                let tok = auth_token.map(ToOwned::to_owned);
                let one_way = m.one_way_ms;
                futs.push(async move {
                    if one_way > 0 {
                        tokio::time::sleep(Duration::from_millis(one_way)).await;
                    }
                    let res = client.propose(with_token(r, tok.as_deref())).await;
                    if one_way > 0 {
                        tokio::time::sleep(Duration::from_millis(one_way)).await;
                    }
                    (idx, res)
                });
            }

            let mut leader_idx: Option<usize> = None;
            let mut leader_term: Option<u64> = None;
            let mut leader_fast_ok = false;
            let mut leader_result: Option<curppb::curp_propose_response::Result> = None;
            let mut witness_ok_terms: Vec<u64> = Vec::with_capacity(n);
            let mut saw_conflict = false;
            let mut observed_leader_id = 0u64;
            let mut fatal_err: Option<Status> = None;

            while let Some((idx, res)) = futs.next().await {
                match res {
                    Err(st) => {
                        if is_fatal_app_error(&st) {
                            fatal_err = Some(st);
                        }
                        continue;
                    }
                    Ok(resp) => {
                        let body = resp.into_inner();
                        if body.leader_id != 0 {
                            observed_leader_id = body.leader_id;
                        }
                        if body.term > topo.term
                            || (body.leader_id != 0 && body.leader_id != topo.leader_id)
                        {
                            self.refresh_notify.notify_one();
                        }
                        if body.conflict {
                            saw_conflict = true;
                        }
                        if body.is_leader {
                            leader_idx = Some(idx);
                            leader_term = Some(body.term);
                            leader_fast_ok = body.fast_ok && !body.conflict;
                            leader_result = body.result;
                        } else if body.fast_ok && !body.conflict {
                            witness_ok_terms.push(body.term);
                        }

                        if leader_fast_ok && !saw_conflict {
                            if let (Some(lt), Some(ref _res)) = (leader_term, &leader_result) {
                                let matching_witnesses =
                                    witness_ok_terms.iter().filter(|&&t| t == lt).count();
                                if 1 + matching_witnesses >= fast_quorum {
                                    self.metrics
                                        .curp_fast_path_total
                                        .fetch_add(1, Ordering::Relaxed);
                                    if let Some(fast_res) = leader_result {
                                        return Ok(fast_res);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if let Some(st) = fatal_err {
                return Err(st);
            }

            // Slow-path fallback: wait for Raft `after_sync` commit on the leader!
            let target_member = if let Some(li) = leader_idx {
                Some(topo.members[li].clone())
            } else if observed_leader_id != 0 {
                topo.members
                    .iter()
                    .find(|m| m.id == observed_leader_id)
                    .cloned()
            } else {
                None
            };

            let Some(leader) = target_member else {
                // Leader did not respond (likely crashed / election in progress); refresh and retry!
                continue;
            };

            self.metrics
                .curp_slow_path_total
                .fetch_add(1, Ordering::Relaxed);
            if leader.one_way_ms > 0 {
                tokio::time::sleep(Duration::from_millis(leader.one_way_ms)).await;
            }
            let mut client = CurpClient::new(leader.channel.clone())
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES);
            let synced_res = client
                .wait_synced(with_token(
                    curppb::CurpWaitSyncedRequest {
                        client_id: self.client_id,
                        seq_num,
                    },
                    auth_token,
                ))
                .await;
            if leader.one_way_ms > 0 {
                tokio::time::sleep(Duration::from_millis(leader.one_way_ms)).await;
            }

            match synced_res {
                Ok(resp) => {
                    let body = resp.into_inner();
                    if body.committed {
                        if let Some(r) = body.result {
                            return Ok(map_wait_synced_result(r));
                        }
                        if let Some(r) = leader_result {
                            return Ok(r);
                        }
                    }
                    return Err(Status::unavailable(if body.error.is_empty() {
                        "curp command not committed".to_string()
                    } else {
                        body.error
                    }));
                }
                Err(st) if is_retryable_failover(&st) => {
                    continue;
                }
                Err(st) => return Err(st),
            }
        }

        Err(Status::unavailable("etcdserver: no leader"))
    }

    async fn call_with_failover<T, F, Fut>(&self, nearest: bool, mut f: F) -> Result<T, Status>
    where
        F: FnMut(BackendMember) -> Fut,
        Fut: std::future::Future<Output = Result<T, Status>>,
    {
        for attempt in 0..3u8 {
            if attempt > 0 {
                self.metrics
                    .failover_retries_total
                    .fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(120 * u64::from(attempt))).await;
                let _ = self.refresh_topology().await;
            }
            let member = if nearest {
                self.pick_nearest_or_rr()?
            } else {
                self.pick_leader()?
            };
            let one_way = member.one_way_ms;
            if one_way > 0 {
                tokio::time::sleep(Duration::from_millis(one_way)).await;
            }
            let res = f(member).await;
            if one_way > 0 {
                tokio::time::sleep(Duration::from_millis(one_way)).await;
            }
            match res {
                Ok(v) => return Ok(v),
                Err(st) if is_retryable_failover(&st) && attempt < 2 => continue,
                Err(st) => return Err(st),
            }
        }
        Err(Status::unavailable("etcdserver: no leader"))
    }

    async fn handle_unary(
        &self,
        method: RpcMethod,
        auth_token: Option<&str>,
        body: Bytes,
    ) -> Result<Bytes, Status> {
        match method {
            RpcMethod::KvPut => {
                let req = etcdserverpb::PutRequest::decode(body)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
                if self.disable_curp {
                    self.metrics
                        .direct_write_total
                        .fetch_add(1, Ordering::Relaxed);
                    let resp = self
                        .call_with_failover(false, |m| {
                            let r = req.clone();
                            let tok = auth_token.map(ToOwned::to_owned);
                            async move {
                                let mut c = KvClient::new(m.channel)
                                    .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                                    .max_encoding_message_size(MAX_FORWARD_MSG_BYTES);
                                c.put(with_token(r, tok.as_deref()))
                                    .await
                                    .map(|x| x.into_inner())
                            }
                        })
                        .await?;
                    return encode_proto(&resp);
                }
                match self
                    .execute_curp_cmd(curppb::curp_propose_request::Cmd::Put(req), auth_token)
                    .await?
                {
                    curppb::curp_propose_response::Result::Put(pr) => encode_proto(&pr),
                    _ => Err(Status::internal("unexpected CURP response for Put")),
                }
            }
            RpcMethod::KvDeleteRange => {
                let req = etcdserverpb::DeleteRangeRequest::decode(body)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
                if self.disable_curp {
                    self.metrics
                        .direct_write_total
                        .fetch_add(1, Ordering::Relaxed);
                    let resp = self
                        .call_with_failover(false, |m| {
                            let r = req.clone();
                            let tok = auth_token.map(ToOwned::to_owned);
                            async move {
                                let mut c = KvClient::new(m.channel)
                                    .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                                    .max_encoding_message_size(MAX_FORWARD_MSG_BYTES);
                                c.delete_range(with_token(r, tok.as_deref()))
                                    .await
                                    .map(|x| x.into_inner())
                            }
                        })
                        .await?;
                    return encode_proto(&resp);
                }
                match self
                    .execute_curp_cmd(
                        curppb::curp_propose_request::Cmd::DeleteRange(req),
                        auth_token,
                    )
                    .await?
                {
                    curppb::curp_propose_response::Result::DeleteRange(dr) => encode_proto(&dr),
                    _ => Err(Status::internal("unexpected CURP response for DeleteRange")),
                }
            }
            RpcMethod::KvTxn => {
                let req = etcdserverpb::TxnRequest::decode(body)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
                let is_readonly = TxnCmd::from_proto(req.clone()).is_readonly();
                if self.disable_curp || is_readonly {
                    self.metrics
                        .forwarded_unary_total
                        .fetch_add(1, Ordering::Relaxed);
                    let resp = self
                        .call_with_failover(false, |m| {
                            let r = req.clone();
                            let tok = auth_token.map(ToOwned::to_owned);
                            async move {
                                let mut c = KvClient::new(m.channel)
                                    .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                                    .max_encoding_message_size(MAX_FORWARD_MSG_BYTES);
                                c.txn(with_token(r, tok.as_deref()))
                                    .await
                                    .map(|x| x.into_inner())
                            }
                        })
                        .await?;
                    return encode_proto(&resp);
                }
                match self
                    .execute_curp_cmd(curppb::curp_propose_request::Cmd::Txn(req), auth_token)
                    .await?
                {
                    curppb::curp_propose_response::Result::Txn(tr) => encode_proto(&tr),
                    _ => Err(Status::internal("unexpected CURP response for Txn")),
                }
            }
            RpcMethod::KvRange => {
                self.metrics
                    .forwarded_unary_total
                    .fetch_add(1, Ordering::Relaxed);
                let req = etcdserverpb::RangeRequest::decode(body)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
                let nearest = req.serializable;
                let resp = self
                    .call_with_failover(nearest, |m| {
                        let r = req.clone();
                        let tok = auth_token.map(ToOwned::to_owned);
                        async move {
                            let mut c = KvClient::new(m.channel)
                                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES);
                            c.range(with_token(r, tok.as_deref()))
                                .await
                                .map(|x| x.into_inner())
                        }
                    })
                    .await?;
                encode_proto(&resp)
            }
            RpcMethod::KvCompact => {
                self.metrics
                    .forwarded_unary_total
                    .fetch_add(1, Ordering::Relaxed);
                let req = etcdserverpb::CompactionRequest::decode(body)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
                let resp = self
                    .call_with_failover(false, |m| {
                        let r = req;
                        let tok = auth_token.map(ToOwned::to_owned);
                        async move {
                            let mut c = KvClient::new(m.channel);
                            c.compact(with_token(r, tok.as_deref()))
                                .await
                                .map(|x| x.into_inner())
                        }
                    })
                    .await?;
                encode_proto(&resp)
            }
            RpcMethod::LeaseGrant => {
                self.forward_unary_msg::<etcdserverpb::LeaseGrantRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { LeaseClient::new(ch).lease_grant(r).await },
                )
                .await
            }
            RpcMethod::LeaseRevoke => {
                self.forward_unary_msg::<etcdserverpb::LeaseRevokeRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { LeaseClient::new(ch).lease_revoke(r).await },
                )
                .await
            }
            RpcMethod::LeaseTimeToLive => {
                self.forward_unary_msg::<etcdserverpb::LeaseTimeToLiveRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { LeaseClient::new(ch).lease_time_to_live(r).await },
                )
                .await
            }
            RpcMethod::LeaseLeases => {
                self.forward_unary_msg::<etcdserverpb::LeaseLeasesRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { LeaseClient::new(ch).lease_leases(r).await },
                )
                .await
            }
            RpcMethod::MaintenanceStatus => {
                self.forward_unary_msg::<etcdserverpb::StatusRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { MaintenanceClient::new(ch).status(r).await },
                )
                .await
            }
            RpcMethod::MaintenanceAlarm => {
                self.forward_unary_msg::<etcdserverpb::AlarmRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { MaintenanceClient::new(ch).alarm(r).await },
                )
                .await
            }
            RpcMethod::MaintenanceDefragment => {
                self.forward_unary_msg::<etcdserverpb::DefragmentRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { MaintenanceClient::new(ch).defragment(r).await },
                )
                .await
            }
            RpcMethod::MaintenanceHash => {
                self.forward_unary_msg::<etcdserverpb::HashRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { MaintenanceClient::new(ch).hash(r).await },
                )
                .await
            }
            RpcMethod::MaintenanceHashKv => {
                self.forward_unary_msg::<etcdserverpb::HashKvRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { MaintenanceClient::new(ch).hash_kv(r).await },
                )
                .await
            }
            RpcMethod::MaintenanceMoveLeader => {
                self.forward_unary_msg::<etcdserverpb::MoveLeaderRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { MaintenanceClient::new(ch).move_leader(r).await },
                )
                .await
            }
            RpcMethod::ClusterMemberList => {
                self.forward_unary_msg::<etcdserverpb::MemberListRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { ClusterClient::new(ch).member_list(r).await },
                )
                .await
            }
            RpcMethod::ClusterMemberAdd => {
                self.forward_unary_msg::<etcdserverpb::MemberAddRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { ClusterClient::new(ch).member_add(r).await },
                )
                .await
            }
            RpcMethod::ClusterMemberRemove => {
                self.forward_unary_msg::<etcdserverpb::MemberRemoveRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { ClusterClient::new(ch).member_remove(r).await },
                )
                .await
            }
            RpcMethod::ClusterMemberUpdate => {
                self.forward_unary_msg::<etcdserverpb::MemberUpdateRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { ClusterClient::new(ch).member_update(r).await },
                )
                .await
            }
            RpcMethod::ClusterMemberPromote => {
                self.forward_unary_msg::<etcdserverpb::MemberPromoteRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { ClusterClient::new(ch).member_promote(r).await },
                )
                .await
            }
            RpcMethod::AuthEnable => {
                self.forward_unary_msg::<etcdserverpb::AuthEnableRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).auth_enable(r).await },
                )
                .await
            }
            RpcMethod::AuthDisable => {
                self.forward_unary_msg::<etcdserverpb::AuthDisableRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).auth_disable(r).await },
                )
                .await
            }
            RpcMethod::AuthStatus => {
                self.forward_unary_msg::<etcdserverpb::AuthStatusRequest, _, _, _>(
                    body,
                    auth_token,
                    true,
                    |ch, r| async move { AuthClient::new(ch).auth_status(r).await },
                )
                .await
            }
            RpcMethod::AuthAuthenticate => {
                self.forward_unary_msg::<etcdserverpb::AuthenticateRequest, _, _, _>(
                    body,
                    auth_token,
                    true,
                    |ch, r| async move { AuthClient::new(ch).authenticate(r).await },
                )
                .await
            }
            RpcMethod::AuthUserAdd => {
                self.forward_unary_msg::<etcdserverpb::AuthUserAddRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).user_add(r).await },
                )
                .await
            }
            RpcMethod::AuthUserGet => {
                self.forward_unary_msg::<etcdserverpb::AuthUserGetRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).user_get(r).await },
                )
                .await
            }
            RpcMethod::AuthUserList => {
                self.forward_unary_msg::<etcdserverpb::AuthUserListRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).user_list(r).await },
                )
                .await
            }
            RpcMethod::AuthUserDelete => {
                self.forward_unary_msg::<etcdserverpb::AuthUserDeleteRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).user_delete(r).await },
                )
                .await
            }
            RpcMethod::AuthUserChangePassword => {
                self.forward_unary_msg::<etcdserverpb::AuthUserChangePasswordRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).user_change_password(r).await },
                )
                .await
            }
            RpcMethod::AuthUserGrantRole => {
                self.forward_unary_msg::<etcdserverpb::AuthUserGrantRoleRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).user_grant_role(r).await },
                )
                .await
            }
            RpcMethod::AuthUserRevokeRole => {
                self.forward_unary_msg::<etcdserverpb::AuthUserRevokeRoleRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).user_revoke_role(r).await },
                )
                .await
            }
            RpcMethod::AuthRoleAdd => {
                self.forward_unary_msg::<etcdserverpb::AuthRoleAddRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).role_add(r).await },
                )
                .await
            }
            RpcMethod::AuthRoleGet => {
                self.forward_unary_msg::<etcdserverpb::AuthRoleGetRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).role_get(r).await },
                )
                .await
            }
            RpcMethod::AuthRoleList => {
                self.forward_unary_msg::<etcdserverpb::AuthRoleListRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).role_list(r).await },
                )
                .await
            }
            RpcMethod::AuthRoleDelete => {
                self.forward_unary_msg::<etcdserverpb::AuthRoleDeleteRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).role_delete(r).await },
                )
                .await
            }
            RpcMethod::AuthRoleGrantPermission => {
                self.forward_unary_msg::<etcdserverpb::AuthRoleGrantPermissionRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).role_grant_permission(r).await },
                )
                .await
            }
            RpcMethod::AuthRoleRevokePermission => {
                self.forward_unary_msg::<etcdserverpb::AuthRoleRevokePermissionRequest, _, _, _>(
                    body,
                    auth_token,
                    false,
                    |ch, r| async move { AuthClient::new(ch).role_revoke_permission(r).await },
                )
                .await
            }
            RpcMethod::CurpFetchCluster => {
                self.forward_unary_msg::<curppb::FetchClusterRequest, _, _, _>(
                    body,
                    auth_token,
                    true,
                    |ch, r| async move { CurpClient::new(ch).fetch_cluster(r).await },
                )
                .await
            }
            _ => Err(Status::unimplemented("unimplemented RPC in kvox proxy")),
        }
    }

    async fn forward_unary_msg<Req, Resp, F, Fut>(
        &self,
        body: Bytes,
        auth_token: Option<&str>,
        nearest: bool,
        mut call: F,
    ) -> Result<Bytes, Status>
    where
        Req: Message + Default + Clone,
        Resp: Message,
        F: FnMut(Channel, Request<Req>) -> Fut,
        Fut: std::future::Future<Output = Result<tonic::Response<Resp>, Status>>,
    {
        self.metrics
            .forwarded_unary_total
            .fetch_add(1, Ordering::Relaxed);
        let req = Req::decode(body).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let resp = self
            .call_with_failover(nearest, |m| {
                let r = with_token(req.clone(), auth_token);
                call(m.channel, r)
            })
            .await?
            .into_inner();
        encode_proto(&resp)
    }
}

fn map_wait_synced_result(
    r: curppb::curp_wait_synced_response::Result,
) -> curppb::curp_propose_response::Result {
    match r {
        curppb::curp_wait_synced_response::Result::Put(p) => {
            curppb::curp_propose_response::Result::Put(p)
        }
        curppb::curp_wait_synced_response::Result::DeleteRange(d) => {
            curppb::curp_propose_response::Result::DeleteRange(d)
        }
        curppb::curp_wait_synced_response::Result::Txn(t) => {
            curppb::curp_propose_response::Result::Txn(t)
        }
    }
}

fn is_fatal_app_error(st: &Status) -> bool {
    matches!(
        st.code(),
        Code::InvalidArgument
            | Code::PermissionDenied
            | Code::Unauthenticated
            | Code::ResourceExhausted
            | Code::OutOfRange
            | Code::FailedPrecondition
    )
}

fn is_retryable_failover(st: &Status) -> bool {
    matches!(
        st.code(),
        Code::Unavailable | Code::Unknown | Code::DeadlineExceeded
    ) || st.message().contains("no leader")
        || st.message().contains("leader changed")
}

fn with_token<T>(msg: T, token: Option<&str>) -> Request<T> {
    let mut req = Request::new(msg);
    if let Some(tok) = token {
        if let Ok(val) = MetadataValue::try_from(tok) {
            req.metadata_mut().insert("token", val);
        }
    }
    req
}

fn encode_proto<M: Message>(msg: &M) -> Result<Bytes, Status> {
    let mut out = BytesMut::with_capacity(msg.encoded_len());
    msg.encode(&mut out)
        .map_err(|e| Status::internal(e.to_string()))?;
    Ok(out.freeze())
}

fn extract_host(uri: &str) -> String {
    let stripped = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .unwrap_or(uri);
    let host_port = stripped.split('/').next().unwrap_or(stripped);
    if let Some(bracket_end) = host_port.find(']') {
        host_port[1..bracket_end].to_string()
    } else {
        host_port
            .split(':')
            .next()
            .unwrap_or("localhost")
            .to_string()
    }
}

struct ProxyStream {
    method: RpcMethod,
    auth_token: Option<Arc<str>>,
    header_buf: Vec<u8>,
    data_buf: BytesMut,
    stream_in_tx: Option<mpsc::Sender<Bytes>>,
    recv_unacked: u32,
}

/// Runs the `kvox proxy` HTTP/2 gRPC & HTTP/1.1 health/metrics server until `shutdown` fires.
pub async fn run_proxy(
    cfg: ProxyConfig,
    shutdown: tokio_watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    install_crypto_provider();
    let tls_acceptor = ReloadableTlsAcceptor::new(
        "proxy-inbound",
        cfg.client_tls.clone(),
        &[b"h2", b"http/1.1"],
    )
    .map_err(|e| format!("invalid proxy TLS config: {e}"))?;

    spawn_tls_hot_reloader(
        tls_acceptor.clone(),
        None,
        None,
        Duration::from_secs(cfg.tls_reload_interval_secs),
        None,
        None,
        shutdown.clone(),
    );

    let engine = ProxyEngine::connect(&cfg).await?;
    engine.spawn_topology_refresher(cfg.topology_refresh_ms, shutdown.clone());

    if let Some(maddr) = cfg.metrics_addr {
        let eng = Arc::clone(&engine);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            serve_proxy_metrics_http(maddr, eng, sd).await;
        });
    }

    let listener = TcpListener::bind(cfg.listen_addr).await?;
    tracing::info!(
        listen_addr = %cfg.listen_addr,
        members = engine.member_count(),
        leader_id = engine.leader_id(),
        curp_enabled = !cfg.disable_curp,
        inbound_tls = tls_acceptor.is_some(),
        backend_tls = cfg.backend_tls.is_configured(),
        "kvox CURP 1-RTT transparent proxy listening"
    );

    let mut sd = shutdown;
    loop {
        tokio::select! {
            _ = sd.changed() => {
                if *sd.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, remote) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "proxy TCP accept error");
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let eng = Arc::clone(&engine);
                let conn_sd = sd.clone();
                let acc = tls_acceptor.as_ref().map(|r| r.current());
                tokio::spawn(async move {
                    if let Some(acceptor) = acc {
                        match acceptor.accept(stream).await {
                            Ok(tls_stream) => {
                                if let Err(e) = handle_proxy_connection(tls_stream, eng, conn_sd).await {
                                    tracing::debug!(%remote, error = %e, "proxy TLS connection ended");
                                }
                            }
                            Err(e) => {
                                tracing::debug!(%remote, error = %e, "proxy TLS handshake failed");
                            }
                        }
                    } else if let Err(e) = handle_proxy_connection(stream, eng, conn_sd).await {
                        tracing::debug!(%remote, error = %e, "proxy connection ended");
                    }
                });
            }
        }
    }
    Ok(())
}

async fn serve_proxy_metrics_http(
    addr: SocketAddr,
    engine: Arc<ProxyEngine>,
    mut shutdown: tokio_watch::Receiver<bool>,
) {
    let Ok(listener) = TcpListener::bind(addr).await else {
        tracing::warn!(%addr, "failed to bind proxy metrics HTTP listener");
        return;
    };
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((mut stream, _)) = accepted else { continue };
                let eng = Arc::clone(&engine);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = match stream.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (status, ct, body) = if req.starts_with("GET /health") {
                        if eng.leader_id() != 0 {
                            ("200 OK", "application/json", "{\"health\":\"true\"}\n".to_string())
                        } else {
                            ("503 Service Unavailable", "application/json", "{\"health\":\"false\"}\n".to_string())
                        }
                    } else if req.starts_with("GET /metrics") {
                        (
                            "200 OK",
                            "text/plain; version=0.0.4",
                            eng.metrics.render_prometheus(eng.leader_id(), eng.member_count()),
                        )
                    } else {
                        ("404 Not Found", "text/plain", "not found\n".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        }
    }
}

async fn handle_proxy_http1<S: AsyncRead + AsyncWrite + Unpin>(
    mut tcp: S,
    first4: [u8; 4],
    engine: &ProxyEngine,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    buf.extend_from_slice(&first4);
    let mut tmp = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_millis(500), tcp.read(&mut tmp))
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(0);
    buf.extend_from_slice(&tmp[..n]);
    let req = String::from_utf8_lossy(&buf);
    let path = req
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let path_clean = path.split('?').next().unwrap_or(path);
    let (status, ct, body) = match path_clean {
        "/health" => {
            if engine.leader_id() != 0 {
                ("200 OK", "application/json", "{\"health\":\"true\",\"reason\":\"\"}\n".to_string())
            } else {
                ("503 Service Unavailable", "application/json", "{\"health\":\"false\",\"reason\":\"no leader\"}\n".to_string())
            }
        }
        "/livez" | "/readyz" => ("200 OK", "text/plain", "ok\n".to_string()),
        "/version" => (
            "200 OK",
            "application/json",
            format!("{{\"etcdserver\":\"{ETCD_COMPAT_VERSION}\",\"etcdcluster\":\"3.7.0\",\"storage\":\"3.7.0\"}}\n"),
        ),
        "/metrics" => (
            "200 OK",
            "text/plain; version=0.0.4",
            engine
                .metrics
                .render_prometheus(engine.leader_id(), engine.member_count()),
        ),
        _ => ("404 Not Found", "text/plain", "404 page not found\n".to_string()),
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tcp.write_all(resp.as_bytes()).await;
    let _ = tcp.flush().await;
    let _ = tcp.shutdown().await;
    Ok(())
}

async fn handle_proxy_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut tcp: S,
    engine: Arc<ProxyEngine>,
    mut shutdown: tokio_watch::Receiver<bool>,
) -> std::io::Result<()> {
    let mut first4 = [0u8; 4];
    tcp.read_exact(&mut first4).await?;
    if &first4 != b"PRI " {
        return handle_proxy_http1(tcp, first4, &engine).await;
    }
    let mut rest_preface = [0u8; 20];
    tcp.read_exact(&mut rest_preface).await?;
    if rest_preface != CLIENT_PREFACE[4..] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid HTTP/2 client preface",
        ));
    }

    let mut read_buf = BytesMut::with_capacity(128 * 1024);
    let mut write_buf = BytesMut::with_capacity(128 * 1024);
    let mut hpack = HpackDecoder::new(4096);
    let mut streams: FxHashMap<u32, ProxyStream> = FxHashMap::default();
    let mut flow = H2FlowState::new();
    let mut conn_recv_unacked: u32 = 0;

    let (out_tx, mut out_rx) = mpsc::channel::<ConnOut>(1024);

    write_server_settings(&mut write_buf);
    write_window_update(&mut write_buf, 0, CONN_WINDOW_INC);
    tcp.write_all(&write_buf).await?;
    tcp.flush().await?;
    write_buf.clear();

    loop {
        tokio::select! {
            biased;

            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    write_goaway(&mut write_buf, 0, 0);
                    let _ = tcp.write_all(&write_buf).await;
                    break;
                }
            }

            Some(msg) = out_rx.recv() => {
                encode_conn_out(msg, &mut flow, &mut write_buf);
                for _ in 0..512 {
                    match out_rx.try_recv() {
                        Ok(m) => encode_conn_out(m, &mut flow, &mut write_buf),
                        Err(_) => break,
                    }
                    if write_buf.len() >= 256 * 1024 {
                        break;
                    }
                }
                if !write_buf.is_empty() || flow.has_sendable_pending() {
                    flush_write_buf(&mut tcp, &mut write_buf, &mut flow).await?;
                }
                if flow.pending_bytes() > MAX_CONN_PENDING_OUT_BYTES {
                    write_goaway(&mut write_buf, 0, 0x0b);
                    let _ = tcp.write_all(&write_buf).await;
                    let _ = tcp.flush().await;
                    return Ok(());
                }
            }

            read_res = tcp.read_buf(&mut read_buf) => {
                let n = read_res?;
                if n == 0 {
                    break;
                }

                while read_buf.len() >= 9 {
                    let frame_len = ((read_buf[0] as usize) << 16)
                        | ((read_buf[1] as usize) << 8)
                        | (read_buf[2] as usize);
                    if read_buf.len() < 9 + frame_len {
                        break;
                    }
                    let frame_type = read_buf[3];
                    let flags = read_buf[4];
                    let stream_id = u32::from_be_bytes([
                        read_buf[5] & 0x7f,
                        read_buf[6],
                        read_buf[7],
                        read_buf[8],
                    ]);
                    read_buf.advance(9);
                    let payload = read_buf.split_to(frame_len);

                    match frame_type {
                        FRAME_SETTINGS if (flags & FLAG_ACK) == 0 => {
                            let mut pos = 0;
                            while pos + 6 <= payload.len() {
                                let id = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
                                let val = u32::from_be_bytes([
                                    payload[pos + 2],
                                    payload[pos + 3],
                                    payload[pos + 4],
                                    payload[pos + 5],
                                ]);
                                if id == 0x04 {
                                    flow.on_peer_initial_window(val as i64);
                                } else if id == 0x05 && (16_384..=16_777_215).contains(&val) {
                                    flow.peer_max_frame_size = val as usize;
                                }
                                pos += 6;
                            }
                            write_settings_ack(&mut write_buf);
                            flow.flush_pending(&mut write_buf);
                        }
                        FRAME_PING if (flags & FLAG_ACK) == 0 && payload.len() == 8 => {
                            write_frame_header(&mut write_buf, 8, FRAME_PING, FLAG_ACK, 0);
                            write_buf.put_slice(&payload);
                        }
                        FRAME_WINDOW_UPDATE if payload.len() == 4 => {
                            let inc = u32::from_be_bytes([
                                payload[0] & 0x7f,
                                payload[1],
                                payload[2],
                                payload[3],
                            ]);
                            if inc > 0 {
                                flow.on_window_update(stream_id, inc);
                                flow.flush_pending(&mut write_buf);
                            }
                        }
                        FRAME_SETTINGS | FRAME_PING | FRAME_WINDOW_UPDATE | FRAME_PRIORITY => {}
                        FRAME_GOAWAY => return Ok(()),
                        FRAME_RST_STREAM => {
                            streams.remove(&stream_id);
                            flow.on_stream_reset(stream_id);
                        }
                        FRAME_HEADERS => {
                            let frag = strip_header_padding_and_priority(&payload, flags)?;
                            let end_headers = (flags & FLAG_END_HEADERS) != 0;
                            let end_stream = (flags & FLAG_END_STREAM) != 0;
                            if end_headers {
                                // Always capture auth token so proxy transparently forwards tokens!
                                let (method, auth_token) = hpack
                                    .decode_headers(frag, true)
                                    .map_err(|e| {
                                        std::io::Error::new(std::io::ErrorKind::InvalidData, e)
                                    })?;
                                if method.is_streaming() {
                                    let st = start_proxy_streaming(
                                        stream_id,
                                        method,
                                        auth_token,
                                        &engine,
                                        out_tx.clone(),
                                    );
                                    streams.insert(stream_id, st);
                                    if end_stream {
                                        if let Some(s) = streams.get_mut(&stream_id) {
                                            s.stream_in_tx = None;
                                        }
                                    }
                                } else if method.is_http_get() {
                                    write_proxy_h2_http_get(
                                        &mut write_buf,
                                        stream_id,
                                        method,
                                        &engine,
                                    );
                                } else if end_stream {
                                    dispatch_proxy_unary(
                                        stream_id,
                                        method,
                                        auth_token,
                                        Bytes::new(),
                                        &engine,
                                        &out_tx,
                                        &mut write_buf,
                                    );
                                } else {
                                    streams.insert(
                                        stream_id,
                                        ProxyStream {
                                            method,
                                            auth_token,
                                            header_buf: Vec::new(),
                                            data_buf: BytesMut::new(),
                                            stream_in_tx: None,
                                            recv_unacked: 0,
                                        },
                                    );
                                }
                            } else {
                                let mut hb = Vec::with_capacity(frag.len());
                                hb.extend_from_slice(frag);
                                streams.insert(
                                    stream_id,
                                    ProxyStream {
                                        method: RpcMethod::Unknown,
                                        auth_token: None,
                                        header_buf: hb,
                                        data_buf: BytesMut::new(),
                                        stream_in_tx: None,
                                        recv_unacked: 0,
                                    },
                                );
                            }
                        }
                        FRAME_CONTINUATION => {
                            let end_headers = (flags & FLAG_END_HEADERS) != 0;
                            if let Some(st) = streams.get_mut(&stream_id) {
                                st.header_buf.extend_from_slice(&payload);
                                if end_headers {
                                    let (method, auth_token) = hpack
                                        .decode_headers(&st.header_buf, true)
                                        .map_err(|e| {
                                            std::io::Error::new(
                                                std::io::ErrorKind::InvalidData,
                                                e,
                                            )
                                        })?;
                                    st.header_buf.clear();
                                    st.method = method;
                                    st.auth_token = auth_token.clone();
                                    if method.is_streaming() {
                                        *st = start_proxy_streaming(
                                            stream_id,
                                            method,
                                            auth_token,
                                            &engine,
                                            out_tx.clone(),
                                        );
                                    }
                                }
                            }
                        }
                        FRAME_DATA => {
                            let raw_len = payload.len() as u32;
                            conn_recv_unacked = conn_recv_unacked.saturating_add(raw_len);
                            if conn_recv_unacked >= 4 * 1024 * 1024 {
                                write_window_update(&mut write_buf, 0, conn_recv_unacked);
                                conn_recv_unacked = 0;
                            }
                            let data_slice = strip_data_padding(&payload, flags)?;
                            let end_stream = (flags & FLAG_END_STREAM) != 0;
                            if let Some(mut st) = streams.remove(&stream_id) {
                                if st.method.is_streaming() {
                                    st.data_buf.extend_from_slice(data_slice);
                                    st.recv_unacked = st.recv_unacked.saturating_add(raw_len);
                                    if st.recv_unacked >= 2 * 1024 * 1024 {
                                        write_window_update(
                                            &mut write_buf,
                                            stream_id,
                                            st.recv_unacked,
                                        );
                                        st.recv_unacked = 0;
                                    }
                                    while st.data_buf.len() >= 5 {
                                        let msg_len = u32::from_be_bytes([
                                            st.data_buf[1],
                                            st.data_buf[2],
                                            st.data_buf[3],
                                            st.data_buf[4],
                                        ]) as usize;
                                        if st.data_buf.len() < 5 + msg_len {
                                            break;
                                        }
                                        st.data_buf.advance(5);
                                        let msg = st.data_buf.split_to(msg_len).freeze();
                                        if let Some(ref tx) = st.stream_in_tx {
                                            let _ = tx.try_send(msg);
                                        }
                                    }
                                    if end_stream {
                                        st.stream_in_tx = None;
                                    } else {
                                        streams.insert(stream_id, st);
                                    }
                                } else if end_stream {
                                    let body_bytes = if st.data_buf.is_empty() {
                                        extract_grpc_payload_slice(data_slice)
                                            .map(Bytes::copy_from_slice)
                                            .unwrap_or_default()
                                    } else {
                                        st.data_buf.extend_from_slice(data_slice);
                                        extract_grpc_payload_owned(st.data_buf)
                                    };
                                    dispatch_proxy_unary(
                                        stream_id,
                                        st.method,
                                        st.auth_token,
                                        body_bytes,
                                        &engine,
                                        &out_tx,
                                        &mut write_buf,
                                    );
                                } else {
                                    st.data_buf.extend_from_slice(data_slice);
                                    st.recv_unacked = st.recv_unacked.saturating_add(raw_len);
                                    if st.recv_unacked >= 2 * 1024 * 1024 {
                                        write_window_update(
                                            &mut write_buf,
                                            stream_id,
                                            st.recv_unacked,
                                        );
                                        st.recv_unacked = 0;
                                    }
                                    streams.insert(stream_id, st);
                                }
                            }
                        }
                        _ => {}
                    }
                }

                while let Ok(m) = out_rx.try_recv() {
                    encode_conn_out(m, &mut flow, &mut write_buf);
                    if write_buf.len() >= 256 * 1024 {
                        break;
                    }
                }
                if flow.has_pending() && write_buf.len() < 256 * 1024 {
                    flow.flush_pending(&mut write_buf);
                }
                if !write_buf.is_empty() || flow.has_sendable_pending() {
                    flush_write_buf(&mut tcp, &mut write_buf, &mut flow).await?;
                }
                if flow.pending_bytes() > MAX_CONN_PENDING_OUT_BYTES {
                    write_goaway(&mut write_buf, 0, 0x0b);
                    let _ = tcp.write_all(&write_buf).await;
                    let _ = tcp.flush().await;
                    return Ok(());
                }
            }
        }
    }

    Ok(())
}

fn dispatch_proxy_unary(
    stream_id: u32,
    method: RpcMethod,
    auth_token: Option<Arc<str>>,
    body: Bytes,
    engine: &Arc<ProxyEngine>,
    out_tx: &mpsc::Sender<ConnOut>,
    write_buf: &mut BytesMut,
) {
    if method == RpcMethod::Unknown {
        write_unary_error(write_buf, stream_id, 12, "unimplemented method");
        return;
    }
    let eng = Arc::clone(engine);
    let tx = out_tx.clone();
    tokio::spawn(async move {
        match eng.handle_unary(method, auth_token.as_deref(), body).await {
            Ok(proto_bytes) => {
                let _ = tx
                    .send(ConnOut::UnaryOk {
                        stream_id,
                        proto_bytes,
                    })
                    .await;
            }
            Err(st) => {
                let _ = tx
                    .send(ConnOut::UnaryErr {
                        stream_id,
                        code: st.code() as u32,
                        message: st.message().to_string(),
                    })
                    .await;
            }
        }
    });
}

fn start_proxy_streaming(
    stream_id: u32,
    method: RpcMethod,
    auth_token: Option<Arc<str>>,
    engine: &Arc<ProxyEngine>,
    out_tx: mpsc::Sender<ConnOut>,
) -> ProxyStream {
    let (in_tx, mut in_rx) = mpsc::channel::<Bytes>(256);
    let eng = Arc::clone(engine);
    eng.metrics
        .forwarded_stream_total
        .fetch_add(1, Ordering::Relaxed);

    match method {
        RpcMethod::Watch => {
            let tok = auth_token.clone();
            tokio::spawn(async move {
                if out_tx
                    .send(ConnOut::StreamHeaders { stream_id })
                    .await
                    .is_err()
                {
                    return;
                }
                let member = match eng.pick_nearest_or_rr() {
                    Ok(m) => m,
                    Err(st) => {
                        let _ = out_tx
                            .send(ConnOut::StreamEnd {
                                stream_id,
                                code: st.code() as u32,
                                message: st.message().to_string(),
                            })
                            .await;
                        return;
                    }
                };
                let (req_tx, req_rx) = mpsc::channel::<etcdserverpb::WatchRequest>(128);
                let mut wc = WatchClient::new(member.channel)
                    .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                    .max_encoding_message_size(MAX_FORWARD_MSG_BYTES);
                let backend_stream = match wc
                    .watch(with_token(ReceiverStream::new(req_rx), tok.as_deref()))
                    .await
                {
                    Ok(r) => r.into_inner(),
                    Err(st) => {
                        let _ = out_tx
                            .send(ConnOut::StreamEnd {
                                stream_id,
                                code: st.code() as u32,
                                message: st.message().to_string(),
                            })
                            .await;
                        return;
                    }
                };

                let pump_in = tokio::spawn(async move {
                    while let Some(raw) = in_rx.recv().await {
                        let Ok(wreq) = etcdserverpb::WatchRequest::decode(raw) else {
                            break;
                        };
                        if req_tx.send(wreq).await.is_err() {
                            break;
                        }
                    }
                });

                let inflight = Arc::new(Semaphore::new(WATCH_STREAM_MAX_INFLIGHT));
                let mut backend_stream = backend_stream;
                let mut end_status: (u32, String) = (0, String::new());
                while let Some(item) = backend_stream.next().await {
                    match item {
                        Ok(resp) => {
                            let Ok(permit) = Arc::clone(&inflight).acquire_owned().await else {
                                break;
                            };
                            let mut buf = BytesMut::with_capacity(resp.encoded_len());
                            if resp.encode(&mut buf).is_ok()
                                && out_tx
                                    .send(ConnOut::StreamData {
                                        stream_id,
                                        proto_bytes: buf.freeze(),
                                        permit: Some(permit),
                                    })
                                    .await
                                    .is_err()
                            {
                                break;
                            }
                        }
                        Err(st) => {
                            end_status = (st.code() as u32, st.message().to_string());
                            break;
                        }
                    }
                }
                pump_in.abort();
                let _ = out_tx
                    .send(ConnOut::StreamEnd {
                        stream_id,
                        code: end_status.0,
                        message: end_status.1,
                    })
                    .await;
            });
        }
        RpcMethod::LeaseKeepAlive => {
            let tok = auth_token.clone();
            tokio::spawn(async move {
                if out_tx
                    .send(ConnOut::StreamHeaders { stream_id })
                    .await
                    .is_err()
                {
                    return;
                }
                let member = match eng.pick_leader() {
                    Ok(m) => m,
                    Err(st) => {
                        let _ = out_tx
                            .send(ConnOut::StreamEnd {
                                stream_id,
                                code: st.code() as u32,
                                message: st.message().to_string(),
                            })
                            .await;
                        return;
                    }
                };
                let (req_tx, req_rx) = mpsc::channel::<etcdserverpb::LeaseKeepAliveRequest>(64);
                let mut lc = LeaseClient::new(member.channel);
                let mut backend_stream = match lc
                    .lease_keep_alive(with_token(ReceiverStream::new(req_rx), tok.as_deref()))
                    .await
                {
                    Ok(r) => r.into_inner(),
                    Err(st) => {
                        let _ = out_tx
                            .send(ConnOut::StreamEnd {
                                stream_id,
                                code: st.code() as u32,
                                message: st.message().to_string(),
                            })
                            .await;
                        return;
                    }
                };
                let pump_in = tokio::spawn(async move {
                    while let Some(raw) = in_rx.recv().await {
                        let Ok(req) = etcdserverpb::LeaseKeepAliveRequest::decode(raw) else {
                            break;
                        };
                        if req_tx.send(req).await.is_err() {
                            break;
                        }
                    }
                });
                let mut end_status = (0u32, String::new());
                while let Some(item) = backend_stream.next().await {
                    match item {
                        Ok(resp) => {
                            let mut buf = BytesMut::with_capacity(resp.encoded_len());
                            if resp.encode(&mut buf).is_ok()
                                && out_tx
                                    .send(ConnOut::StreamData {
                                        stream_id,
                                        proto_bytes: buf.freeze(),
                                        permit: None,
                                    })
                                    .await
                                    .is_err()
                            {
                                break;
                            }
                        }
                        Err(st) => {
                            end_status = (st.code() as u32, st.message().to_string());
                            break;
                        }
                    }
                }
                pump_in.abort();
                let _ = out_tx
                    .send(ConnOut::StreamEnd {
                        stream_id,
                        code: end_status.0,
                        message: end_status.1,
                    })
                    .await;
            });
        }
        RpcMethod::KvRangeStream => {
            let tok = auth_token.clone();
            tokio::spawn(async move {
                if out_tx
                    .send(ConnOut::StreamHeaders { stream_id })
                    .await
                    .is_err()
                {
                    return;
                }
                let Some(body) = in_rx.recv().await else {
                    let _ = out_tx
                        .send(ConnOut::StreamEnd {
                            stream_id,
                            code: 3,
                            message: "empty RangeStream request".into(),
                        })
                        .await;
                    return;
                };
                match eng
                    .handle_unary(RpcMethod::KvRange, tok.as_deref(), body)
                    .await
                {
                    Ok(range_bytes) => {
                        if let Ok(rr) = etcdserverpb::RangeResponse::decode(range_bytes) {
                            let sr = etcdserverpb::RangeStreamResponse {
                                range_response: Some(rr),
                            };
                            if let Ok(pb) = encode_proto(&sr) {
                                let _ = out_tx
                                    .send(ConnOut::StreamData {
                                        stream_id,
                                        proto_bytes: pb,
                                        permit: None,
                                    })
                                    .await;
                            }
                        }
                        let _ = out_tx
                            .send(ConnOut::StreamEnd {
                                stream_id,
                                code: 0,
                                message: String::new(),
                            })
                            .await;
                    }
                    Err(st) => {
                        let _ = out_tx
                            .send(ConnOut::StreamEnd {
                                stream_id,
                                code: st.code() as u32,
                                message: st.message().to_string(),
                            })
                            .await;
                    }
                }
            });
        }
        RpcMethod::MaintenanceSnapshot => {
            let tok = auth_token.clone();
            tokio::spawn(async move {
                let _ = in_rx.recv().await;
                if out_tx
                    .send(ConnOut::StreamHeaders { stream_id })
                    .await
                    .is_err()
                {
                    return;
                }
                let member = match eng.pick_leader() {
                    Ok(m) => m,
                    Err(st) => {
                        let _ = out_tx
                            .send(ConnOut::StreamEnd {
                                stream_id,
                                code: st.code() as u32,
                                message: st.message().to_string(),
                            })
                            .await;
                        return;
                    }
                };
                let mut mc = MaintenanceClient::new(member.channel)
                    .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                    .max_encoding_message_size(MAX_FORWARD_MSG_BYTES);
                let mut stream = match mc
                    .snapshot(with_token(etcdserverpb::SnapshotRequest {}, tok.as_deref()))
                    .await
                {
                    Ok(r) => r.into_inner(),
                    Err(st) => {
                        let _ = out_tx
                            .send(ConnOut::StreamEnd {
                                stream_id,
                                code: st.code() as u32,
                                message: st.message().to_string(),
                            })
                            .await;
                        return;
                    }
                };
                let mut end_status = (0u32, String::new());
                while let Some(item) = stream.next().await {
                    match item {
                        Ok(resp) => {
                            if let Ok(pb) = encode_proto(&resp) {
                                if out_tx
                                    .send(ConnOut::StreamData {
                                        stream_id,
                                        proto_bytes: pb,
                                        permit: None,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                        Err(st) => {
                            end_status = (st.code() as u32, st.message().to_string());
                            break;
                        }
                    }
                }
                let _ = out_tx
                    .send(ConnOut::StreamEnd {
                        stream_id,
                        code: end_status.0,
                        message: end_status.1,
                    })
                    .await;
            });
        }
        _ => {}
    }

    ProxyStream {
        method,
        auth_token,
        header_buf: Vec::new(),
        data_buf: BytesMut::new(),
        stream_in_tx: Some(in_tx),
        recv_unacked: 0,
    }
}

fn write_proxy_h2_http_get(
    dst: &mut BytesMut,
    stream_id: u32,
    method: RpcMethod,
    engine: &ProxyEngine,
) {
    let (ok, body): (bool, Vec<u8>) = match method {
        RpcMethod::HttpHealth => {
            if engine.leader_id() != 0 {
                (true, b"{\"health\":\"true\"}\n".to_vec())
            } else {
                (false, b"{\"health\":\"false\"}\n".to_vec())
            }
        }
        RpcMethod::HttpVersion => (
            true,
            format!("{{\"etcdserver\":\"{ETCD_COMPAT_VERSION}\",\"etcdcluster\":\"3.7.0\"}}\n")
                .into_bytes(),
        ),
        RpcMethod::HttpMetrics => (
            true,
            engine
                .metrics
                .render_prometheus(engine.leader_id(), engine.member_count())
                .into_bytes(),
        ),
        _ => (false, b"{}\n".to_vec()),
    };
    let hdr = if ok {
        HTTP_JSON_RESP_HEADERS
    } else {
        HTTP_503_JSON_HEADERS
    };
    write_frame_header(dst, hdr.len(), FRAME_HEADERS, FLAG_END_HEADERS, stream_id);
    dst.put_slice(hdr);
    let max_frame = 16_384usize;
    let mut off = 0usize;
    while off < body.len() {
        let end = (off + max_frame).min(body.len());
        let flags = if end == body.len() {
            FLAG_END_STREAM
        } else {
            0
        };
        write_frame_header(dst, end - off, FRAME_DATA, flags, stream_id);
        dst.put_slice(&body[off..end]);
        off = end;
    }
}

/// Parses optional comma-separated per-endpoint one-way WAN latencies in milliseconds.
pub fn parse_wan_delays(raw: Option<&str>) -> Result<Vec<u64>, String> {
    let Some(s) = raw else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let ms = part
            .parse::<u64>()
            .map_err(|e| format!("invalid --wan-one-way-ms value '{part}': {e}"))?;
        out.push(ms);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PeerSpec, ServerConfig};
    use crate::h2grpc::serve_h2_grpc;
    use crate::node::KvoxNode;
    use kvox_storage::SyncMode;

    #[tokio::test]
    async fn test_proxy_curp_1rtt_put_delete_txn_watch_and_failover() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // Allocate 3 peer + 3 client ports + 1 proxy port.
        let mut peer_addrs = Vec::new();
        let mut client_addrs = Vec::new();
        for _ in 0..3 {
            let ps = TcpListener::bind("127.0.0.1:0").await.expect("bind p");
            peer_addrs.push(ps.local_addr().expect("p addr"));
            drop(ps);
            let cs = TcpListener::bind("127.0.0.1:0").await.expect("bind c");
            client_addrs.push(cs.local_addr().expect("c addr"));
            drop(cs);
        }
        let px_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind px");
        let proxy_addr = px_sock.local_addr().expect("px addr");
        drop(px_sock);

        let peers: Vec<PeerSpec> = (0..3)
            .map(|i| PeerSpec {
                id: (i + 1) as u64,
                name: format!("pnode-{}", i + 1),
                peer_addr: peer_addrs[i],
                client_addr: client_addrs[i],
            })
            .collect();

        let (sd_tx, sd_rx) = tokio_watch::channel(false);
        let mut nodes = Vec::new();
        let mut srv_tasks = Vec::new();
        for i in 0..3 {
            let cfg = ServerConfig {
                node_id: (i + 1) as u64,
                name: format!("pnode-{}", i + 1),
                cluster_id: 42,
                listen_client_addr: client_addrs[i],
                listen_peer_addr: peer_addrs[i],
                metrics_addr: None,
                data_dir: tmp.path().join(format!("n{}", i + 1)),
                peers: peers.clone(),
                wal_sync_mode: SyncMode::None,
                wal_segment_size: 4 * 1024 * 1024,
                election_timeout_min_ms: 150,
                election_timeout_max_ms: 300,
                heartbeat_interval_ms: 30,
                snapshot_entries: 0,
                lease_read_enabled: true,
                peer_latency_ms: 0,
                quota_backend_bytes: -1,
                cold_cache_bytes: 1024 * 1024,
                cold_segment_bytes: 1024 * 1024,
                snapshot_rate_bytes_per_sec: 0,
                watch_progress_notify_interval_secs: 60,
                initial_cluster_state_existing: false,
                client_tls: TlsConfig::default(),
                peer_tls: TlsConfig::default(),
                tls_reload_interval_secs: DEFAULT_TLS_RELOAD_INTERVAL_SECS,
                ..ServerConfig::default()
            };
            let node = KvoxNode::start(cfg, sd_rx.clone()).expect("start node");
            let srv_node = Arc::clone(&node);
            let srv_sd = sd_rx.clone();
            let ca = client_addrs[i];
            srv_tasks.push(tokio::spawn(async move {
                let _ = serve_h2_grpc(ca, srv_node, None, srv_sd).await;
            }));
            nodes.push(node);
        }

        // Wait for 3-node leader election.
        for _ in 0..100 {
            if nodes.iter().any(|n| n.is_leader()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(nodes.iter().any(|n| n.is_leader()));

        // Start kvox proxy!
        let pcfg = ProxyConfig {
            listen_addr: proxy_addr,
            endpoints: client_addrs.iter().map(|a| format!("http://{a}")).collect(),
            ..Default::default()
        };
        let p_sd = sd_rx.clone();
        let proxy_task = tokio::spawn(async move {
            let _ = run_proxy(pcfg, p_sd).await;
        });

        // Connect standard unmodified tonic etcd v3 client directly to kvox proxy!
        let ch = {
            let mut connected = None;
            for _ in 0..50 {
                if let Ok(c) = Endpoint::from_shared(format!("http://{proxy_addr}"))
                    .expect("ep")
                    .connect()
                    .await
                {
                    connected = Some(c);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            connected.expect("connect to proxy")
        };

        let mut kv = KvClient::new(ch.clone());
        let mut wc = WatchClient::new(ch.clone());
        let mut mc = MaintenanceClient::new(ch.clone());

        // 1. Start Watch via proxy!
        let (w_tx, w_rx) = mpsc::channel(8);
        w_tx.send(etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::from_static(b"px/"),
                    range_end: kvox_mvcc::prefix_end(b"px/"),
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("send watch create");
        let mut wstream = wc
            .watch(ReceiverStream::new(w_rx))
            .await
            .expect("watch")
            .into_inner();
        let created = wstream.next().await.expect("msg").expect("created");
        assert!(created.created);

        // 2. Put via proxy (CURP 1-RTT Fast Path!) + linearizable Get!
        kv.put(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"px/k1"),
            value: Bytes::from_static(b"v1"),
            ..Default::default()
        })
        .await
        .expect("proxy put");

        let got = kv
            .range(etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"px/k1"),
                ..Default::default()
            })
            .await
            .expect("proxy get")
            .into_inner();
        assert_eq!(got.kvs.len(), 1);
        assert_eq!(got.kvs[0].value.as_ref(), b"v1");

        // 3. Verify Watch delivered Put event via proxy!
        let wev = tokio::time::timeout(Duration::from_secs(5), wstream.next())
            .await
            .expect("watch timeout")
            .expect("watch open")
            .expect("watch ok");
        assert_eq!(wev.events.len(), 1);
        assert_eq!(
            wev.events[0].kv.as_ref().expect("kv").key.as_ref(),
            b"px/k1"
        );

        // 4. CAS Txn via proxy (CURP 1-RTT)!
        let txn_resp = kv
            .txn(etcdserverpb::TxnRequest {
                compare: vec![etcdserverpb::Compare {
                    result: etcdserverpb::compare::CompareResult::Equal as i32,
                    target: etcdserverpb::compare::CompareTarget::Value as i32,
                    key: Bytes::from_static(b"px/k1"),
                    target_union: Some(etcdserverpb::compare::TargetUnion::Value(
                        Bytes::from_static(b"v1"),
                    )),
                    range_end: Bytes::new(),
                }],
                success: vec![etcdserverpb::RequestOp {
                    request: Some(etcdserverpb::request_op::Request::RequestPut(
                        etcdserverpb::PutRequest {
                            key: Bytes::from_static(b"px/k1"),
                            value: Bytes::from_static(b"v2-cas"),
                            ..Default::default()
                        },
                    )),
                }],
                failure: Vec::new(),
            })
            .await
            .expect("proxy txn")
            .into_inner();
        assert!(txn_resp.succeeded);

        // 5. DeleteRange via proxy (CURP 1-RTT)!
        let del_resp = kv
            .delete_range(etcdserverpb::DeleteRangeRequest {
                key: Bytes::from_static(b"px/k1"),
                ..Default::default()
            })
            .await
            .expect("proxy delete")
            .into_inner();
        assert_eq!(del_resp.deleted, 1);

        // 6. Status via proxy + verify CURP fast path actually executed on cluster!
        let st = mc
            .status(etcdserverpb::StatusRequest {})
            .await
            .expect("proxy status")
            .into_inner();
        assert_ne!(st.leader, 0);
        let curp_fast_sum: u64 = nodes
            .iter()
            .map(|n| n.metrics.curp_fast_path_total.load(Ordering::Relaxed))
            .sum();
        assert!(
            curp_fast_sum >= 3,
            "expected >= 3 CURP fast-path ops on leader, got {curp_fast_sum}"
        );

        drop(w_tx);
        drop(wstream);
        let _ = sd_tx.send(true);
        let _ = proxy_task.await;
        for t in srv_tasks {
            let _ = t.await;
        }
    }
}
