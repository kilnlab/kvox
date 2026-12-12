#![allow(clippy::result_large_err)]
//! Zero-code-change CURP 1-RTT transparent etcd v3 gRPC accelerator proxy (`kvox proxy`).
//!
//! Powered by the same hardened `hyper 1.x` + `h2` + `tonic 0.12` engine as `kvox` server
//! (`gzip` compression, `grpc-timeout`, CVE-2023-44487 Rapid Reset limits, Slowloris protection,
//! hot-reloadable TLS/mTLS, and HTTP/1.1 + HTTP/2 `/health`, `/livez`, `/readyz`, `/version`,
//! `/metrics` multiplexing):
//! - Automatically discovers cluster membership, leader ID, and Raft term via `Curp.FetchCluster`
//!   (with `Cluster.MemberList` fallback when Auth is enabled without backend cert RBAC).
//! - When opted in (`--enable-curp`), translates mutating `KV.Put`, `KV.DeleteRange`, and `KV.Txn`
//!   into parallel broadcast `Curp.Propose` using the FULL cluster voter count for `fast_quorum`,
//!   falling back seamlessly to `Curp.WaitSynced` on conflict or unreachable witnesses.
//! - Enforces strict `--backend-cert` CN isolation so unauthenticated or mismatched-CN clients can
//!   NEVER inherit the proxy's backend client certificate privileges.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures::stream::{FuturesUnordered, Stream, StreamExt};
use http::StatusCode;
use kvox_mvcc::TxnCmd;
use kvox_proto::curppb;
use kvox_proto::curppb::curp_client::CurpClient;
use kvox_proto::curppb::curp_server::{Curp, CurpServer};
use kvox_proto::etcdserverpb;
use kvox_proto::etcdserverpb::auth_client::AuthClient;
use kvox_proto::etcdserverpb::auth_server::{Auth, AuthServer};
use kvox_proto::etcdserverpb::cluster_client::ClusterClient;
use kvox_proto::etcdserverpb::cluster_server::{Cluster, ClusterServer};
use kvox_proto::etcdserverpb::kv_client::KvClient;
use kvox_proto::etcdserverpb::kv_server::{Kv, KvServer};
use kvox_proto::etcdserverpb::lease_client::LeaseClient;
use kvox_proto::etcdserverpb::lease_server::{Lease, LeaseServer};
use kvox_proto::etcdserverpb::maintenance_client::MaintenanceClient;
use kvox_proto::etcdserverpb::maintenance_server::{Maintenance, MaintenanceServer};
use kvox_proto::etcdserverpb::watch_server::{Watch, WatchServer};
use kvox_proto::healthpb;
use kvox_proto::healthpb::health_client::HealthClient;
use kvox_proto::healthpb::health_server::{Health, HealthServer};
use kvox_proto::v3electionpb;
use kvox_proto::v3electionpb::election_client::ElectionClient;
use kvox_proto::v3electionpb::election_server::{Election, ElectionServer};
use kvox_proto::v3lockpb;
use kvox_proto::v3lockpb::lock_client::LockClient;
use kvox_proto::v3lockpb::lock_server::{Lock, LockServer};
use parking_lot::RwLock;
use rand::RngCore;
use rustc_hash::FxHashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch as tokio_watch, Notify};
use tokio_stream::wrappers::ReceiverStream;
use tonic::codec::CompressionEncoding;
use tonic::metadata::MetadataValue;
use tonic::service::Routes;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Response, Status, Streaming};

use crate::config::{extract_url_host, TlsConfig, DEFAULT_TLS_RELOAD_INTERVAL_SECS};
use crate::grpc::{PeerCertCn, ETCD_COMPAT_VERSION};
use crate::h2grpc::{serve_hyper_grpc, HttpProbeFn, MAX_FORWARD_MSG_BYTES};
use crate::tls::{
    install_crypto_provider, spawn_tls_hot_reloader_with_backend, ReloadableBackendTls,
    ReloadableTlsAcceptor,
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
    /// When `true` (default), bypasses CURP 1-RTT and forwards writes via standard Raft.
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
            disable_curp: true,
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
    pub watch_downstream_active: AtomicU64,
    pub watch_upstream_active: AtomicU64,
    pub watch_coalesced_events_total: AtomicU64,
    pub watch_upstream_resumes_total: AtomicU64,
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
             # TYPE kvox_proxy_watch_downstream_active gauge\n\
             kvox_proxy_watch_downstream_active {}\n\
             # TYPE kvox_proxy_watch_upstream_active gauge\n\
             kvox_proxy_watch_upstream_active {}\n\
             # TYPE kvox_proxy_watch_coalesced_events_total counter\n\
             kvox_proxy_watch_coalesced_events_total {}\n\
             # TYPE kvox_proxy_watch_upstream_resumes_total counter\n\
             kvox_proxy_watch_upstream_resumes_total {}\n\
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
            self.watch_downstream_active.load(Ordering::Relaxed),
            self.watch_upstream_active.load(Ordering::Relaxed),
            self.watch_coalesced_events_total.load(Ordering::Relaxed),
            self.watch_upstream_resumes_total.load(Ordering::Relaxed),
            leader_id,
            member_count,
        )
    }
}

#[derive(Clone)]
pub(crate) struct BackendMember {
    pub(crate) id: u64,
    endpoint: String,
    pub(crate) channel: Channel,
    one_way_ms: u64,
}

#[derive(Default)]
struct ClusterTopology {
    term: u64,
    leader_id: u64,
    /// Total voting members reported by cluster topology (INCLUDING currently unreachable ones)
    /// — MUST be used for CURP `fast_quorum` calculation.
    total_voters: usize,
    members: Vec<BackendMember>,
}

pub struct ProxyEngine {
    client_id: u64,
    seq: AtomicU64,
    seed_endpoints: Vec<String>,
    backend_tls_reloader: Option<Arc<ReloadableBackendTls>>,
    /// Generation counter bumped whenever `backend_tls_reloader` reloads certs/CA so
    /// `refresh_topology` drops stale cached channels and dials fresh TLS sessions.
    backend_tls_gen: AtomicU64,
    applied_tls_gen: AtomicU64,
    /// Whether inbound `--client-cert-auth` is enabled on the proxy listener.
    client_cert_auth: bool,
    /// Tracks whether backend Auth/RBAC is enabled (fail-closed `true` when `backend_cert_cn`
    /// is set until `AuthStatus` confirms `enabled: false`).
    backend_auth_enabled: AtomicBool,
    wan_one_way_ms: Vec<u64>,
    disable_curp: bool,
    topo: RwLock<Arc<ClusterTopology>>,
    refresh_notify: Notify,
    pub metrics: Arc<ProxyMetrics>,
    pub(crate) watch_coalescer: crate::proxy_watch::WatchCoalescer,
    rr: AtomicUsize,
}

impl ProxyEngine {
    pub async fn connect(cfg: &ProxyConfig) -> Result<Arc<Self>, String> {
        if cfg.endpoints.is_empty() {
            return Err("kvox proxy requires at least one --endpoints address".into());
        }
        install_crypto_provider();
        let backend_tls_reloader =
            ReloadableBackendTls::new("proxy-backend", cfg.backend_tls.clone())?;
        let has_backend_cert_cn = backend_tls_reloader
            .as_ref()
            .and_then(|r| r.cert_cn())
            .is_some();
        let mut seed_endpoints = Vec::with_capacity(cfg.endpoints.len());
        let use_tls = backend_tls_reloader.is_some();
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
            backend_tls_reloader,
            backend_tls_gen: AtomicU64::new(1),
            applied_tls_gen: AtomicU64::new(1),
            backend_auth_enabled: AtomicBool::new(has_backend_cert_cn),
            client_cert_auth: cfg.client_tls.client_cert_auth,
            wan_one_way_ms: cfg.wan_one_way_ms.clone(),
            disable_curp: cfg.disable_curp,
            topo: RwLock::new(Arc::new(ClusterTopology::default())),
            refresh_notify: Notify::new(),
            metrics: Arc::new(ProxyMetrics::default()),
            watch_coalescer: crate::proxy_watch::WatchCoalescer::new(),
            rr: AtomicUsize::new(0),
        });

        engine.refresh_topology().await?;
        Ok(engine)
    }

    pub fn backend_tls_reloader(&self) -> Option<Arc<ReloadableBackendTls>> {
        self.backend_tls_reloader.clone()
    }

    /// Invalidates cached backend channels after `--backend-cert`/`--backend-key`/`--backend-ca`
    /// hot-reload so new backend connections immediately pick up rotated certificates & CAs.
    pub fn on_backend_tls_reloaded(&self) {
        self.backend_tls_gen.fetch_add(1, Ordering::AcqRel);
        self.refresh_notify.notify_one();
    }

    /// Resolves the effective `token` metadata to attach when forwarding an RPC to backends.
    ///
    /// Security invariant: when `--backend-cert` is configured, an inbound client without an
    /// explicit bearer token MUST NOT silently inherit `--backend-cert`'s X.509 CN identity on
    /// backends with `--client-cert-auth` enabled unless the inbound client authenticated with
    /// mTLS using the exact same CN. To prevent TOCTOU races with concurrent `AuthEnable`,
    /// requests without a matching CN attach an empty `token: ""` header (ignored when backend
    /// Auth is off, and rejected as `UNAUTHENTICATED` when Auth is on, bypassing `PeerCertCn`).
    pub(crate) fn resolve_backend_token(
        &self,
        is_authenticate: bool,
        auth_token: Option<&str>,
        client_cert_cn: Option<&str>,
    ) -> Result<Option<String>, Status> {
        if is_authenticate {
            return Ok(auth_token.map(ToOwned::to_owned));
        }
        if let Some(tok) = auth_token {
            return Ok(Some(tok.to_owned()));
        }
        let backend_cn = self.backend_tls_reloader.as_ref().and_then(|r| r.cert_cn());
        if let Some(ref backend_cn) = backend_cn {
            let inbound_matches_backend =
                self.client_cert_auth && client_cert_cn == Some(backend_cn.as_str());
            if !inbound_matches_backend {
                if self.backend_auth_enabled.load(Ordering::Acquire) {
                    return Err(Status::unauthenticated("etcdserver: user name is empty"));
                }
                return Ok(Some(String::new()));
            }
        }
        Ok(None)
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
        let domain = extract_url_host(uri);
        let mut ep = Endpoint::from_shared(uri.to_string())
            .map_err(|e| format!("invalid backend URI '{uri}': {e}"))?
            .tcp_nodelay(true)
            .connect_timeout(Duration::from_secs(3))
            .initial_connection_window_size(16 * 1024 * 1024)
            .initial_stream_window_size(4 * 1024 * 1024);
        if let Some(ref reloader) = self.backend_tls_reloader {
            let tls = reloader.client_tls_config(&domain);
            ep = ep
                .tls_config(tls)
                .map_err(|e| format!("backend TLS error for '{uri}': {e}"))?;
        }
        ep.connect()
            .await
            .map_err(|e| format!("connect backend '{uri}' failed: {e}"))
    }

    fn normalize_backend_url(&self, raw: &str) -> String {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed.to_string()
        } else if self.backend_tls_reloader.is_some()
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

    /// Discovers current cluster members, leader, and term via `Curp.FetchCluster` (falling
    /// back to `Cluster.MemberList` if backend Auth is enabled without backend-cert identity).
    pub async fn refresh_topology(&self) -> Result<(), String> {
        let cur_tls_gen = self.backend_tls_gen.load(Ordering::Acquire);
        let prev_tls_gen = self.applied_tls_gen.swap(cur_tls_gen, Ordering::AcqRel);
        let force_reconnect = cur_tls_gen != prev_tls_gen;
        let existing_channels: FxHashMap<String, Channel> = if force_reconnect {
            FxHashMap::default()
        } else {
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
        let mut auth_probe_channel: Option<Channel> = None;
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
            let mut client = CurpClient::new(ch.clone());
            match tokio::time::timeout(
                Duration::from_secs(2),
                client.fetch_cluster(curppb::FetchClusterRequest {}),
            )
            .await
            {
                Ok(Ok(resp)) => {
                    let body = resp.into_inner();
                    if !body.members.is_empty() {
                        auth_probe_channel = Some(ch);
                        fetched = Some(body);
                        break;
                    }
                }
                Ok(Err(e))
                    if matches!(e.code(), Code::Unauthenticated | Code::PermissionDenied) =>
                {
                    self.backend_auth_enabled.store(true, Ordering::Release);
                    let mut cc = ClusterClient::new(ch.clone());
                    if let Ok(Ok(ml)) = tokio::time::timeout(
                        Duration::from_secs(2),
                        cc.member_list(etcdserverpb::MemberListRequest {
                            linearizable: false,
                        }),
                    )
                    .await
                    {
                        let ml_body = ml.into_inner();
                        let term = ml_body.header.as_ref().map_or(0, |h| h.raft_term);
                        let members: Vec<curppb::ClusterMember> = ml_body
                            .members
                            .into_iter()
                            .filter(|m| !m.is_learner)
                            .map(|m| curppb::ClusterMember {
                                id: m.id,
                                name: m.name,
                                client_addr: m.client_ur_ls.into_iter().next().unwrap_or_default(),
                            })
                            .collect();
                        if !members.is_empty() {
                            fetched = Some(curppb::FetchClusterResponse {
                                cluster_id: ml_body.header.as_ref().map_or(0, |h| h.cluster_id),
                                term,
                                leader_id: 0,
                                members,
                            });
                            break;
                        }
                    }
                    last_err = format!("FetchCluster on '{url}': {e}");
                }
                Ok(Err(e)) => last_err = format!("FetchCluster on '{url}': {e}"),
                Err(_) => last_err = format!("FetchCluster timeout on '{url}'"),
            }
        }

        if let Some(ch) = auth_probe_channel {
            let mut ac = AuthClient::new(ch);
            if let Ok(Ok(st)) = tokio::time::timeout(
                Duration::from_secs(2),
                ac.auth_status(etcdserverpb::AuthStatusRequest {}),
            )
            .await
            {
                self.backend_auth_enabled
                    .store(st.into_inner().enabled, Ordering::Release);
            } else if self
                .backend_tls_reloader
                .as_ref()
                .and_then(|r| r.cert_cn())
                .is_some()
            {
                self.backend_auth_enabled.store(true, Ordering::Release);
            }
        }

        let Some(cluster) = fetched else {
            return Err(format!(
                "unable to discover kvox cluster topology: {last_err}"
            ));
        };

        let total_voters = cluster.members.len();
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
            total_voters: total_voters.max(new_members.len()),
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

    pub(crate) fn trigger_topology_refresh(&self) {
        self.refresh_notify.notify_one();
    }

    pub(crate) fn all_members_for_watch(&self) -> Vec<BackendMember> {
        let topo = self.snapshot_topo();
        if topo.members.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(topo.members.len());
        // Prefer nearest / lowest-latency members, keeping all members available for failover.
        let mut ordered = topo.members.clone();
        ordered.sort_by_key(|m| (m.one_way_ms, m.id != topo.leader_id, m.id));
        out.extend(ordered);
        out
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
            let reachable = topo.members.len();
            if reachable == 0 {
                continue;
            }
            // Safety Invariant: compute CURP `fast_quorum` strictly over ALL voting members
            // in the cluster (`topo.total_voters`), NEVER the reachable subset!
            let total_voters = topo.total_voters.max(reachable);
            let fast_quorum = kvox_consensus::curp_fast_quorum(total_voters);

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
            let mut leader_node_id: Option<u64> = None;
            let mut leader_term: Option<u64> = None;
            let mut leader_fast_ok = false;
            let mut leader_result: Option<curppb::curp_propose_response::Result> = None;
            let mut witness_ok_by_node: FxHashMap<u64, u64> = FxHashMap::default();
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
                            leader_node_id = Some(body.node_id);
                            leader_term = Some(body.term);
                            leader_fast_ok = body.fast_ok && !body.conflict;
                            leader_result = body.result;
                        } else if body.fast_ok && !body.conflict && body.node_id != 0 {
                            witness_ok_by_node.insert(body.node_id, body.term);
                        }

                        if leader_fast_ok && !saw_conflict {
                            if let (Some(lt), Some(ref _res)) = (leader_term, &leader_result) {
                                let matching_witnesses = witness_ok_by_node
                                    .iter()
                                    .filter(|(&nid, &t)| t == lt && Some(nid) != leader_node_id)
                                    .count();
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
                Err(st) if is_retryable_failover(&st) => continue,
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
}

/// Typed `tonic` gRPC service layer backing `kvox proxy`, delegating every RPC through
/// [`ProxyEngine`] with consistent `--backend-cert` CN isolation and optional CURP 1-RTT.
#[derive(Clone)]
struct ProxyGrpcService {
    engine: Arc<ProxyEngine>,
}

impl ProxyGrpcService {
    fn new(engine: Arc<ProxyEngine>) -> Self {
        Self { engine }
    }

    fn resolve_token<T>(
        &self,
        req: &Request<T>,
        is_authenticate: bool,
    ) -> Result<Option<String>, Status> {
        let auth_token = req
            .metadata()
            .get("token")
            .or_else(|| req.metadata().get("authorization"))
            .and_then(|v| v.to_str().ok());
        let client_cn = req.extensions().get::<PeerCertCn>().map(|c| c.0.as_ref());
        self.engine
            .resolve_backend_token(is_authenticate, auth_token, client_cn)
    }

    async fn forward_unary<Req, Resp, F, Fut>(
        &self,
        request: Request<Req>,
        is_authenticate: bool,
        nearest: bool,
        mut call: F,
    ) -> Result<Response<Resp>, Status>
    where
        Req: Clone,
        F: FnMut(Channel, Request<Req>) -> Fut,
        Fut: std::future::Future<Output = Result<Response<Resp>, Status>>,
    {
        let tok = self.resolve_token(&request, is_authenticate)?;
        self.engine
            .metrics
            .forwarded_unary_total
            .fetch_add(1, Ordering::Relaxed);
        let msg = request.into_inner();
        self.engine
            .call_with_failover(nearest, |m| {
                let r = with_token(msg.clone(), tok.as_deref());
                call(m.channel, r)
            })
            .await
    }

    fn kv_client(ch: Channel) -> KvClient<Channel> {
        KvClient::new(ch)
            .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
            .max_encoding_message_size(MAX_FORWARD_MSG_BYTES)
    }
}

#[tonic::async_trait]
impl Kv for ProxyGrpcService {
    type RangeStreamStream =
        Pin<Box<dyn Stream<Item = Result<etcdserverpb::RangeStreamResponse, Status>> + Send>>;

    async fn range(
        &self,
        request: Request<etcdserverpb::RangeRequest>,
    ) -> Result<Response<etcdserverpb::RangeResponse>, Status> {
        let nearest = request.get_ref().serializable;
        self.forward_unary(request, false, nearest, |ch, r| async move {
            Self::kv_client(ch).range(r).await
        })
        .await
    }

    async fn range_stream(
        &self,
        request: Request<etcdserverpb::RangeRequest>,
    ) -> Result<Response<Self::RangeStreamStream>, Status> {
        let tok = self.resolve_token(&request, false)?;
        self.engine
            .metrics
            .forwarded_stream_total
            .fetch_add(1, Ordering::Relaxed);
        let msg = request.into_inner();
        let nearest = msg.serializable;
        let resp = self
            .engine
            .call_with_failover(nearest, |m| {
                let r = with_token(msg.clone(), tok.as_deref());
                async move { Self::kv_client(m.channel).range_stream(r).await }
            })
            .await?;
        let mut backend = resp.into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Some(item) = backend.next().await {
                if tx.send(item).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn put(
        &self,
        request: Request<etcdserverpb::PutRequest>,
    ) -> Result<Response<etcdserverpb::PutResponse>, Status> {
        let tok = self.resolve_token(&request, false)?;
        let req = request.into_inner();
        if self.engine.disable_curp {
            self.engine
                .metrics
                .direct_write_total
                .fetch_add(1, Ordering::Relaxed);
            return self
                .engine
                .call_with_failover(false, |m| {
                    let r = with_token(req.clone(), tok.as_deref());
                    async move { Self::kv_client(m.channel).put(r).await }
                })
                .await;
        }
        match self
            .engine
            .execute_curp_cmd(curppb::curp_propose_request::Cmd::Put(req), tok.as_deref())
            .await?
        {
            curppb::curp_propose_response::Result::Put(pr) => Ok(Response::new(pr)),
            _ => Err(Status::internal("unexpected CURP response for Put")),
        }
    }

    async fn delete_range(
        &self,
        request: Request<etcdserverpb::DeleteRangeRequest>,
    ) -> Result<Response<etcdserverpb::DeleteRangeResponse>, Status> {
        let tok = self.resolve_token(&request, false)?;
        let req = request.into_inner();
        if self.engine.disable_curp {
            self.engine
                .metrics
                .direct_write_total
                .fetch_add(1, Ordering::Relaxed);
            return self
                .engine
                .call_with_failover(false, |m| {
                    let r = with_token(req.clone(), tok.as_deref());
                    async move { Self::kv_client(m.channel).delete_range(r).await }
                })
                .await;
        }
        match self
            .engine
            .execute_curp_cmd(
                curppb::curp_propose_request::Cmd::DeleteRange(req),
                tok.as_deref(),
            )
            .await?
        {
            curppb::curp_propose_response::Result::DeleteRange(dr) => Ok(Response::new(dr)),
            _ => Err(Status::internal("unexpected CURP response for DeleteRange")),
        }
    }

    async fn txn(
        &self,
        request: Request<etcdserverpb::TxnRequest>,
    ) -> Result<Response<etcdserverpb::TxnResponse>, Status> {
        let tok = self.resolve_token(&request, false)?;
        let req = request.into_inner();
        let is_readonly = TxnCmd::from_proto(req.clone()).is_readonly();
        if self.engine.disable_curp || is_readonly {
            self.engine
                .metrics
                .forwarded_unary_total
                .fetch_add(1, Ordering::Relaxed);
            return self
                .engine
                .call_with_failover(false, |m| {
                    let r = with_token(req.clone(), tok.as_deref());
                    async move { Self::kv_client(m.channel).txn(r).await }
                })
                .await;
        }
        match self
            .engine
            .execute_curp_cmd(curppb::curp_propose_request::Cmd::Txn(req), tok.as_deref())
            .await?
        {
            curppb::curp_propose_response::Result::Txn(tr) => Ok(Response::new(tr)),
            _ => Err(Status::internal("unexpected CURP response for Txn")),
        }
    }

    async fn compact(
        &self,
        request: Request<etcdserverpb::CompactionRequest>,
    ) -> Result<Response<etcdserverpb::CompactionResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            Self::kv_client(ch).compact(r).await
        })
        .await
    }
}

#[tonic::async_trait]
impl Watch for ProxyGrpcService {
    type WatchStream =
        Pin<Box<dyn Stream<Item = Result<etcdserverpb::WatchResponse, Status>> + Send>>;

    async fn watch(
        &self,
        request: Request<Streaming<etcdserverpb::WatchRequest>>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let tok = self.resolve_token(&request, false)?;
        let client_cn = request
            .extensions()
            .get::<PeerCertCn>()
            .map(|c| c.0.to_string());
        let principal = match tok {
            Some(ref t) => crate::proxy_watch::WatchPrincipal::Token(t.clone()),
            None => crate::proxy_watch::WatchPrincipal::CertCn(client_cn),
        };
        self.engine
            .metrics
            .forwarded_stream_total
            .fetch_add(1, Ordering::Relaxed);
        let stream = crate::proxy_watch::WatchCoalescer::handle_downstream_stream(
            Arc::clone(&self.engine),
            principal,
            tok,
            request.into_inner(),
        );
        Ok(Response::new(stream))
    }
}

#[tonic::async_trait]
impl Lease for ProxyGrpcService {
    type LeaseKeepAliveStream =
        Pin<Box<dyn Stream<Item = Result<etcdserverpb::LeaseKeepAliveResponse, Status>> + Send>>;

    async fn lease_grant(
        &self,
        request: Request<etcdserverpb::LeaseGrantRequest>,
    ) -> Result<Response<etcdserverpb::LeaseGrantResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            LeaseClient::new(ch).lease_grant(r).await
        })
        .await
    }

    async fn lease_revoke(
        &self,
        request: Request<etcdserverpb::LeaseRevokeRequest>,
    ) -> Result<Response<etcdserverpb::LeaseRevokeResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            LeaseClient::new(ch).lease_revoke(r).await
        })
        .await
    }

    async fn lease_keep_alive(
        &self,
        request: Request<Streaming<etcdserverpb::LeaseKeepAliveRequest>>,
    ) -> Result<Response<Self::LeaseKeepAliveStream>, Status> {
        let tok = self.resolve_token(&request, false)?;
        self.engine
            .metrics
            .forwarded_stream_total
            .fetch_add(1, Ordering::Relaxed);
        let member = self.engine.pick_leader()?;
        let mut inbound = request.into_inner();
        let (req_tx, req_rx) = mpsc::channel::<etcdserverpb::LeaseKeepAliveRequest>(64);
        let mut lc = LeaseClient::new(member.channel);
        let mut backend_stream = lc
            .lease_keep_alive(with_token(ReceiverStream::new(req_rx), tok.as_deref()))
            .await?
            .into_inner();

        let (out_tx, out_rx) = mpsc::channel(32);
        let pump_in = tokio::spawn(async move {
            while let Some(item) = inbound.next().await {
                match item {
                    Ok(req) => {
                        if req_tx.send(req).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        tokio::spawn(async move {
            while let Some(item) = backend_stream.next().await {
                if out_tx.send(item).await.is_err() {
                    break;
                }
            }
            pump_in.abort();
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }

    async fn lease_time_to_live(
        &self,
        request: Request<etcdserverpb::LeaseTimeToLiveRequest>,
    ) -> Result<Response<etcdserverpb::LeaseTimeToLiveResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            LeaseClient::new(ch).lease_time_to_live(r).await
        })
        .await
    }

    async fn lease_leases(
        &self,
        request: Request<etcdserverpb::LeaseLeasesRequest>,
    ) -> Result<Response<etcdserverpb::LeaseLeasesResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            LeaseClient::new(ch).lease_leases(r).await
        })
        .await
    }
}

#[tonic::async_trait]
impl Maintenance for ProxyGrpcService {
    type SnapshotStream =
        Pin<Box<dyn Stream<Item = Result<etcdserverpb::SnapshotResponse, Status>> + Send>>;

    async fn alarm(
        &self,
        request: Request<etcdserverpb::AlarmRequest>,
    ) -> Result<Response<etcdserverpb::AlarmResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            MaintenanceClient::new(ch).alarm(r).await
        })
        .await
    }

    async fn status(
        &self,
        request: Request<etcdserverpb::StatusRequest>,
    ) -> Result<Response<etcdserverpb::StatusResponse>, Status> {
        self.forward_unary(request, false, true, |ch, r| async move {
            MaintenanceClient::new(ch).status(r).await
        })
        .await
    }

    async fn defragment(
        &self,
        request: Request<etcdserverpb::DefragmentRequest>,
    ) -> Result<Response<etcdserverpb::DefragmentResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            MaintenanceClient::new(ch).defragment(r).await
        })
        .await
    }

    async fn hash(
        &self,
        request: Request<etcdserverpb::HashRequest>,
    ) -> Result<Response<etcdserverpb::HashResponse>, Status> {
        self.forward_unary(request, false, true, |ch, r| async move {
            MaintenanceClient::new(ch).hash(r).await
        })
        .await
    }

    async fn hash_kv(
        &self,
        request: Request<etcdserverpb::HashKvRequest>,
    ) -> Result<Response<etcdserverpb::HashKvResponse>, Status> {
        self.forward_unary(request, false, true, |ch, r| async move {
            MaintenanceClient::new(ch).hash_kv(r).await
        })
        .await
    }

    async fn snapshot(
        &self,
        request: Request<etcdserverpb::SnapshotRequest>,
    ) -> Result<Response<Self::SnapshotStream>, Status> {
        let tok = self.resolve_token(&request, false)?;
        self.engine
            .metrics
            .forwarded_stream_total
            .fetch_add(1, Ordering::Relaxed);
        let member = self.engine.pick_leader()?;
        let mut mc = MaintenanceClient::new(member.channel)
            .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
            .max_encoding_message_size(MAX_FORWARD_MSG_BYTES);
        let mut backend = mc
            .snapshot(with_token(request.into_inner(), tok.as_deref()))
            .await?
            .into_inner();
        let (out_tx, out_rx) = mpsc::channel(16);
        tokio::spawn(async move {
            while let Some(item) = backend.next().await {
                if out_tx.send(item).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }

    async fn move_leader(
        &self,
        request: Request<etcdserverpb::MoveLeaderRequest>,
    ) -> Result<Response<etcdserverpb::MoveLeaderResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            MaintenanceClient::new(ch).move_leader(r).await
        })
        .await
    }

    async fn downgrade(
        &self,
        request: Request<etcdserverpb::DowngradeRequest>,
    ) -> Result<Response<etcdserverpb::DowngradeResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            MaintenanceClient::new(ch).downgrade(r).await
        })
        .await
    }
}

#[tonic::async_trait]
impl Cluster for ProxyGrpcService {
    async fn member_add(
        &self,
        request: Request<etcdserverpb::MemberAddRequest>,
    ) -> Result<Response<etcdserverpb::MemberAddResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            ClusterClient::new(ch).member_add(r).await
        })
        .await
    }

    async fn member_remove(
        &self,
        request: Request<etcdserverpb::MemberRemoveRequest>,
    ) -> Result<Response<etcdserverpb::MemberRemoveResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            ClusterClient::new(ch).member_remove(r).await
        })
        .await
    }

    async fn member_update(
        &self,
        request: Request<etcdserverpb::MemberUpdateRequest>,
    ) -> Result<Response<etcdserverpb::MemberUpdateResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            ClusterClient::new(ch).member_update(r).await
        })
        .await
    }

    async fn member_list(
        &self,
        request: Request<etcdserverpb::MemberListRequest>,
    ) -> Result<Response<etcdserverpb::MemberListResponse>, Status> {
        self.forward_unary(request, false, true, |ch, r| async move {
            ClusterClient::new(ch).member_list(r).await
        })
        .await
    }

    async fn member_promote(
        &self,
        request: Request<etcdserverpb::MemberPromoteRequest>,
    ) -> Result<Response<etcdserverpb::MemberPromoteResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            ClusterClient::new(ch).member_promote(r).await
        })
        .await
    }
}

#[tonic::async_trait]
impl Auth for ProxyGrpcService {
    async fn auth_enable(
        &self,
        request: Request<etcdserverpb::AuthEnableRequest>,
    ) -> Result<Response<etcdserverpb::AuthEnableResponse>, Status> {
        let resp = self
            .forward_unary(request, false, false, |ch, r| async move {
                AuthClient::new(ch).auth_enable(r).await
            })
            .await?;
        self.engine
            .backend_auth_enabled
            .store(true, Ordering::Release);
        Ok(resp)
    }

    async fn auth_disable(
        &self,
        request: Request<etcdserverpb::AuthDisableRequest>,
    ) -> Result<Response<etcdserverpb::AuthDisableResponse>, Status> {
        let resp = self
            .forward_unary(request, false, false, |ch, r| async move {
                AuthClient::new(ch).auth_disable(r).await
            })
            .await?;
        self.engine
            .backend_auth_enabled
            .store(false, Ordering::Release);
        Ok(resp)
    }

    async fn auth_status(
        &self,
        request: Request<etcdserverpb::AuthStatusRequest>,
    ) -> Result<Response<etcdserverpb::AuthStatusResponse>, Status> {
        self.forward_unary(request, false, true, |ch, r| async move {
            AuthClient::new(ch).auth_status(r).await
        })
        .await
    }

    async fn authenticate(
        &self,
        request: Request<etcdserverpb::AuthenticateRequest>,
    ) -> Result<Response<etcdserverpb::AuthenticateResponse>, Status> {
        self.forward_unary(request, true, true, |ch, r| async move {
            AuthClient::new(ch).authenticate(r).await
        })
        .await
    }

    async fn user_add(
        &self,
        request: Request<etcdserverpb::AuthUserAddRequest>,
    ) -> Result<Response<etcdserverpb::AuthUserAddResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            AuthClient::new(ch).user_add(r).await
        })
        .await
    }

    async fn user_get(
        &self,
        request: Request<etcdserverpb::AuthUserGetRequest>,
    ) -> Result<Response<etcdserverpb::AuthUserGetResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            AuthClient::new(ch).user_get(r).await
        })
        .await
    }

    async fn user_list(
        &self,
        request: Request<etcdserverpb::AuthUserListRequest>,
    ) -> Result<Response<etcdserverpb::AuthUserListResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            AuthClient::new(ch).user_list(r).await
        })
        .await
    }

    async fn user_delete(
        &self,
        request: Request<etcdserverpb::AuthUserDeleteRequest>,
    ) -> Result<Response<etcdserverpb::AuthUserDeleteResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            AuthClient::new(ch).user_delete(r).await
        })
        .await
    }

    async fn user_change_password(
        &self,
        request: Request<etcdserverpb::AuthUserChangePasswordRequest>,
    ) -> Result<Response<etcdserverpb::AuthUserChangePasswordResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            AuthClient::new(ch).user_change_password(r).await
        })
        .await
    }

    async fn user_grant_role(
        &self,
        request: Request<etcdserverpb::AuthUserGrantRoleRequest>,
    ) -> Result<Response<etcdserverpb::AuthUserGrantRoleResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            AuthClient::new(ch).user_grant_role(r).await
        })
        .await
    }

    async fn user_revoke_role(
        &self,
        request: Request<etcdserverpb::AuthUserRevokeRoleRequest>,
    ) -> Result<Response<etcdserverpb::AuthUserRevokeRoleResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            AuthClient::new(ch).user_revoke_role(r).await
        })
        .await
    }

    async fn role_add(
        &self,
        request: Request<etcdserverpb::AuthRoleAddRequest>,
    ) -> Result<Response<etcdserverpb::AuthRoleAddResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            AuthClient::new(ch).role_add(r).await
        })
        .await
    }

    async fn role_get(
        &self,
        request: Request<etcdserverpb::AuthRoleGetRequest>,
    ) -> Result<Response<etcdserverpb::AuthRoleGetResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            AuthClient::new(ch).role_get(r).await
        })
        .await
    }

    async fn role_list(
        &self,
        request: Request<etcdserverpb::AuthRoleListRequest>,
    ) -> Result<Response<etcdserverpb::AuthRoleListResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            AuthClient::new(ch).role_list(r).await
        })
        .await
    }

    async fn role_delete(
        &self,
        request: Request<etcdserverpb::AuthRoleDeleteRequest>,
    ) -> Result<Response<etcdserverpb::AuthRoleDeleteResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            AuthClient::new(ch).role_delete(r).await
        })
        .await
    }

    async fn role_grant_permission(
        &self,
        request: Request<etcdserverpb::AuthRoleGrantPermissionRequest>,
    ) -> Result<Response<etcdserverpb::AuthRoleGrantPermissionResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            AuthClient::new(ch).role_grant_permission(r).await
        })
        .await
    }

    async fn role_revoke_permission(
        &self,
        request: Request<etcdserverpb::AuthRoleRevokePermissionRequest>,
    ) -> Result<Response<etcdserverpb::AuthRoleRevokePermissionResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            AuthClient::new(ch).role_revoke_permission(r).await
        })
        .await
    }
}

#[tonic::async_trait]
impl Curp for ProxyGrpcService {
    async fn propose(
        &self,
        request: Request<curppb::CurpProposeRequest>,
    ) -> Result<Response<curppb::CurpProposeResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            CurpClient::new(ch)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES)
                .propose(r)
                .await
        })
        .await
    }

    async fn wait_synced(
        &self,
        request: Request<curppb::CurpWaitSyncedRequest>,
    ) -> Result<Response<curppb::CurpWaitSyncedResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            CurpClient::new(ch)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES)
                .wait_synced(r)
                .await
        })
        .await
    }

    async fn fetch_cluster(
        &self,
        request: Request<curppb::FetchClusterRequest>,
    ) -> Result<Response<curppb::FetchClusterResponse>, Status> {
        self.forward_unary(request, false, true, |ch, r| async move {
            CurpClient::new(ch).fetch_cluster(r).await
        })
        .await
    }
}

#[tonic::async_trait]
impl Health for ProxyGrpcService {
    type WatchStream =
        Pin<Box<dyn Stream<Item = Result<healthpb::HealthCheckResponse, Status>> + Send>>;

    async fn check(
        &self,
        request: Request<healthpb::HealthCheckRequest>,
    ) -> Result<Response<healthpb::HealthCheckResponse>, Status> {
        self.forward_unary(request, false, true, |ch, r| async move {
            HealthClient::new(ch).check(r).await
        })
        .await
    }

    async fn watch(
        &self,
        request: Request<healthpb::HealthCheckRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let tok = self.resolve_token(&request, false)?;
        let msg = request.into_inner();
        let resp = self
            .engine
            .call_with_failover(true, |m| {
                let r = with_token(msg.clone(), tok.as_deref());
                async move { HealthClient::new(m.channel).watch(r).await }
            })
            .await?;
        Ok(Response::new(Box::pin(resp.into_inner())))
    }
}

#[tonic::async_trait]
impl Lock for ProxyGrpcService {
    async fn lock(
        &self,
        request: Request<v3lockpb::LockRequest>,
    ) -> Result<Response<v3lockpb::LockResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            LockClient::new(ch)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES)
                .lock(r)
                .await
        })
        .await
    }

    async fn unlock(
        &self,
        request: Request<v3lockpb::UnlockRequest>,
    ) -> Result<Response<v3lockpb::UnlockResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            LockClient::new(ch)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES)
                .unlock(r)
                .await
        })
        .await
    }
}

#[tonic::async_trait]
impl Election for ProxyGrpcService {
    type ObserveStream =
        Pin<Box<dyn Stream<Item = Result<v3electionpb::LeaderResponse, Status>> + Send>>;

    async fn campaign(
        &self,
        request: Request<v3electionpb::CampaignRequest>,
    ) -> Result<Response<v3electionpb::CampaignResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            ElectionClient::new(ch)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES)
                .campaign(r)
                .await
        })
        .await
    }

    async fn proclaim(
        &self,
        request: Request<v3electionpb::ProclaimRequest>,
    ) -> Result<Response<v3electionpb::ProclaimResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            ElectionClient::new(ch)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES)
                .proclaim(r)
                .await
        })
        .await
    }

    async fn leader(
        &self,
        request: Request<v3electionpb::LeaderRequest>,
    ) -> Result<Response<v3electionpb::LeaderResponse>, Status> {
        self.forward_unary(request, false, true, |ch, r| async move {
            ElectionClient::new(ch)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES)
                .leader(r)
                .await
        })
        .await
    }

    async fn observe(
        &self,
        request: Request<v3electionpb::LeaderRequest>,
    ) -> Result<Response<Self::ObserveStream>, Status> {
        let tok = self.resolve_token(&request, false)?;
        let msg = request.into_inner();
        let resp = self
            .engine
            .call_with_failover(false, |m| {
                let r = with_token(msg.clone(), tok.as_deref());
                async move {
                    ElectionClient::new(m.channel)
                        .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                        .max_encoding_message_size(MAX_FORWARD_MSG_BYTES)
                        .observe(r)
                        .await
                }
            })
            .await?;
        Ok(Response::new(Box::pin(resp.into_inner())))
    }

    async fn resign(
        &self,
        request: Request<v3electionpb::ResignRequest>,
    ) -> Result<Response<v3electionpb::ResignResponse>, Status> {
        self.forward_unary(request, false, false, |ch, r| async move {
            ElectionClient::new(ch)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES)
                .resign(r)
                .await
        })
        .await
    }
}

fn build_proxy_routes(svc: ProxyGrpcService) -> Routes {
    let mut builder = Routes::builder();
    builder
        .add_service(
            KvServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            WatchServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            LeaseServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            MaintenanceServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            ClusterServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            AuthServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            CurpServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            HealthServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            LockServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            ElectionServer::new(svc)
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        );
    builder.routes()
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

pub(crate) fn with_token<T>(msg: T, token: Option<&str>) -> Request<T> {
    let mut req = Request::new(msg);
    if let Some(tok) = token {
        if let Ok(val) = MetadataValue::try_from(tok) {
            req.metadata_mut().insert("token", val);
        }
    }
    req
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

    let engine = ProxyEngine::connect(&cfg).await?;
    engine.spawn_topology_refresher(cfg.topology_refresh_ms, shutdown.clone());

    let reload_eng = Arc::clone(&engine);
    let on_backend_reload: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        reload_eng.on_backend_tls_reloaded();
    });
    spawn_tls_hot_reloader_with_backend(
        tls_acceptor.clone(),
        None,
        None,
        engine.backend_tls_reloader(),
        Duration::from_secs(cfg.tls_reload_interval_secs),
        None,
        Some(on_backend_reload),
        None,
        shutdown.clone(),
    );

    if let Some(maddr) = cfg.metrics_addr {
        let eng = Arc::clone(&engine);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            serve_proxy_metrics_http(maddr, eng, sd).await;
        });
    }

    tracing::info!(
        listen_addr = %cfg.listen_addr,
        members = engine.member_count(),
        leader_id = engine.leader_id(),
        curp_enabled = !cfg.disable_curp,
        inbound_tls = tls_acceptor.is_some(),
        backend_tls = cfg.backend_tls.is_configured(),
        "kvox proxy listening (hyper/h2/tonic)"
    );

    let probe_eng = Arc::clone(&engine);
    let http_probe: HttpProbeFn = Arc::new(move |path: &str| {
        match path {
        "/health" => {
            if probe_eng.leader_id() != 0 {
                (
                    StatusCode::OK,
                    "application/json",
                    "{\"health\":\"true\",\"reason\":\"\"}\n".to_string(),
                )
            } else {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    "{\"health\":\"false\",\"reason\":\"no leader\"}\n".to_string(),
                )
            }
        }
        "/livez" => (StatusCode::OK, "text/plain", "ok\n".to_string()),
        "/readyz" => {
            if probe_eng.leader_id() != 0 {
                (StatusCode::OK, "text/plain", "ok\n".to_string())
            } else {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "text/plain",
                    "not ready\n".to_string(),
                )
            }
        }
        "/version" => (
            StatusCode::OK,
            "application/json",
            format!(
                "{{\"etcdserver\":\"{ETCD_COMPAT_VERSION}\",\"etcdcluster\":\"3.7.0\",\"storage\":\"3.7.0\"}}\n"
            ),
        ),
        "/metrics" => (
            StatusCode::OK,
            "text/plain; version=0.0.4",
            probe_eng
                .metrics
                .render_prometheus(probe_eng.leader_id(), probe_eng.member_count()),
        ),
        _ => (
            StatusCode::NOT_FOUND,
            "text/plain",
            "404 page not found\n".to_string(),
        ),
    }
    });

    let leader_eng = Arc::clone(&engine);
    let has_leader: Arc<dyn Fn() -> bool + Send + Sync> =
        Arc::new(move || leader_eng.leader_id() != 0);

    let routes = build_proxy_routes(ProxyGrpcService::new(engine));
    serve_hyper_grpc(
        cfg.listen_addr,
        routes,
        http_probe,
        tls_acceptor,
        cfg.client_tls.client_cert_auth,
        2048,
        None,
        Some(has_leader),
        None,
        None,
        None,
        MAX_FORWARD_MSG_BYTES,
        shutdown,
    )
    .await?;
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
                    let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
                        Ok(Ok(n)) if n > 0 => n,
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
    use bytes::Bytes;
    use kvox_proto::etcdserverpb::watch_client::WatchClient;
    use kvox_storage::SyncMode;

    async fn free_addr() -> SocketAddr {
        let s = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        s.local_addr().expect("local_addr")
    }

    #[tokio::test]
    async fn test_proxy_curp_1rtt_put_delete_txn_watch_and_failover() {
        let tmp = tempfile::tempdir().expect("tempdir");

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
                peer_addr: peer_addrs[i].into(),
                client_addr: client_addrs[i].into(),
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
                enable_curp: true,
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

        for _ in 0..100 {
            if nodes.iter().any(|n| n.is_leader()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(nodes.iter().any(|n| n.is_leader()));

        let pcfg = ProxyConfig {
            listen_addr: proxy_addr,
            endpoints: client_addrs.iter().map(|a| format!("http://{a}")).collect(),
            disable_curp: false,
            ..Default::default()
        };
        let p_sd = sd_rx.clone();
        let proxy_task = tokio::spawn(async move {
            let _ = run_proxy(pcfg, p_sd).await;
        });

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

        let del_resp = kv
            .delete_range(etcdserverpb::DeleteRangeRequest {
                key: Bytes::from_static(b"px/k1"),
                ..Default::default()
            })
            .await
            .expect("proxy delete")
            .into_inner();
        assert_eq!(del_resp.deleted, 1);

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

    #[tokio::test]
    async fn test_p0_proxy_curp_fast_quorum_uses_total_voters_not_reachable_subset() {
        assert!(
            ProxyConfig::default().disable_curp,
            "ProxyConfig::default() must disable CURP fast path unless explicitly opted in"
        );
        assert_eq!(kvox_consensus::curp_fast_quorum(1), 1);
        assert_eq!(kvox_consensus::curp_fast_quorum(2), 2);
        assert_eq!(kvox_consensus::curp_fast_quorum(3), 3);
        assert_eq!(kvox_consensus::curp_fast_quorum(5), 4);
        assert_eq!(kvox_consensus::curp_fast_quorum(7), 6);

        let peer_addrs = [free_addr().await, free_addr().await, free_addr().await];
        let client_addrs = [free_addr().await, free_addr().await, free_addr().await];
        let proxy_addr = free_addr().await;
        let peers: Vec<PeerSpec> = (0..3)
            .map(|i| PeerSpec {
                id: (i + 1) as u64,
                name: format!("q-kvox{}", i + 1),
                peer_addr: peer_addrs[i].into(),
                client_addr: client_addrs[i].into(),
            })
            .collect();

        let (sd_all_tx, sd_all_rx) = tokio_watch::channel(false);
        let (sd_n3_tx, sd_n3_rx) = tokio_watch::channel(false);
        let mut dirs = Vec::new();
        let mut nodes = Vec::new();
        let mut srv_tasks = Vec::new();

        for i in 0..3 {
            let dir = tempfile::tempdir().expect("tempdir");
            let cfg = ServerConfig {
                node_id: (i + 1) as u64,
                name: format!("q-kvox{}", i + 1),
                cluster_id: 902,
                listen_client_addr: client_addrs[i],
                listen_peer_addr: peer_addrs[i],
                data_dir: dir.path().to_path_buf(),
                peers: peers.clone(),
                wal_sync_mode: kvox_storage::SyncMode::None,
                election_timeout_min_ms: 150,
                election_timeout_max_ms: 300,
                heartbeat_interval_ms: 30,
                enable_curp: true,
                ..ServerConfig::default()
            };
            let rx = if i == 2 {
                sd_n3_rx.clone()
            } else {
                sd_all_rx.clone()
            };
            let node = KvoxNode::start(cfg, rx.clone()).expect("start node");
            let srv_node = Arc::clone(&node);
            let ca = client_addrs[i];
            srv_tasks.push(tokio::spawn(async move {
                let _ = serve_h2_grpc(ca, srv_node, None, rx).await;
            }));
            nodes.push(node);
            dirs.push(dir);
        }

        for _ in 0..100 {
            if nodes.iter().any(|n| n.is_leader()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(nodes.iter().any(|n| n.is_leader()));

        let _ = sd_n3_tx.send(true);
        let t3 = srv_tasks.pop().expect("t3");
        let _ = t3.await;
        drop(nodes.pop());
        tokio::time::sleep(Duration::from_millis(100)).await;

        for _ in 0..100 {
            if nodes.iter().any(|n| n.is_leader()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(nodes.iter().any(|n| n.is_leader()));

        let pcfg = ProxyConfig {
            listen_addr: proxy_addr,
            endpoints: vec![
                format!("http://{}", client_addrs[0]),
                format!("http://{}", client_addrs[1]),
            ],
            disable_curp: false,
            ..Default::default()
        };
        let engine = ProxyEngine::connect(&pcfg).await.expect("connect proxy");
        {
            let topo = engine.snapshot_topo();
            assert_eq!(
                topo.total_voters, 3,
                "total_voters must reflect all 3 cluster voters"
            );
            assert_eq!(
                topo.members.len(),
                2,
                "only 2 voters are currently reachable"
            );
        }
        let res = engine
            .execute_curp_cmd(
                curppb::curp_propose_request::Cmd::Put(etcdserverpb::PutRequest {
                    key: Bytes::from_static(b"degraded-quorum-key"),
                    value: Bytes::from_static(b"v"),
                    ..Default::default()
                }),
                None,
            )
            .await
            .expect("put must succeed via Raft slow path");
        assert!(matches!(res, curppb::curp_propose_response::Result::Put(_)));
        assert_eq!(
            engine.metrics.curp_fast_path_total.load(Ordering::Relaxed),
            0,
            "proxy MUST NOT fast-commit on 2/3 reachable nodes when total_voters=3 requires fast_quorum=3!"
        );
        assert!(
            engine.metrics.curp_slow_path_total.load(Ordering::Relaxed) >= 1,
            "proxy must cleanly fall back to Raft slow path WaitSynced when 1/3 node is down"
        );

        let _ = sd_all_tx.send(true);
        for t in srv_tasks {
            let _ = t.await;
        }
    }

    #[tokio::test]
    async fn test_p0_proxy_unauthenticated_client_cannot_inherit_backend_cert_cn() {
        use std::process::Command;

        let dir = tempfile::tempdir().expect("tempdir");
        let run_ssl = |args: &[&str]| {
            let out = Command::new("openssl")
                .args(args)
                .output()
                .expect("run openssl");
            assert!(
                out.status.success(),
                "openssl failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let p = |path: &std::path::Path| path.to_str().expect("utf8").to_string();

        let ca_key = dir.path().join("ca.key");
        let ca_crt = dir.path().join("ca.crt");
        let srv_key = dir.path().join("srv.key");
        let srv_csr = dir.path().join("srv.csr");
        let srv_crt = dir.path().join("srv.crt");
        let root_key = dir.path().join("root.key");
        let root_csr = dir.path().join("root.csr");
        let root_crt = dir.path().join("root.crt");
        let ext = dir.path().join("ext.cnf");
        std::fs::write(
            &ext,
            "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth,clientAuth\n",
        )
        .expect("write ext");

        run_ssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &p(&ca_key),
            "-out",
            &p(&ca_crt),
            "-days",
            "1",
            "-subj",
            "/CN=proxy-test-ca",
        ]);
        for (key, csr, crt, subj) in [
            (&srv_key, &srv_csr, &srv_crt, "/CN=127.0.0.1"),
            (&root_key, &root_csr, &root_crt, "/CN=root"),
        ] {
            run_ssl(&[
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                &p(key),
                "-out",
                &p(csr),
                "-subj",
                subj,
            ]);
            run_ssl(&[
                "x509",
                "-req",
                "-in",
                &p(csr),
                "-CA",
                &p(&ca_crt),
                "-CAkey",
                &p(&ca_key),
                "-CAcreateserial",
                "-out",
                &p(crt),
                "-days",
                "1",
                "-extfile",
                &p(&ext),
            ]);
        }

        let peer_addr = free_addr().await;
        let client_addr = free_addr().await;
        let proxy_addr = free_addr().await;
        let (sd_tx, sd_rx) = tokio_watch::channel(false);

        let backend_client_tls = TlsConfig {
            cert_file: Some(srv_crt),
            key_file: Some(srv_key),
            trusted_ca_file: Some(ca_crt.clone()),
            client_cert_auth: true,
        };
        let node_cfg = ServerConfig {
            node_id: 1,
            name: "n1".into(),
            cluster_id: 1,
            data_dir: dir.path().join("n1"),
            listen_client_addr: client_addr,
            listen_peer_addr: peer_addr,
            advertise_client_urls: vec![format!("https://{client_addr}")],
            advertise_peer_urls: vec![format!("http://{peer_addr}")],
            peers: vec![PeerSpec {
                id: 1,
                name: "n1".into(),
                peer_addr: peer_addr.into(),
                client_addr: client_addr.into(),
            }],
            wal_sync_mode: kvox_storage::SyncMode::None,
            wal_segment_size: 4 * 1024 * 1024,
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            heartbeat_interval_ms: 30,
            client_tls: backend_client_tls.clone(),
            ..ServerConfig::default()
        };
        let node = KvoxNode::start(node_cfg, sd_rx.clone()).expect("start mTLS backend node");
        let acc = ReloadableTlsAcceptor::new("test-client", backend_client_tls, &[b"h2"])
            .expect("acceptor")
            .expect("some acceptor");
        let srv_node = Arc::clone(&node);
        let srv_sd = sd_rx.clone();
        let srv_task = tokio::spawn(async move {
            let _ = serve_h2_grpc(client_addr, srv_node, Some(acc), srv_sd).await;
        });

        for _ in 0..100 {
            if node.is_leader() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(node.is_leader());

        let svc = crate::grpc::GrpcService::new(Arc::clone(&node));
        use kvox_proto::etcdserverpb::auth_server::Auth as AuthTrait;
        use kvox_proto::etcdserverpb::kv_server::Kv as KvTrait;
        svc.user_add(Request::new(etcdserverpb::AuthUserAddRequest {
            name: "root".into(),
            password: "rootpass".into(),
            ..Default::default()
        }))
        .await
        .expect("add root");
        svc.role_add(Request::new(etcdserverpb::AuthRoleAddRequest {
            name: "root".into(),
        }))
        .await
        .expect("add root role");
        svc.user_grant_role(Request::new(etcdserverpb::AuthUserGrantRoleRequest {
            user: "root".into(),
            role: "root".into(),
        }))
        .await
        .expect("grant root");
        svc.user_add(Request::new(etcdserverpb::AuthUserAddRequest {
            name: "alice".into(),
            password: "alicepass".into(),
            ..Default::default()
        }))
        .await
        .expect("add alice");
        svc.role_add(Request::new(etcdserverpb::AuthRoleAddRequest {
            name: "app-rw".into(),
        }))
        .await
        .expect("add app-rw");
        svc.role_grant_permission(Request::new(etcdserverpb::AuthRoleGrantPermissionRequest {
            name: "app-rw".into(),
            perm: Some(kvox_proto::authpb::Permission {
                perm_type: kvox_proto::authpb::permission::Type::Readwrite as i32,
                key: b"/app/".to_vec().into(),
                range_end: b"/app0".to_vec().into(),
            }),
        }))
        .await
        .expect("grant /app/");
        svc.user_grant_role(Request::new(etcdserverpb::AuthUserGrantRoleRequest {
            user: "alice".into(),
            role: "app-rw".into(),
        }))
        .await
        .expect("grant alice app-rw");
        svc.put(Request::new(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"/secret/flag"),
            value: Bytes::from_static(b"top-secret"),
            ..Default::default()
        }))
        .await
        .expect("seed secret");
        svc.auth_enable(Request::new(etcdserverpb::AuthEnableRequest {}))
            .await
            .expect("enable auth");

        let pcfg = ProxyConfig {
            listen_addr: proxy_addr,
            endpoints: vec![format!("https://{client_addr}")],
            backend_tls: TlsConfig {
                cert_file: Some(root_crt),
                key_file: Some(root_key),
                trusted_ca_file: Some(ca_crt),
                client_cert_auth: false,
            },
            disable_curp: true,
            ..Default::default()
        };
        let proxy_sd = sd_rx.clone();
        let proxy_task = tokio::spawn(async move {
            let _ = run_proxy(pcfg, proxy_sd).await;
        });

        let ch = loop {
            match Endpoint::from_shared(format!("http://{proxy_addr}"))
                .expect("uri")
                .connect()
                .await
            {
                Ok(c) => break c,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };

        let mut kvc = KvClient::new(ch.clone());
        let unauth_range = kvc
            .range(etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"/secret/flag"),
                ..Default::default()
            })
            .await;
        assert!(
            unauth_range.is_err(),
            "unauthenticated proxy client MUST NOT inherit backend-cert CN=root for Range!"
        );
        assert_eq!(unauth_range.unwrap_err().code(), Code::Unauthenticated);

        let unauth_put = kvc
            .put(etcdserverpb::PutRequest {
                key: Bytes::from_static(b"/secret/pwn"),
                value: Bytes::from_static(b"bad"),
                ..Default::default()
            })
            .await;
        assert!(
            unauth_put.is_err(),
            "unauthenticated proxy client MUST NOT inherit backend-cert CN=root for Put!"
        );

        let mut ac = AuthClient::new(ch.clone());
        let alice_tok = ac
            .authenticate(etcdserverpb::AuthenticateRequest {
                name: "alice".into(),
                password: "alicepass".into(),
            })
            .await
            .expect("alice authenticate via proxy")
            .into_inner()
            .token;

        let ok_put = kvc
            .put(with_token(
                etcdserverpb::PutRequest {
                    key: Bytes::from_static(b"/app/ok"),
                    value: Bytes::from_static(b"yes"),
                    ..Default::default()
                },
                Some(&alice_tok),
            ))
            .await;
        assert!(ok_put.is_ok(), "alice token should write /app/ok");

        let denied_secret = kvc
            .range(with_token(
                etcdserverpb::RangeRequest {
                    key: Bytes::from_static(b"/secret/flag"),
                    ..Default::default()
                },
                Some(&alice_tok),
            ))
            .await;
        assert!(denied_secret.is_err());
        assert_eq!(denied_secret.unwrap_err().code(), Code::PermissionDenied);

        let _ = sd_tx.send(true);
        let _ = proxy_task.await;
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_proxy_watch_coalescing_1000_watchers_compression_and_zero_loss() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let client_addr = free_addr().await;
        let peer_addr = free_addr().await;
        let proxy_addr = free_addr().await;

        let (sd_tx, sd_rx) = tokio_watch::channel(false);
        let cfg = ServerConfig {
            node_id: 1,
            name: "wc-1".into(),
            cluster_id: 77,
            listen_client_addr: client_addr,
            listen_peer_addr: peer_addr,
            data_dir: tmp.path().join("n1"),
            peers: vec![PeerSpec {
                id: 1,
                name: "wc-1".into(),
                peer_addr: peer_addr.into(),
                client_addr: client_addr.into(),
            }],
            wal_sync_mode: SyncMode::None,
            wal_segment_size: 4 * 1024 * 1024,
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            heartbeat_interval_ms: 30,
            ..ServerConfig::default()
        };
        let node = KvoxNode::start(cfg, sd_rx.clone()).expect("start node");
        let srv_node = Arc::clone(&node);
        let srv_sd = sd_rx.clone();
        let srv_task = tokio::spawn(async move {
            let _ = serve_h2_grpc(client_addr, srv_node, None, srv_sd).await;
        });
        for _ in 0..100 {
            if node.is_leader() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(node.is_leader());

        let pcfg = ProxyConfig {
            listen_addr: proxy_addr,
            endpoints: vec![format!("http://{client_addr}")],
            disable_curp: true,
            ..Default::default()
        };
        let proxy_sd = sd_rx.clone();
        let proxy_task = tokio::spawn(async move {
            let _ = run_proxy(pcfg, proxy_sd).await;
        });

        // Open 20 HTTP/2 channels x 50 concurrent Watch streams = 1,000 downstream Watchers!
        const NUM_CONNS: usize = 20;
        const STREAMS_PER_CONN: usize = 50;
        const TOTAL_WATCHERS: usize = NUM_CONNS * STREAMS_PER_CONN;
        const NUM_EVENTS: usize = 15;

        let mut channels = Vec::with_capacity(NUM_CONNS);
        for _ in 0..NUM_CONNS {
            let ch = loop {
                match Endpoint::from_shared(format!("http://{proxy_addr}"))
                    .expect("uri")
                    .connect()
                    .await
                {
                    Ok(c) => break c,
                    Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                }
            };
            channels.push(ch);
        }

        let created_count = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(TOTAL_WATCHERS);
        for ch_ref in &channels {
            for _ in 0..STREAMS_PER_CONN {
                let ch = ch_ref.clone();
                let cc = Arc::clone(&created_count);
                handles.push(tokio::spawn(async move {
                    let (tx, rx) = mpsc::channel::<etcdserverpb::WatchRequest>(4);
                    tx.send(etcdserverpb::WatchRequest {
                        request_union: Some(
                            etcdserverpb::watch_request::RequestUnion::CreateRequest(
                                etcdserverpb::WatchCreateRequest {
                                    key: Bytes::from_static(b"/coalesce/"),
                                    range_end: Bytes::from_static(b"/coalesce0"),
                                    ..Default::default()
                                },
                            ),
                        ),
                    })
                    .await
                    .expect("send create");
                    let mut wc = WatchClient::new(ch);
                    let mut stream = wc
                        .watch(ReceiverStream::new(rx))
                        .await
                        .expect("open watch")
                        .into_inner();
                    let first = stream
                        .next()
                        .await
                        .expect("first resp")
                        .expect("created ok");
                    assert!(first.created && !first.canceled);
                    cc.fetch_add(1, Ordering::Release);

                    let mut received: Vec<(Bytes, i64)> = Vec::with_capacity(NUM_EVENTS);
                    let mut last_rev = 0i64;
                    while received.len() < NUM_EVENTS {
                        let resp = tokio::time::timeout(Duration::from_secs(15), stream.next())
                            .await
                            .expect("watch event timeout")
                            .expect("stream ended early")
                            .expect("watch resp ok");
                        for ev in resp.events {
                            let kv = ev.kv.expect("kv");
                            assert!(
                                kv.mod_revision > last_rev,
                                "out-of-order or duplicate event rev {} <= {}",
                                kv.mod_revision,
                                last_rev
                            );
                            last_rev = kv.mod_revision;
                            received.push((kv.key, kv.mod_revision));
                        }
                    }
                    drop(tx);
                    received
                }));
            }
        }

        // Wait until all 1,000 downstream watchers are created and active!
        for _ in 0..300 {
            if created_count.load(Ordering::Acquire) == TOTAL_WATCHERS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(created_count.load(Ordering::Acquire), TOTAL_WATCHERS);

        // HARD FAN-OUT COMPRESSION ASSERTION: 1,000 downstream watchers -> backend active watchers <= 5!
        let backend_active = node.metrics.watch_active_watchers.load(Ordering::Acquire);
        assert!(
            (1..=5).contains(&backend_active),
            "expected backend active watchers in 1..=5 for 1,000 coalesced downstream watchers, got {backend_active}"
        );

        // Write 15 ordered events through the proxy and verify 100% lossless ordered delivery to ALL 1,000 watchers!
        let mut kvc = KvClient::new(channels[0].clone());
        let mut expected_keys = Vec::with_capacity(NUM_EVENTS);
        for i in 0..NUM_EVENTS {
            let k = Bytes::from(format!("/coalesce/item-{i:02}"));
            expected_keys.push(k.clone());
            kvc.put(etcdserverpb::PutRequest {
                key: k,
                value: Bytes::from(format!("val-{i:02}")),
                ..Default::default()
            })
            .await
            .expect("put event");
        }

        for h in handles {
            let got = h.await.expect("watcher join");
            assert_eq!(got.len(), NUM_EVENTS);
            let got_keys: Vec<Bytes> = got.into_iter().map(|(k, _)| k).collect();
            assert_eq!(got_keys, expected_keys);
        }

        // Once all 1,000 downstream watchers drop, backend active watchers must drain back to 0!
        for _ in 0..100 {
            if node.metrics.watch_active_watchers.load(Ordering::Acquire) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            node.metrics.watch_active_watchers.load(Ordering::Acquire),
            0,
            "upstream watcher must cleanly close after last downstream subscriber leaves"
        );

        let _ = sd_tx.send(true);
        let _ = proxy_task.await;
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_proxy_watch_coalescing_rbac_isolation_compaction_and_failover() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // Start a 3-node cluster + proxy to verify BOTH RBAC isolation, compaction cancel, AND
        // zero-loss upstream failover resume (`last_rev + 1`) when a backend node dies!
        let mut peer_addrs = Vec::new();
        let mut client_addrs = Vec::new();
        for _ in 0..3 {
            peer_addrs.push(free_addr().await);
            client_addrs.push(free_addr().await);
        }
        let proxy_addr = free_addr().await;
        let peers: Vec<PeerSpec> = (0..3)
            .map(|i| PeerSpec {
                id: (i + 1) as u64,
                name: format!("wcf-{}", i + 1),
                peer_addr: peer_addrs[i].into(),
                client_addr: client_addrs[i].into(),
            })
            .collect();

        let mut node_sds = Vec::new();
        let mut nodes = Vec::new();
        let mut srv_tasks = Vec::new();
        for i in 0..3 {
            let (nsd_tx, nsd_rx) = tokio_watch::channel(false);
            let cfg = ServerConfig {
                node_id: (i + 1) as u64,
                name: format!("wcf-{}", i + 1),
                cluster_id: 88,
                listen_client_addr: client_addrs[i],
                listen_peer_addr: peer_addrs[i],
                data_dir: tmp.path().join(format!("n{}", i + 1)),
                peers: peers.clone(),
                wal_sync_mode: SyncMode::None,
                wal_segment_size: 4 * 1024 * 1024,
                election_timeout_min_ms: 150,
                election_timeout_max_ms: 300,
                heartbeat_interval_ms: 30,
                ..ServerConfig::default()
            };
            let n = KvoxNode::start(cfg, nsd_rx.clone()).expect("start cluster node");
            let sn = Arc::clone(&n);
            let caddr = client_addrs[i];
            let st = tokio::spawn(async move {
                let _ = serve_h2_grpc(caddr, sn, None, nsd_rx).await;
            });
            node_sds.push(nsd_tx);
            nodes.push(n);
            srv_tasks.push(st);
        }

        // Wait for leader election.
        for _ in 0..150 {
            if nodes.iter().any(|n| n.is_leader()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(nodes.iter().any(|n| n.is_leader()));

        let (psd_tx, psd_rx) = tokio_watch::channel(false);
        let pcfg = ProxyConfig {
            listen_addr: proxy_addr,
            endpoints: client_addrs.iter().map(|a| format!("http://{a}")).collect(),
            topology_refresh_ms: 200,
            disable_curp: true,
            ..Default::default()
        };
        let proxy_task = tokio::spawn(async move {
            let _ = run_proxy(pcfg, psd_rx).await;
        });

        let ch = loop {
            match Endpoint::from_shared(format!("http://{proxy_addr}"))
                .expect("uri")
                .connect()
                .await
            {
                Ok(c) => break c,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };

        // 1. Setup RBAC: `root` (full access) and `alice` (only `/app/`, denied `/secret/`).
        let mut ac = AuthClient::new(ch.clone());
        ac.user_add(etcdserverpb::AuthUserAddRequest {
            name: "root".into(),
            password: "rootpass".into(),
            ..Default::default()
        })
        .await
        .expect("root user");
        ac.role_add(etcdserverpb::AuthRoleAddRequest {
            name: "root".into(),
        })
        .await
        .expect("root role");
        ac.user_grant_role(etcdserverpb::AuthUserGrantRoleRequest {
            user: "root".into(),
            role: "root".into(),
        })
        .await
        .expect("grant root");
        ac.user_add(etcdserverpb::AuthUserAddRequest {
            name: "alice".into(),
            password: "alicepass".into(),
            ..Default::default()
        })
        .await
        .expect("alice user");
        ac.role_add(etcdserverpb::AuthRoleAddRequest {
            name: "app-ro".into(),
        })
        .await
        .expect("app role");
        ac.role_grant_permission(etcdserverpb::AuthRoleGrantPermissionRequest {
            name: "app-ro".into(),
            perm: Some(kvox_proto::authpb::Permission {
                perm_type: kvox_proto::authpb::permission::Type::Read as i32,
                key: Bytes::from_static(b"/app/"),
                range_end: Bytes::from_static(b"/app0"),
            }),
        })
        .await
        .expect("grant app");
        ac.user_grant_role(etcdserverpb::AuthUserGrantRoleRequest {
            user: "alice".into(),
            role: "app-ro".into(),
        })
        .await
        .expect("grant alice");
        ac.auth_enable(etcdserverpb::AuthEnableRequest {})
            .await
            .expect("auth enable");

        let root_tok = ac
            .authenticate(etcdserverpb::AuthenticateRequest {
                name: "root".into(),
                password: "rootpass".into(),
            })
            .await
            .expect("root login")
            .into_inner()
            .token;
        let alice_tok = ac
            .authenticate(etcdserverpb::AuthenticateRequest {
                name: "alice".into(),
                password: "alicepass".into(),
            })
            .await
            .expect("alice login")
            .into_inner()
            .token;

        // 2. Root opens coalesced watch on `/secret/` -> succeeds; Alice attempts SAME prefix -> MUST NOT share!
        let (r_tx, r_rx) = mpsc::channel(4);
        r_tx.send(etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::from_static(b"/secret/"),
                    range_end: Bytes::from_static(b"/secret0"),
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("root watch req");
        let mut r_stream = WatchClient::new(ch.clone())
            .watch(with_token(ReceiverStream::new(r_rx), Some(&root_tok)))
            .await
            .expect("root watch")
            .into_inner();
        let r_created = r_stream
            .next()
            .await
            .expect("root created")
            .expect("root created ok");
        assert!(r_created.created && !r_created.canceled);

        let (a_tx, a_rx) = mpsc::channel(4);
        a_tx.send(etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::from_static(b"/secret/"),
                    range_end: Bytes::from_static(b"/secret0"),
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("alice watch req");
        let mut a_stream = WatchClient::new(ch.clone())
            .watch(with_token(ReceiverStream::new(a_rx), Some(&alice_tok)))
            .await
            .expect("alice watch stream")
            .into_inner();
        let a_resp = a_stream
            .next()
            .await
            .expect("alice resp")
            .expect("alice resp ok");
        assert!(
            a_resp.canceled,
            "alice MUST NOT coalesce onto root's /secret/ watch stream!"
        );
        drop(a_tx);

        // 3. Compaction cancel propagation check.
        let mut kvc = KvClient::new(ch.clone());
        let p1 = kvc
            .put(with_token(
                etcdserverpb::PutRequest {
                    key: Bytes::from_static(b"/secret/k1"),
                    value: Bytes::from_static(b"v1"),
                    ..Default::default()
                },
                Some(&root_tok),
            ))
            .await
            .expect("put k1")
            .into_inner();
        let rev1 = p1.header.expect("hdr").revision;
        let p2 = kvc
            .put(with_token(
                etcdserverpb::PutRequest {
                    key: Bytes::from_static(b"/secret/k2"),
                    value: Bytes::from_static(b"v2"),
                    ..Default::default()
                },
                Some(&root_tok),
            ))
            .await
            .expect("put k2")
            .into_inner();
        let rev2 = p2.header.expect("hdr").revision;

        // Verify root's stream got k1 & k2.
        let mut got_pre = Vec::new();
        while got_pre.len() < 2 {
            let resp = r_stream.next().await.expect("ev").expect("ok");
            for ev in resp.events {
                got_pre.push(ev.kv.expect("kv").key);
            }
        }
        assert_eq!(
            got_pre,
            vec![
                Bytes::from_static(b"/secret/k1"),
                Bytes::from_static(b"/secret/k2")
            ]
        );

        kvc.compact(with_token(
            etcdserverpb::CompactionRequest {
                revision: rev2,
                physical: true,
            },
            Some(&root_tok),
        ))
        .await
        .expect("compact");
        let (c_tx, c_rx) = mpsc::channel(4);
        c_tx.send(etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::from_static(b"/secret/"),
                    range_end: Bytes::from_static(b"/secret0"),
                    start_revision: rev1,
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("compacted watch req");
        let mut c_stream = WatchClient::new(ch.clone())
            .watch(with_token(ReceiverStream::new(c_rx), Some(&root_tok)))
            .await
            .expect("compacted stream")
            .into_inner();
        let mut c_resp = c_stream.next().await.expect("compacted resp").expect("ok");
        if c_resp.created && !c_resp.canceled {
            c_resp = c_stream
                .next()
                .await
                .expect("compacted cancel frame")
                .expect("ok");
        }
        assert!(c_resp.canceled && c_resp.compact_revision >= rev2);
        drop(c_tx);

        // 4. Zero-loss upstream failover resume: kill whichever node holds the active upstream watcher!
        let kill_idx = nodes
            .iter()
            .position(|n| n.metrics.watch_active_watchers.load(Ordering::Acquire) > 0)
            .unwrap_or(0);
        let _ = node_sds[kill_idx].send(true);
        // Wait briefly for surviving 2 nodes to hold leadership and proxy to seamlessly resume at last_rev + 1!
        tokio::time::sleep(Duration::from_millis(400)).await;

        for i in 3..=6 {
            let key = Bytes::from(format!("/secret/post-failover-{i}"));
            for _ in 0..20 {
                if kvc
                    .put(with_token(
                        etcdserverpb::PutRequest {
                            key: key.clone(),
                            value: Bytes::from("after-kill"),
                            ..Default::default()
                        },
                        Some(&root_tok),
                    ))
                    .await
                    .is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }

        let mut got_post = Vec::new();
        while got_post.len() < 4 {
            let resp = tokio::time::timeout(Duration::from_secs(10), r_stream.next())
                .await
                .expect("post-failover watch event timeout")
                .expect("stream ended")
                .expect("ok");
            for ev in resp.events {
                got_post.push(ev.kv.expect("kv").key);
            }
        }
        assert_eq!(
            got_post,
            vec![
                Bytes::from_static(b"/secret/post-failover-3"),
                Bytes::from_static(b"/secret/post-failover-4"),
                Bytes::from_static(b"/secret/post-failover-5"),
                Bytes::from_static(b"/secret/post-failover-6"),
            ]
        );
        drop(r_tx);

        let _ = psd_tx.send(true);
        for tx in &node_sds {
            let _ = tx.send(true);
        }
        let _ = proxy_task.await;
        for st in srv_tasks {
            let _ = st.await;
        }
    }
}
