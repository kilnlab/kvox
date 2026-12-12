use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, BufMut, BytesMut};
use kvox_consensus::wire::{
    decode_message_slice, encode_message, negotiate_handshake, NegotiatedPeerCaps, PeerHandshake,
    PEER_HANDSHAKE_LEN, PEER_WIRE_MAGIC,
};
use kvox_consensus::{ClusterConfig, NodeId, OutboundMessage, RaftMessage};
use parking_lot::{Mutex, RwLock};
use rustc_hash::FxHashMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Notify, Semaphore};

use crate::config::{PeerEndpoint, PeerSpec};
use crate::tls::{
    dns_name_matches, extract_cert_identities, server_name_for_host, CertIdentities,
    ReloadableTlsAcceptor, ReloadableTlsConnector,
};

/// Optional custom DNS resolver hook (used in tests to deterministically simulate K8s CoreDNS
/// updates when a Pod restarts on a brand-new IP while keeping the exact same DNS hostname).
type CustomDnsResolver = Arc<dyn Fn(&PeerEndpoint) -> Option<Vec<SocketAddr>> + Send + Sync>;

const MAX_FRAME_LEN: usize = 64 * 1024 * 1024;
/// Hard cap on queued outbound bulk replication Raft frames per peer (count & byte budget).
/// When exceeded (e.g. partitioned or slow peer), oldest queued bulk frames are safely dropped;
/// Raft automatically retransmits via `match_index` or transitions to streaming `InstallSnapshot`.
const MAX_PEER_OUT_MSGS: usize = 512;
const MAX_PEER_OUT_BYTES: usize = 16 * 1024 * 1024;
/// Dedicated high-priority queue cap for consensus control frames (`PreVote`, `RequestVote`,
/// `RequestVoteResp`, `TimeoutNow`, heartbeats, `InstallSnapshot*Resp`, `AlarmReport`), which
/// are NEVER evicted by bulk data traffic and are ALWAYS drained ahead of bulk frames.
const MAX_PEER_CTRL_MSGS: usize = 512;
const MAX_PEER_CTRL_BYTES: usize = 4 * 1024 * 1024;
/// Maximum concurrent inbound peer TCP connections accepted simultaneously.
const MAX_INBOUND_PEER_CONNS: usize = 64;
const PEER_TLS_TIMEOUT: Duration = Duration::from_secs(5);
const PEER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const PEER_FRAME_BODY_TIMEOUT: Duration = Duration::from_secs(10);
const PEER_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(30);
const PEER_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

#[inline]
fn configure_tcp_keepalive(stream: &TcpStream) {
    let sock = socket2::SockRef::from(stream);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(10))
        .with_interval(Duration::from_secs(3));
    let _ = sock.set_tcp_keepalive(&ka);
}

#[inline]
fn estimate_msg_bytes(msg: &RaftMessage) -> usize {
    match msg {
        RaftMessage::AppendEntriesReq { entries, .. } => {
            128 + entries.iter().map(|e| e.data.len() + 64).sum::<usize>()
        }
        RaftMessage::InstallSnapshotReq { data, .. } => 128 + data.len(),
        RaftMessage::InstallSnapshotChunkReq { data, .. } => 128 + data.len(),
        RaftMessage::RequestVoteResp { spec_pool, .. } => {
            128 + spec_pool.iter().map(|s| s.data.len() + 64).sum::<usize>()
        }
        RaftMessage::ForwardProposeReq { data, .. } => 128 + data.len(),
        RaftMessage::ForwardProposeResp { payload, .. } => 128 + payload.len(),
        _ => 128,
    }
}

/// Extracts the bare host (IPv4, IPv6 without brackets, or DNS hostname) from a URL such as
/// `https://kvox-1.kvox-headless.default.svc.cluster.local:2380` or `https://[::1]:2380`.
fn extract_url_host(url: &str) -> Option<&str> {
    let stripped = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .unwrap_or_else(|| url.trim());
    let authority = stripped.split('/').next().unwrap_or(stripped);
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        if host.is_empty() {
            None
        } else {
            Some(host)
        }
    } else if let Some((host, _port)) = authority.rsplit_once(':') {
        if host.is_empty() {
            None
        } else {
            Some(host)
        }
    } else {
        Some(authority)
    }
}

/// Verifies that an mTLS peer client certificate's Subject CN and/or SubjectAltName (DNS/IP)
/// authorizes the claimed `sender_id` in the active [`ClusterConfig`].
pub fn verify_peer_cert_identity(
    cert_ids: &CertIdentities,
    sender_id: NodeId,
    cluster_cfg: &ClusterConfig,
) -> Result<(), String> {
    let Some(member) = cluster_cfg.members.get(&sender_id) else {
        return Err(format!(
            "peer mTLS sender_id {sender_id} is not present in cluster config"
        ));
    };

    // Prevent explicit member impersonation: if the certificate's CN exactly names a
    // DIFFERENT cluster member, reject even if both share loopback IP SAN `127.0.0.1`.
    if let Some(ref cn) = cert_ids.common_name {
        let cn_trimmed = cn.trim();
        for other in cluster_cfg.members.values() {
            if other.id != sender_id
                && !other.name.is_empty()
                && cn_trimmed.eq_ignore_ascii_case(&other.name)
            {
                return Err(format!(
                    "peer certificate CN '{cn_trimmed}' belongs to member {} ('{}'), not claimed sender_id {sender_id}",
                    other.id, other.name
                ));
            }
        }
    }

    // 1. Direct member name or numeric ID match via CN or DNS SAN.
    let id_str = sender_id.to_string();
    if let Some(ref cn) = cert_ids.common_name {
        let cn_t = cn.trim();
        if (!member.name.is_empty() && cn_t.eq_ignore_ascii_case(&member.name)) || cn_t == id_str {
            return Ok(());
        }
    }
    if !member.name.is_empty()
        && cert_ids
            .dns_names
            .iter()
            .any(|d| dns_name_matches(d, &member.name))
    {
        return Ok(());
    }

    // 2. Host match against member's configured peer URLs (IP SAN, DNS SAN / RFC 6125 wildcard, or CN).
    for url in &member.peer_urls {
        let Some(host) = extract_url_host(url) else {
            continue;
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            if cert_ids.ip_addrs.contains(&ip) {
                return Ok(());
            }
            if cert_ids
                .common_name
                .as_deref()
                .is_some_and(|cn| cn.trim() == host)
            {
                return Ok(());
            }
        } else {
            if cert_ids
                .dns_names
                .iter()
                .any(|pat| dns_name_matches(pat, host))
            {
                return Ok(());
            }
            if cert_ids
                .common_name
                .as_deref()
                .is_some_and(|cn| dns_name_matches(cn, host))
            {
                return Ok(());
            }
        }
    }

    Err(format!(
        "peer certificate CN={:?} DNS={:?} IP={:?} does not match member {} (name='{}', peer_urls={:?})",
        cert_ids.common_name,
        cert_ids.dns_names,
        cert_ids.ip_addrs,
        sender_id,
        member.name,
        member.peer_urls
    ))
}

struct OutQueueInner {
    ctrl_items: VecDeque<(RaftMessage, usize)>,
    ctrl_bytes: usize,
    data_items: VecDeque<(RaftMessage, usize)>,
    data_bytes: usize,
    /// Parked idle peer connection (`peer_latency_ms == 0`) enabling zero-hop non-blocking
    /// direct writes from `RaftDriver` (eliminating 2 cross-task Tokio wakeups per heartbeat RTT).
    idle_conn: Option<PeerConn>,
    pending_partial: BytesMut,
    needs_tls_flush: bool,
    fast_scratch: BytesMut,
    fast_frame: BytesMut,
    closed: bool,
}

enum OutboundWork {
    Closed,
    FlushOnly { partial: BytesMut, tls_flush: bool },
    Msg(RaftMessage),
}

/// Bounded two-tier priority outbound queue per peer (zero `mpsc::unbounded_channel`):
/// - Control frames (`RequestVote*`, `PreVote*`, `TimeoutNow`, `InstallSnapshot*Resp`,
///   heartbeats, `AlarmReport`, `ReadIndex*`) occupy a dedicated priority tier that is NEVER
///   evicted by bulk replication frames and is always drained first.
/// - Bulk frames (`AppendEntries` with entries, snapshot payloads, forwarded writes) are bounded
///   drop-oldest.
/// - When the peer connection is established and idle (`peer_latency_ms == 0`), small/control
///   frames execute a zero-hop non-blocking `try_write` / `write_tls` directly on the caller
///   thread, falling back cleanly to `outbound_peer_loop` on `WouldBlock` or partial writes.
pub struct PeerOutQueue {
    inner: Mutex<OutQueueInner>,
    notify: Notify,
}

impl PeerOutQueue {
    fn new() -> Self {
        Self {
            inner: Mutex::new(OutQueueInner {
                ctrl_items: VecDeque::with_capacity(32),
                ctrl_bytes: 0,
                data_items: VecDeque::with_capacity(64),
                data_bytes: 0,
                idle_conn: None,
                pending_partial: BytesMut::new(),
                needs_tls_flush: false,
                fast_scratch: BytesMut::with_capacity(2048),
                fast_frame: BytesMut::with_capacity(2048),
                closed: false,
            }),
            notify: Notify::new(),
        }
    }

    pub fn push(&self, msg: RaftMessage) {
        let sz = estimate_msg_bytes(&msg);
        let is_ctrl = msg.is_control_priority();
        let mut q = self.inner.lock();
        if q.closed {
            return;
        }
        // Zero-hop non-blocking direct send fast lane for heartbeats, ReadIndex, and write batches
        // up to 128 KiB (covers Put c=256/512 & Mixed AppendEntries without a Tokio wakeup hop!).
        if q.ctrl_items.is_empty()
            && q.data_items.is_empty()
            && q.pending_partial.is_empty()
            && !q.needs_tls_flush
            && sz <= 128 * 1024
        {
            if let Some(mut conn) = q.idle_conn.take() {
                q.fast_frame.clear();
                {
                    let OutQueueInner {
                        ref mut fast_scratch,
                        ref mut fast_frame,
                        ..
                    } = *q;
                    append_framed(&msg, fast_scratch, fast_frame);
                }
                match conn.try_write_direct(&q.fast_frame) {
                    DirectWriteOutcome::Complete => {
                        if q.fast_frame.capacity() > 256 * 1024 {
                            q.fast_frame = BytesMut::with_capacity(4096);
                        }
                        if q.fast_scratch.capacity() > 256 * 1024 {
                            q.fast_scratch = BytesMut::with_capacity(4096);
                        }
                        q.idle_conn = Some(conn);
                        return;
                    }
                    DirectWriteOutcome::PartialPlain(written) => {
                        let OutQueueInner {
                            ref fast_frame,
                            ref mut pending_partial,
                            ..
                        } = *q;
                        pending_partial.extend_from_slice(&fast_frame[written..]);
                        q.idle_conn = Some(conn);
                        drop(q);
                        self.notify.notify_one();
                        return;
                    }
                    DirectWriteOutcome::NeedsTlsFlush => {
                        q.needs_tls_flush = true;
                        q.idle_conn = Some(conn);
                        drop(q);
                        self.notify.notify_one();
                        return;
                    }
                    DirectWriteOutcome::WouldBlock => {
                        q.idle_conn = Some(conn);
                    }
                    DirectWriteOutcome::Broken => {
                        // Drop broken connection so outbound_peer_loop reconnects cleanly.
                    }
                }
            }
        }

        if is_ctrl {
            while !q.ctrl_items.is_empty()
                && (q.ctrl_items.len() >= MAX_PEER_CTRL_MSGS
                    || q.ctrl_bytes.saturating_add(sz) > MAX_PEER_CTRL_BYTES)
            {
                if let Some((_, old_sz)) = q.ctrl_items.pop_front() {
                    q.ctrl_bytes = q.ctrl_bytes.saturating_sub(old_sz);
                }
            }
            q.ctrl_bytes = q.ctrl_bytes.saturating_add(sz);
            q.ctrl_items.push_back((msg, sz));
        } else {
            // Drop oldest bulk frames when exceeding count or byte ceiling so a dead/slow
            // peer can NEVER inflate server heap or starve control messages!
            while !q.data_items.is_empty()
                && (q.data_items.len() >= MAX_PEER_OUT_MSGS
                    || q.data_bytes.saturating_add(sz) > MAX_PEER_OUT_BYTES)
            {
                if let Some((_, old_sz)) = q.data_items.pop_front() {
                    q.data_bytes = q.data_bytes.saturating_sub(old_sz);
                }
            }
            q.data_bytes = q.data_bytes.saturating_add(sz);
            q.data_items.push_back((msg, sz));
        }
        drop(q);
        self.notify.notify_one();
    }

    fn close(&self) {
        let mut q = self.inner.lock();
        q.closed = true;
        q.idle_conn = None;
        drop(q);
        self.notify.notify_waiters();
    }

    fn pop_locked(q: &mut OutQueueInner) -> Option<RaftMessage> {
        if let Some((msg, sz)) = q.ctrl_items.pop_front() {
            q.ctrl_bytes = q.ctrl_bytes.saturating_sub(sz);
            return Some(msg);
        }
        if let Some((msg, sz)) = q.data_items.pop_front() {
            q.data_bytes = q.data_bytes.saturating_sub(sz);
            return Some(msg);
        }
        None
    }

    fn try_pop(&self) -> Option<RaftMessage> {
        let mut q = self.inner.lock();
        Self::pop_locked(&mut q)
    }

    async fn wait_for_work(
        &self,
        stream: &mut Option<PeerConn>,
        allow_direct: bool,
    ) -> OutboundWork {
        loop {
            let notified = self.notify.notified();
            {
                let mut q = self.inner.lock();
                if !q.pending_partial.is_empty() || q.needs_tls_flush {
                    if stream.is_none() {
                        *stream = q.idle_conn.take();
                    }
                    let partial = q.pending_partial.split();
                    let tls_flush = q.needs_tls_flush;
                    q.needs_tls_flush = false;
                    return OutboundWork::FlushOnly { partial, tls_flush };
                }
                if let Some(msg) = Self::pop_locked(&mut q) {
                    if stream.is_none() {
                        *stream = q.idle_conn.take();
                    }
                    return OutboundWork::Msg(msg);
                }
                if q.closed {
                    return OutboundWork::Closed;
                }
                if allow_direct && stream.is_some() {
                    q.idle_conn = stream.take();
                }
            }
            notified.await;
        }
    }
}

struct PeerLink {
    endpoint: PeerEndpoint,
    queue: Arc<PeerOutQueue>,
    stop_tx: watch::Sender<bool>,
}

/// High-throughput persistent multiplexed binary TCP transport between cluster peers,
/// enforcing mandatory `KVPX` wire protocol handshakes (`cluster_id` + sender authentication),
/// bounded inbound connection concurrency, TCP keepalives + read/write deadlines, two-tier
/// priority outbound queues, dynamic online membership reconciliation, lazy + runtime DNS
/// re-resolution (surviving Kubernetes Pod IP changes), and optional pure-`rustls` peer mTLS
/// with DNS SAN (`ServerName::DnsName`) & X.509 SAN/CN-to-`sender_id` identity binding.
pub struct PeerTransport {
    self_id: NodeId,
    cluster_id: u64,
    peer_latency_ms: u64,
    tls_connector: Option<Arc<ReloadableTlsConnector>>,
    dns_override: Option<CustomDnsResolver>,
    shutdown: watch::Receiver<bool>,
    senders: FxHashMap<NodeId, PeerLink>,
    peer_caps: Arc<RwLock<FxHashMap<NodeId, NegotiatedPeerCaps>>>,
    cluster_cfg: Arc<RwLock<ClusterConfig>>,
}

impl PeerTransport {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        self_id: NodeId,
        cluster_id: u64,
        listen_addrs: &[SocketAddr],
        peers: &[PeerSpec],
        initial_cluster: ClusterConfig,
        inbound_tx: mpsc::Sender<RaftMessage>,
        peer_latency_ms: u64,
        tls_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
        tls_connector: Option<Arc<ReloadableTlsConnector>>,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self::start_with_resolver(
            self_id,
            cluster_id,
            listen_addrs,
            peers,
            initial_cluster,
            inbound_tx,
            peer_latency_ms,
            tls_acceptor,
            tls_connector,
            None,
            shutdown,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_with_resolver(
        self_id: NodeId,
        cluster_id: u64,
        listen_addrs: &[SocketAddr],
        peers: &[PeerSpec],
        initial_cluster: ClusterConfig,
        inbound_tx: mpsc::Sender<RaftMessage>,
        peer_latency_ms: u64,
        tls_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
        tls_connector: Option<Arc<ReloadableTlsConnector>>,
        dns_override: Option<CustomDnsResolver>,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        let peer_caps = Arc::new(RwLock::new(FxHashMap::default()));
        let cluster_cfg = Arc::new(RwLock::new(initial_cluster.clone()));
        // Spawn inbound TCP (or rustls mTLS) listener on EVERY configured `--listen-peer-urls` address!
        for &listen_addr in listen_addrs {
            let in_tx = inbound_tx.clone();
            let in_shutdown = shutdown.clone();
            let in_caps = Arc::clone(&peer_caps);
            let in_cc = Arc::clone(&cluster_cfg);
            let in_acc = tls_acceptor.clone();
            tokio::spawn(async move {
                inbound_listener_loop(
                    self_id,
                    cluster_id,
                    listen_addr,
                    in_tx,
                    in_acc,
                    in_caps,
                    in_cc,
                    in_shutdown,
                )
                .await;
            });
        }

        let mut transport = Self {
            self_id,
            cluster_id,
            peer_latency_ms,
            tls_connector,
            dns_override,
            shutdown,
            senders: FxHashMap::default(),
            peer_caps,
            cluster_cfg,
        };

        for p in peers {
            if p.id != self_id {
                transport.upsert_peer(p.id, p.peer_addr.clone());
            }
        }
        transport.sync_cluster_config(&initial_cluster);
        transport
    }

    pub fn upsert_peer(&mut self, peer_id: NodeId, endpoint: PeerEndpoint) {
        if peer_id == self.self_id {
            return;
        }
        if let Some(existing) = self.senders.get(&peer_id) {
            if existing.endpoint == endpoint {
                return;
            }
            existing.queue.close();
            let _ = existing.stop_tx.send(true);
        }
        let queue = Arc::new(PeerOutQueue::new());
        let (stop_tx, stop_rx) = watch::channel(false);
        let sd = self.shutdown.clone();
        let latency = self.peer_latency_ms;
        let tls_conn = self.tls_connector.clone();
        let dns_ovr = self.dns_override.clone();
        let caps = Arc::clone(&self.peer_caps);
        let self_id = self.self_id;
        let cluster_id = self.cluster_id;
        let q_clone = Arc::clone(&queue);
        let ep_clone = endpoint.clone();
        tokio::spawn(async move {
            outbound_peer_loop(
                self_id, cluster_id, peer_id, ep_clone, q_clone, latency, tls_conn, dns_ovr, caps,
                sd, stop_rx,
            )
            .await;
        });
        self.senders.insert(
            peer_id,
            PeerLink {
                endpoint,
                queue,
                stop_tx,
            },
        );
    }

    pub fn remove_peer(&mut self, peer_id: NodeId) {
        if let Some(old) = self.senders.remove(&peer_id) {
            old.queue.close();
            let _ = old.stop_tx.send(true);
        }
        self.peer_caps.write().remove(&peer_id);
    }

    /// Reconciles active outbound TCP peer links and inbound peer mTLS membership table
    /// with an updated [`ClusterConfig`], preserving raw DNS hostnames for runtime resolution
    /// and TLS `ServerName::DnsName` SAN verification.
    pub fn sync_cluster_config(&mut self, cc: &ClusterConfig) {
        *self.cluster_cfg.write() = cc.clone();
        let to_remove: Vec<NodeId> = self
            .senders
            .keys()
            .copied()
            .filter(|id| !cc.contains(*id))
            .collect();
        for id in to_remove {
            self.remove_peer(id);
        }
        for m in cc.members.values() {
            if m.id == self.self_id {
                continue;
            }
            if let Some(ep) = m.peer_urls.iter().find_map(|u| PeerEndpoint::parse(u).ok()) {
                self.upsert_peer(m.id, ep);
            }
        }
    }

    /// Returns whether `peer_id` supports v0.6.0+ chunked streaming `InstallSnapshot`.
    pub fn peer_supports_stream_snapshot(&self, peer_id: NodeId) -> bool {
        self.peer_caps
            .read()
            .get(&peer_id)
            .is_none_or(|c| c.supports_stream_snapshot())
    }

    /// Returns whether `peer_id` has completed a `KVPX` handshake advertising Raft §6.4
    /// Follower-local `ReadIndex` (`PEER_FEAT_FOLLOWER_READ_INDEX`).
    #[inline]
    pub fn peer_supports_follower_read_index(&self, peer_id: NodeId) -> bool {
        self.peer_caps
            .read()
            .get(&peer_id)
            .is_some_and(|c| c.supports_follower_read_index())
    }

    /// Returns whether `peer_id` has completed a `KVPX` handshake advertising zero-copy
    /// binary proposal forwarding (`PEER_FEAT_PEER_FORWARD`).
    #[inline]
    pub fn peer_supports_peer_forward(&self, peer_id: NodeId) -> bool {
        self.peer_caps
            .read()
            .get(&peer_id)
            .is_some_and(|c| c.supports_peer_forward())
    }

    /// Returns a cloned handle to `peer_id`'s bounded outbound queue (used by async
    /// streaming snapshot sender tasks).
    pub fn peer_queue(&self, peer_id: NodeId) -> Option<Arc<PeerOutQueue>> {
        self.senders.get(&peer_id).map(|l| Arc::clone(&l.queue))
    }

    #[inline]
    pub fn send(&self, msg: OutboundMessage) {
        if let Some(link) = self.senders.get(&msg.to) {
            link.queue.push(msg.msg);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn inbound_listener_loop(
    self_id: NodeId,
    cluster_id: u64,
    listen_addr: SocketAddr,
    inbound_tx: mpsc::Sender<RaftMessage>,
    tls_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    peer_caps: Arc<RwLock<FxHashMap<NodeId, NegotiatedPeerCaps>>>,
    cluster_cfg: Arc<RwLock<ClusterConfig>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let listener = match TcpListener::bind(listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(%listen_addr, error = %e, "failed to bind peer TCP listener");
            return;
        }
    };
    let conn_limiter = Arc::new(Semaphore::new(MAX_INBOUND_PEER_CONNS));
    tracing::info!(
        %listen_addr,
        tls = tls_acceptor.is_some(),
        max_conns = MAX_INBOUND_PEER_CONNS,
        "peer binary TCP transport listening (mandatory KVPX v2 handshake)"
    );

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, remote)) = accepted else {
                    continue;
                };
                let Ok(permit) = Arc::clone(&conn_limiter).try_acquire_owned() else {
                    tracing::warn!(%remote, max_conns = MAX_INBOUND_PEER_CONNS, "rejecting inbound peer connection: limit reached");
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                configure_tcp_keepalive(&stream);
                let tx = inbound_tx.clone();
                let mut sd = shutdown.clone();
                let acc = tls_acceptor.as_ref().map(|r| r.current());
                let caps = Arc::clone(&peer_caps);
                let cc = Arc::clone(&cluster_cfg);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(acceptor) = acc {
                        match tokio::time::timeout(PEER_TLS_TIMEOUT, acceptor.accept(stream)).await {
                            Ok(Ok(tls_stream)) => {
                                let cert_ids = tls_stream
                                    .get_ref()
                                    .1
                                    .peer_certificates()
                                    .and_then(|certs| certs.first())
                                    .map(|der| extract_cert_identities(der.as_ref()));
                                if let Err(e) = read_peer_stream(
                                    self_id,
                                    cluster_id,
                                    tls_stream,
                                    cert_ids,
                                    tx,
                                    caps,
                                    cc,
                                    &mut sd,
                                )
                                .await
                                {
                                    tracing::debug!(%remote, error = %e, "peer inbound TLS connection closed");
                                }
                            }
                            Ok(Err(e)) => {
                                tracing::warn!(%remote, error = %e, "peer inbound TLS/mTLS handshake failed");
                            }
                            Err(_) => {
                                tracing::warn!(%remote, "peer inbound TLS/mTLS handshake timed out");
                            }
                        }
                    } else if let Err(e) = read_peer_stream(
                        self_id,
                        cluster_id,
                        stream,
                        None,
                        tx,
                        caps,
                        cc,
                        &mut sd,
                    )
                    .await
                    {
                        tracing::debug!(%remote, error = %e, "peer inbound connection closed");
                    }
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn read_peer_stream<S: AsyncRead + AsyncWrite + Unpin>(
    self_id: NodeId,
    cluster_id: u64,
    mut stream: S,
    peer_cert_ids: Option<CertIdentities>,
    inbound_tx: mpsc::Sender<RaftMessage>,
    peer_caps: Arc<RwLock<FxHashMap<NodeId, NegotiatedPeerCaps>>>,
    cluster_cfg: Arc<RwLock<ClusterConfig>>,
    shutdown: &mut watch::Receiver<bool>,
) -> std::io::Result<()> {
    let mut hs_buf = [0u8; PEER_HANDSHAKE_LEN];
    let hs_read = tokio::select! {
        _ = shutdown.changed() => {
            if *shutdown.borrow() {
                return Ok(());
            }
            return Ok(());
        }
        res = tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, stream.read_exact(&mut hs_buf)) => res,
    };
    hs_read.map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "peer KVPX handshake read timeout",
        )
    })??;

    // Security invariant: NEVER silently downgrade to unauthenticated non-KVPX framing,
    // which would bypass cluster_id verification and sender identity binding!
    if hs_buf[0..4] != PEER_WIRE_MAGIC {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "peer wire handshake required (missing KVPX magic)",
        ));
    }

    let remote_hs = PeerHandshake::decode(&hs_buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    if remote_hs.sender_id == 0 || remote_hs.sender_id == self_id {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("invalid peer handshake sender_id {}", remote_hs.sender_id),
        ));
    }

    let local_hs = PeerHandshake::current(self_id, cluster_id);
    // Reply with our handshake BEFORE returning incompatibility error so valid peers
    // see clean negotiation diagnostics.
    tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, async {
        stream.write_all(&local_hs.encode()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "peer KVPX handshake write timeout",
        )
    })??;

    let negotiated = negotiate_handshake(local_hs, remote_hs)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?;

    // When peer mTLS is active, bind the verified X.509 certificate SAN/CN to the claimed sender_id.
    if let Some(ref cert_ids) = peer_cert_ids {
        let cc_guard = cluster_cfg.read();
        if let Err(reason) = verify_peer_cert_identity(cert_ids, negotiated.remote_id, &cc_guard) {
            tracing::warn!(
                claimed_sender_id = negotiated.remote_id,
                error = %reason,
                "rejecting peer mTLS connection: certificate identity mismatch"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                reason,
            ));
        }
    }

    let authenticated_sender_id = negotiated.remote_id;
    peer_caps
        .write()
        .insert(authenticated_sender_id, negotiated);

    let mut read_buf = BytesMut::with_capacity(64 * 1024);
    // Single reusable pinned timer for the lifetime of this peer TCP connection —
    // ZERO `Box::pin(tokio::time::sleep)` heap allocations, ZERO timer-wheel churn, and
    // ZERO `clock_gettime` syscalls per heartbeat!
    let idle_check_interval = (PEER_IDLE_READ_TIMEOUT / 2).max(Duration::from_secs(1));
    let idle_sleep = tokio::time::sleep(idle_check_interval);
    tokio::pin!(idle_sleep);
    let mut timer_is_partial = false;
    let mut rx_seq: u64 = 0;
    let mut last_checked_rx_seq: u64 = 0;
    loop {
        // Drain every complete frame already buffered in `read_buf` with zero syscalls and zero timers!
        loop {
            if read_buf.len() < 4 {
                break;
            }
            let frame_len =
                u32::from_le_bytes([read_buf[0], read_buf[1], read_buf[2], read_buf[3]]) as usize;
            if frame_len == 0 || frame_len > MAX_FRAME_LEN {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid peer frame length {frame_len}"),
                ));
            }
            let total_len = 4usize.saturating_add(frame_len);
            if read_buf.len() < total_len {
                if read_buf.capacity() < total_len {
                    read_buf.reserve(total_len - read_buf.len());
                }
                break;
            }
            let msg_res = decode_message_slice(&read_buf[4..total_len]);
            read_buf.advance(total_len);
            match msg_res {
                Ok(msg) => {
                    if msg.sender_id() != authenticated_sender_id {
                        tracing::warn!(
                            authenticated_sender_id,
                            claimed_sender_id = msg.sender_id(),
                            "closing peer connection: RaftMessage sender_id does not match authenticated peer"
                        );
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "forged RaftMessage sender_id",
                        ));
                    }
                    match inbound_tx.try_send(msg) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(m)) => {
                            if inbound_tx.send(m).await.is_err() {
                                return Ok(());
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => return Ok(()),
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        authenticated_sender_id,
                        error = %e,
                        "closing peer connection after malformed RaftMessage"
                    );
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        e.to_string(),
                    ));
                }
            }
        }

        // Prevent giant snapshot chunks from keeping an oversized read slab allocated indefinitely.
        if read_buf.is_empty() && read_buf.capacity() > 256 * 1024 {
            read_buf = BytesMut::with_capacity(64 * 1024);
        } else if read_buf.capacity() - read_buf.len() < 4096 {
            read_buf.reserve(16 * 1024);
        }

        let is_partial_frame = !read_buf.is_empty();
        let n = match read_buf_with_reusable_timeout(
            &mut stream,
            &mut read_buf,
            is_partial_frame,
            idle_check_interval,
            idle_sleep.as_mut(),
            &mut timer_is_partial,
            &mut rx_seq,
            &mut last_checked_rx_seq,
            shutdown,
        )
        .await?
        {
            Some(n) => n,
            None => return Ok(()),
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "peer closed connection",
            ));
        }
    }
}

/// Reads into `read_buf` reusing a single connection-scoped pinned `Sleep` timer so hot
/// Raft `AppendEntries` / `ReadIndex` heartbeats incur ZERO heap allocations, ZERO timer-wheel
/// insertions/removals, and ZERO `clock_gettime` syscalls while preserving exact idle & Slowloris
/// partial-frame timeouts.
#[allow(clippy::too_many_arguments)]
async fn read_buf_with_reusable_timeout<S: AsyncRead + Unpin>(
    stream: &mut S,
    read_buf: &mut BytesMut,
    is_partial_frame: bool,
    idle_check_interval: Duration,
    mut idle_sleep: std::pin::Pin<&mut tokio::time::Sleep>,
    timer_is_partial: &mut bool,
    rx_seq: &mut u64,
    last_checked_rx_seq: &mut u64,
    shutdown: &mut watch::Receiver<bool>,
) -> std::io::Result<Option<usize>> {
    use std::future::Future;
    use std::task::Poll;

    if is_partial_frame {
        idle_sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + PEER_FRAME_BODY_TIMEOUT);
        *timer_is_partial = true;
    } else if *timer_is_partial {
        idle_sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + idle_check_interval);
        *timer_is_partial = false;
        *last_checked_rx_seq = *rx_seq;
    }

    loop {
        if *shutdown.borrow() {
            return Ok(None);
        }
        enum Step {
            Read(std::io::Result<usize>),
            ShutdownChanged(bool),
            TimerFired,
        }
        let step = {
            let read_fut = stream.read_buf(read_buf);
            tokio::pin!(read_fut);
            let sd_fut = shutdown.changed();
            tokio::pin!(sd_fut);

            std::future::poll_fn(|cx| {
                if let Poll::Ready(res) = read_fut.as_mut().poll(cx) {
                    return Poll::Ready(Step::Read(res));
                }
                if let Poll::Ready(res) = sd_fut.as_mut().poll(cx) {
                    return Poll::Ready(Step::ShutdownChanged(res.is_ok()));
                }
                if idle_sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Step::TimerFired);
                }
                Poll::Pending
            })
            .await
        };
        match step {
            Step::Read(res) => {
                if let Ok(n) = res {
                    if n > 0 {
                        *rx_seq = rx_seq.wrapping_add(1);
                    }
                }
                return res.map(Some);
            }
            Step::ShutdownChanged(ok) => {
                if !ok || *shutdown.borrow() {
                    return Ok(None);
                }
            }
            Step::TimerFired => {
                if *timer_is_partial {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "peer frame body read timeout",
                    ));
                }
                if *rx_seq == *last_checked_rx_seq {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "peer inbound idle read timeout",
                    ));
                }
                *last_checked_rx_seq = *rx_seq;
                idle_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + idle_check_interval);
            }
        }
    }
}

enum DirectWriteOutcome {
    Complete,
    PartialPlain(usize),
    NeedsTlsFlush,
    WouldBlock,
    Broken,
}

enum PeerConn {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl PeerConn {
    fn try_write_direct(&mut self, payload: &[u8]) -> DirectWriteOutcome {
        match self {
            Self::Plain(tcp) => match tcp.try_write(payload) {
                Ok(n) if n == payload.len() => DirectWriteOutcome::Complete,
                Ok(0) => DirectWriteOutcome::Broken,
                Ok(n) => DirectWriteOutcome::PartialPlain(n),
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    DirectWriteOutcome::WouldBlock
                }
                Err(_) => DirectWriteOutcome::Broken,
            },
            Self::Tls(tls) => {
                let (tcp, tls_conn) = tls.get_mut();
                if tls_conn.wants_write() {
                    return DirectWriteOutcome::WouldBlock;
                }
                if std::io::Write::write_all(&mut tls_conn.writer(), payload).is_err() {
                    return DirectWriteOutcome::Broken;
                }
                struct NonBlockingTcpWriter<'a>(&'a TcpStream);
                impl std::io::Write for NonBlockingTcpWriter<'_> {
                    #[inline]
                    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                        self.0.try_write(buf)
                    }
                    #[inline]
                    fn flush(&mut self) -> std::io::Result<()> {
                        Ok(())
                    }
                }
                while tls_conn.wants_write() {
                    match tls_conn.write_tls(&mut NonBlockingTcpWriter(tcp)) {
                        Ok(0) => return DirectWriteOutcome::Broken,
                        Ok(_) => {}
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            return DirectWriteOutcome::NeedsTlsFlush;
                        }
                        Err(_) => return DirectWriteOutcome::Broken,
                    }
                }
                DirectWriteOutcome::Complete
            }
        }
    }

    async fn flush_only(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(_) => Ok(()),
            Self::Tls(s) => s.flush().await,
        }
    }

    async fn write_all_and_flush(&mut self, payload: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.write_all(payload).await,
            Self::Tls(s) => {
                s.write_all(payload).await?;
                s.flush().await
            }
        }
    }

    async fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => {
                s.read_exact(buf).await?;
                Ok(())
            }
            Self::Tls(s) => {
                s.read_exact(buf).await?;
                Ok(())
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn outbound_peer_loop(
    self_id: NodeId,
    cluster_id: u64,
    peer_id: NodeId,
    endpoint: PeerEndpoint,
    queue: Arc<PeerOutQueue>,
    peer_latency_ms: u64,
    tls_connector: Option<Arc<ReloadableTlsConnector>>,
    dns_override: Option<CustomDnsResolver>,
    peer_caps: Arc<RwLock<FxHashMap<NodeId, NegotiatedPeerCaps>>>,
    mut shutdown: watch::Receiver<bool>,
    mut peer_stop: watch::Receiver<bool>,
) {
    let mut stream: Option<PeerConn> = None;
    let mut write_buf = BytesMut::with_capacity(64 * 1024);
    let mut frame_scratch = BytesMut::with_capacity(16 * 1024);
    let allow_direct = peer_latency_ms == 0;

    loop {
        let work = tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
                continue;
            }
            _ = peer_stop.changed() => {
                if *peer_stop.borrow() {
                    break;
                }
                continue;
            }
            w = queue.wait_for_work(&mut stream, allow_direct) => w,
        };

        let first = match work {
            OutboundWork::Closed => break,
            OutboundWork::FlushOnly { partial, tls_flush } => {
                if let Some(ref mut conn) = stream {
                    let res = if !partial.is_empty() {
                        write_with_lazy_timeout(conn, &partial, PEER_WRITE_TIMEOUT).await
                    } else if tls_flush {
                        tokio::time::timeout(PEER_WRITE_TIMEOUT, conn.flush_only())
                            .await
                            .map_err(|_| {
                                std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "peer tls flush timeout",
                                )
                            })
                            .and_then(|r| r)
                    } else {
                        Ok(())
                    };
                    if let Err(e) = res {
                        tracing::debug!(peer_id, %endpoint, error = %e, "peer direct flush error, reconnecting");
                        stream = None;
                    }
                }
                continue;
            }
            OutboundWork::Msg(m) => m,
        };

        // Optional WAN one-way latency injection (used for reproducible WAN benchmarks).
        if peer_latency_ms > 0 {
            let mut batch = vec![first];
            while batch.len() < 128 {
                match queue.try_pop() {
                    Some(m) => batch.push(m),
                    None => break,
                }
            }
            write_buf.clear();
            for m in batch {
                append_framed(&m, &mut frame_scratch, &mut write_buf);
            }
            let payload = write_buf.split().freeze();
            tokio::time::sleep(Duration::from_millis(peer_latency_ms)).await;
            if let Err(e) = send_payload(
                self_id,
                cluster_id,
                peer_id,
                &mut stream,
                &endpoint,
                tls_connector.as_ref(),
                dns_override.as_ref(),
                &peer_caps,
                &payload,
            )
            .await
            {
                tracing::debug!(peer_id, %endpoint, error = %e, "peer send error");
                stream = None;
            }
            continue;
        }

        // Fast LAN zero-delay path: greedily coalesce all ready frames into one write_all!
        write_buf.clear();
        append_framed(&first, &mut frame_scratch, &mut write_buf);
        let mut count = 1usize;
        while count < 256 && write_buf.len() < 4 * 1024 * 1024 {
            match queue.try_pop() {
                Some(m) => {
                    append_framed(&m, &mut frame_scratch, &mut write_buf);
                    count += 1;
                }
                None => break,
            }
        }

        if let Err(e) = send_payload(
            self_id,
            cluster_id,
            peer_id,
            &mut stream,
            &endpoint,
            tls_connector.as_ref(),
            dns_override.as_ref(),
            &peer_caps,
            &write_buf,
        )
        .await
        {
            tracing::debug!(peer_id, %endpoint, error = %e, "peer write error, reconnecting");
            stream = None;
        }
    }
}

#[inline]
fn append_framed(msg: &RaftMessage, scratch: &mut BytesMut, out: &mut BytesMut) {
    scratch.clear();
    encode_message(msg, scratch);
    out.put_u32_le(scratch.len() as u32);
    out.extend_from_slice(scratch);
}

#[allow(clippy::too_many_arguments)]
async fn send_payload(
    self_id: NodeId,
    cluster_id: u64,
    peer_id: NodeId,
    stream_opt: &mut Option<PeerConn>,
    endpoint: &PeerEndpoint,
    tls_connector: Option<&Arc<ReloadableTlsConnector>>,
    dns_override: Option<&CustomDnsResolver>,
    peer_caps: &Arc<RwLock<FxHashMap<NodeId, NegotiatedPeerCaps>>>,
    payload: &[u8],
) -> std::io::Result<()> {
    if stream_opt.is_none() {
        let resolved_addrs = if let Some(custom) = dns_override {
            match custom(endpoint) {
                Some(addrs) if !addrs.is_empty() => addrs,
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        format!("DNS unresolved for '{endpoint}'"),
                    ));
                }
            }
        } else {
            tokio::time::timeout(Duration::from_secs(2), endpoint.resolve_all_async())
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("DNS resolution timeout for '{endpoint}'"),
                    )
                })??
        };

        let mut last_err = None;
        let mut connected_tcp = None;
        for addr in resolved_addrs.into_iter().take(4) {
            match tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    connected_tcp = Some(s);
                    break;
                }
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => {
                    last_err = Some(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "connect timeout",
                    ));
                }
            }
        }
        let tcp = connected_tcp.ok_or_else(|| {
            last_err.unwrap_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotConnected, "failed to connect peer")
            })
        })?;
        let _ = tcp.set_nodelay(true);
        configure_tcp_keepalive(&tcp);
        let mut conn = if let Some(reloader) = tls_connector {
            let connector = reloader.current();
            // Pass original DNS hostname (`ServerName::DnsName`) or IP literal (`ServerName::IpAddress`)
            // so Kubernetes cert-manager DNS SAN peer mTLS certificates verify cleanly!
            let server_name = server_name_for_host(&endpoint.host)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            let tls = tokio::time::timeout(PEER_TLS_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "peer TLS timeout")
                })??;
            PeerConn::Tls(Box::new(tls))
        } else {
            PeerConn::Plain(tcp)
        };

        // Perform explicit Peer wire protocol v2 handshake (KVPX).
        let local_hs = PeerHandshake::current(self_id, cluster_id);
        tokio::time::timeout(
            PEER_HANDSHAKE_TIMEOUT,
            conn.write_all_and_flush(&local_hs.encode()),
        )
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "peer wire handshake write timeout",
            )
        })??;
        let mut reply_buf = [0u8; PEER_HANDSHAKE_LEN];
        match tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, conn.read_exact(&mut reply_buf)).await {
            Ok(Ok(())) => {
                let remote_hs = PeerHandshake::decode(&reply_buf).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })?;
                if remote_hs.sender_id != peer_id {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "peer handshake sender_id mismatch: expected {peer_id}, got {}",
                            remote_hs.sender_id
                        ),
                    ));
                }
                let caps = negotiate_handshake(local_hs, remote_hs).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string())
                })?;
                peer_caps.write().insert(peer_id, caps);
            }
            Ok(Err(e)) => {
                return Err(e);
            }
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "peer wire handshake timeout",
                ));
            }
        }
        *stream_opt = Some(conn);
    }
    if let Some(ref mut conn) = stream_opt {
        write_with_lazy_timeout(conn, payload, PEER_WRITE_TIMEOUT).await?;
    }
    Ok(())
}

/// Writes `payload` to `conn`, registering a Tokio timeout timer ONLY if the first non-blocking
/// write poll returns `Poll::Pending` (eliminating timer-wheel churn on every LAN heartbeat while
/// strictly enforcing `timeout` on stalled sockets).
async fn write_with_lazy_timeout(
    conn: &mut PeerConn,
    payload: &[u8],
    timeout: Duration,
) -> std::io::Result<()> {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::Poll;

    let write_fut = conn.write_all_and_flush(payload);
    tokio::pin!(write_fut);
    let mut timer: Option<Pin<Box<tokio::time::Sleep>>> = None;

    std::future::poll_fn(|cx| {
        if let Poll::Ready(res) = write_fut.as_mut().poll(cx) {
            return Poll::Ready(res);
        }
        let sleep = timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
        if sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "peer write timeout",
            )));
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use kvox_consensus::{EntryType, LogEntry, MemberInfo};
    use std::net::Ipv4Addr;

    #[test]
    fn test_p0_peer_queue_priority_control_frames_never_evicted_by_bulk_flood() {
        let q = PeerOutQueue::new();
        // Push critical control messages first.
        q.push(RaftMessage::RequestVoteResp {
            term: 5,
            from: 2,
            vote_granted: true,
            spec_pool: Vec::new(),
        });
        q.push(RaftMessage::TimeoutNow {
            term: 5,
            leader_id: 2,
        });
        q.push(RaftMessage::InstallSnapshotChunkResp {
            term: 5,
            from: 2,
            snapshot_id: 7,
            accepted: true,
            next_offset: 131_072,
            done: false,
            match_index: 100,
            echo_send_ms: 0,
        });

        // Flood with 1,000 large bulk AppendEntries frames (far exceeding MAX_PEER_OUT_MSGS & MAX_PEER_OUT_BYTES).
        for idx in 1..=1_000u64 {
            q.push(RaftMessage::AppendEntriesReq {
                term: 5,
                leader_id: 2,
                prev_log_index: idx - 1,
                prev_log_term: 5,
                entries: vec![LogEntry {
                    index: idx,
                    term: 5,
                    entry_type: EntryType::Normal,
                    propose_id: None,
                    data: Bytes::from(vec![b'x'; 64 * 1024]),
                }],
                leader_commit: 0,
                send_ms: 0,
                read_round: 0,
            });
        }

        // Control frames MUST survive untouched and drain strictly BEFORE any bulk frame!
        assert!(matches!(
            q.try_pop(),
            Some(RaftMessage::RequestVoteResp {
                term: 5,
                from: 2,
                vote_granted: true,
                ..
            })
        ));
        assert!(matches!(
            q.try_pop(),
            Some(RaftMessage::TimeoutNow {
                term: 5,
                leader_id: 2
            })
        ));
        assert!(matches!(
            q.try_pop(),
            Some(RaftMessage::InstallSnapshotChunkResp { snapshot_id: 7, .. })
        ));
        assert!(matches!(
            q.try_pop(),
            Some(RaftMessage::AppendEntriesReq { .. })
        ));
    }

    #[test]
    fn test_p0_peer_mtls_cert_identity_binds_san_and_cn_to_sender_id() {
        let cc = ClusterConfig::from_members(vec![
            MemberInfo {
                id: 1,
                name: "kvox-0".into(),
                peer_urls: vec![
                    "https://kvox-0.kvox-headless.default.svc.cluster.local:2380".into(),
                    "https://10.0.0.1:2380".into(),
                ],
                client_urls: vec![],
                is_learner: false,
            },
            MemberInfo {
                id: 2,
                name: "kvox-1".into(),
                peer_urls: vec![
                    "https://kvox-1.kvox-headless.default.svc.cluster.local:2380".into(),
                    "https://10.0.0.2:2380".into(),
                ],
                client_urls: vec![],
                is_learner: false,
            },
        ]);

        // Valid per-node cert for member 1
        let node1_cert = CertIdentities {
            common_name: Some("kvox-0".into()),
            dns_names: vec!["kvox-0.kvox-headless.default.svc.cluster.local".into()],
            ip_addrs: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
        };
        assert!(verify_peer_cert_identity(&node1_cert, 1, &cc).is_ok());
        // Member 1 cert impersonating member 2 MUST be rejected!
        assert!(verify_peer_cert_identity(&node1_cert, 2, &cc).is_err());

        // Loopback shared IP SAN with explicit CN=kvox-0 still CANNOT impersonate kvox-1!
        let loopback_cc = ClusterConfig::from_members(vec![
            MemberInfo {
                id: 1,
                name: "kvox-0".into(),
                peer_urls: vec!["https://127.0.0.1:2380".into()],
                client_urls: vec![],
                is_learner: false,
            },
            MemberInfo {
                id: 2,
                name: "kvox-1".into(),
                peer_urls: vec!["https://127.0.0.1:2381".into()],
                client_urls: vec![],
                is_learner: false,
            },
        ]);
        let loopback_node1 = CertIdentities {
            common_name: Some("kvox-0".into()),
            dns_names: vec![],
            ip_addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        };
        assert!(verify_peer_cert_identity(&loopback_node1, 1, &loopback_cc).is_ok());
        assert!(verify_peer_cert_identity(&loopback_node1, 2, &loopback_cc).is_err());

        // Valid wildcard DNS SAN cert (cert-manager StatefulSet style)
        let wildcard_cert = CertIdentities {
            common_name: Some("kvox-peer".into()),
            dns_names: vec!["*.kvox-headless.default.svc.cluster.local".into()],
            ip_addrs: vec![],
        };
        assert!(verify_peer_cert_identity(&wildcard_cert, 1, &cc).is_ok());
        assert!(verify_peer_cert_identity(&wildcard_cert, 2, &cc).is_ok());
        // Unknown member ID 99 must fail-closed!
        assert!(verify_peer_cert_identity(&wildcard_cert, 99, &cc).is_err());

        // Rogue cert signed by Peer CA with unrelated CN/SAN must be rejected!
        let rogue_cert = CertIdentities {
            common_name: Some("rogue-client".into()),
            dns_names: vec!["evil.example.com".into()],
            ip_addrs: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99))],
        };
        assert!(verify_peer_cert_identity(&rogue_cert, 1, &cc).is_err());
        assert!(verify_peer_cert_identity(&rogue_cert, 2, &cc).is_err());
    }

    #[tokio::test]
    async fn test_p0_peer_rejects_legacy_non_kvpx_downgrade_and_forged_sender_id() {
        let (tx, mut rx) = mpsc::channel(16);
        let (_sd_tx, mut sd_rx) = watch::channel(false);
        let caps = Arc::new(RwLock::new(FxHashMap::default()));
        let cc = Arc::new(RwLock::new(ClusterConfig::from_voters(&[1, 2, 3])));

        // 1. Legacy non-KVPX frame attempting to bypass cluster_id verification MUST fail!
        let (mut client, server) = tokio::io::duplex(4096);
        let mut sd1 = sd_rx.clone();
        let tx1 = tx.clone();
        let caps1 = Arc::clone(&caps);
        let cc1 = Arc::clone(&cc);
        let srv1 = tokio::spawn(async move {
            read_peer_stream(1, 0xABCD, server, None, tx1, caps1, cc1, &mut sd1).await
        });

        let mut frame = BytesMut::new();
        let mut scratch = BytesMut::new();
        append_framed(
            &RaftMessage::PreVoteReq {
                term: 10,
                candidate_id: 2,
                last_log_index: 0,
                last_log_term: 0,
            },
            &mut scratch,
            &mut frame,
        );
        // Pad to >= PEER_HANDSHAKE_LEN so read_exact completes and checks magic
        frame.put_slice(&[0u8; 32]);
        let _ = client.write_all(&frame).await;
        drop(client);
        let res1 = srv1.await.expect("srv1 join");
        assert!(res1.is_err(), "non-KVPX legacy downgrade must be rejected");
        assert!(rx.try_recv().is_err(), "no message should be delivered");

        // 2. Valid KVPX handshake as sender_id=2, then sending RaftMessage claiming sender_id=3 MUST fail!
        let (mut client2, server2) = tokio::io::duplex(4096);
        let tx2 = tx.clone();
        let caps2 = Arc::clone(&caps);
        let cc2 = Arc::clone(&cc);
        let srv2 = tokio::spawn(async move {
            read_peer_stream(1, 0xABCD, server2, None, tx2, caps2, cc2, &mut sd_rx).await
        });

        let hs2 = PeerHandshake::current(2, 0xABCD);
        client2.write_all(&hs2.encode()).await.expect("write hs2");
        let mut srv_hs = [0u8; PEER_HANDSHAKE_LEN];
        client2
            .read_exact(&mut srv_hs)
            .await
            .expect("read server hs");

        let mut forged = BytesMut::new();
        append_framed(
            &RaftMessage::RequestVoteReq {
                term: 99,
                candidate_id: 3, // FORGED: handshake authenticated as 2!
                last_log_index: 0,
                last_log_term: 0,
                is_leader_transfer: false,
            },
            &mut scratch,
            &mut forged,
        );
        client2
            .write_all(&forged)
            .await
            .expect("write forged frame");
        let res2 = srv2.await.expect("srv2 join");
        assert!(res2.is_err(), "forged sender_id must close peer stream");
        assert_eq!(
            res2.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(
            rx.try_recv().is_err(),
            "forged RaftMessage must never be delivered to RaftCore"
        );
    }

    #[tokio::test]
    async fn test_p1_peer_dns_san_mtls_and_pod_ip_change_dynamic_reconnect() {
        use crate::config::TlsConfig;
        use kvox_consensus::MemberInfo;
        use std::process::Command;

        let dir = tempfile::tempdir().expect("tempdir");
        let p = dir.path();

        // Generate a Peer CA and TWO peer certs signed ONLY with Kubernetes DNS SANs (ZERO IP SANs!):
        // - peer1: DNS:kvox-0.kvox-headless.default.svc.cluster.local
        // - peer2: DNS:kvox-1.kvox-headless.default.svc.cluster.local, DNS:*.kvox-headless.default.svc.cluster.local
        let ca_key = p.join("ca.key");
        let ca_crt = p.join("ca.crt");
        let gen = |args: &[&str]| {
            let out = Command::new("openssl")
                .args(args)
                .output()
                .expect("openssl");
            assert!(
                out.status.success(),
                "openssl failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        gen(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_crt.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=kvox-peer-ca",
        ]);
        let issue_dns_cert = |name: &str, cn: &str, san: &str| {
            let key = p.join(format!("{name}.key"));
            let csr = p.join(format!("{name}.csr"));
            let crt = p.join(format!("{name}.crt"));
            let ext = p.join(format!("{name}.ext"));
            std::fs::write(&ext, format!("subjectAltName={san}\n")).expect("write ext");
            gen(&[
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                csr.to_str().unwrap(),
                "-subj",
                &format!("/CN={cn}"),
            ]);
            gen(&[
                "x509",
                "-req",
                "-in",
                csr.to_str().unwrap(),
                "-CA",
                ca_crt.to_str().unwrap(),
                "-CAkey",
                ca_key.to_str().unwrap(),
                "-CAcreateserial",
                "-out",
                crt.to_str().unwrap(),
                "-days",
                "1",
                "-extfile",
                ext.to_str().unwrap(),
            ]);
            (crt, key)
        };

        let (p1_crt, p1_key) = issue_dns_cert(
            "peer1",
            "kvox-0",
            "DNS:kvox-0.kvox-headless.default.svc.cluster.local",
        );
        let (p2_crt, p2_key) = issue_dns_cert(
            "peer2",
            "kvox-1",
            "DNS:kvox-1.kvox-headless.default.svc.cluster.local,DNS:*.kvox-headless.default.svc.cluster.local",
        );

        let tls1 = TlsConfig {
            cert_file: Some(p1_crt),
            key_file: Some(p1_key),
            trusted_ca_file: Some(ca_crt.clone()),
            client_cert_auth: true,
        };
        let tls2 = TlsConfig {
            cert_file: Some(p2_crt),
            key_file: Some(p2_key),
            trusted_ca_file: Some(ca_crt),
            client_cert_auth: true,
        };

        let acc1 =
            ReloadableTlsAcceptor::new("p1-in", tls1.clone(), &[b"kvox-peer/1"]).expect("acc1");
        let conn1 = ReloadableTlsConnector::new("p1-out", tls1).expect("conn1");
        let acc2 =
            ReloadableTlsAcceptor::new("p2-in", tls2.clone(), &[b"kvox-peer/1"]).expect("acc2");
        let conn2 = ReloadableTlsConnector::new("p2-out", tls2).expect("conn2");

        // Allocate 3 ephemeral ports: p1_listen, p2_pod_v1, p2_pod_v2 (simulating Pod IP/endpoint rotation).
        let mut ports = Vec::new();
        for _ in 0..3 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let (p1_addr, p2_addr_v1, p2_addr_v2) = (ports[0], ports[1], ports[2]);

        let dns_table: Arc<RwLock<FxHashMap<String, SocketAddr>>> =
            Arc::new(RwLock::new(FxHashMap::from_iter([
                (
                    "kvox-0.kvox-headless.default.svc.cluster.local".to_string(),
                    p1_addr,
                ),
                // Start with kvox-1 UNRESOLVED in CoreDNS (proves deferred startup DNS discovery!).
            ])));
        let make_resolver = |tbl: Arc<RwLock<FxHashMap<String, SocketAddr>>>| -> CustomDnsResolver {
            Arc::new(move |ep: &PeerEndpoint| tbl.read().get(&ep.host).copied().map(|a| vec![a]))
        };

        let cc = ClusterConfig::from_members(vec![
            MemberInfo {
                id: 1,
                name: "kvox-0".into(),
                peer_urls: vec![
                    "https://kvox-0.kvox-headless.default.svc.cluster.local:2380".into(),
                ],
                client_urls: Vec::new(),
                is_learner: false,
            },
            MemberInfo {
                id: 2,
                name: "kvox-1".into(),
                peer_urls: vec![
                    "https://kvox-1.kvox-headless.default.svc.cluster.local:2380".into(),
                ],
                client_urls: Vec::new(),
                is_learner: false,
            },
        ]);

        let (sd1_tx, sd1_rx) = watch::channel(false);
        let (in1_tx, _in1_rx) = mpsc::channel(32);
        // Peer 1 boots cleanly BEFORE peer 2 even exists in DNS!
        let t1 = PeerTransport::start_with_resolver(
            1,
            0x2026,
            &[p1_addr],
            &[],
            cc.clone(),
            in1_tx,
            0,
            acc1,
            conn1,
            Some(make_resolver(Arc::clone(&dns_table))),
            sd1_rx,
        );

        // Now Pod kvox-1 starts on IP/port v1 and CoreDNS publishes its A record.
        let (sd2a_tx, sd2a_rx) = watch::channel(false);
        let (in2a_tx, mut in2a_rx) = mpsc::channel(32);
        let _t2a = PeerTransport::start_with_resolver(
            2,
            0x2026,
            &[p2_addr_v1],
            &[],
            cc.clone(),
            in2a_tx,
            0,
            acc2.clone(),
            conn2.clone(),
            Some(make_resolver(Arc::clone(&dns_table))),
            sd2a_rx,
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        dns_table.write().insert(
            "kvox-1.kvox-headless.default.svc.cluster.local".into(),
            p2_addr_v1,
        );

        // Send Raft message over DNS SAN mTLS (NO IP SAN on cert -> MUST use ServerName::DnsName!).
        t1.send(OutboundMessage {
            to: 2,
            msg: RaftMessage::PreVoteReq {
                term: 1,
                candidate_id: 1,
                last_log_index: 0,
                last_log_term: 0,
            },
        });
        let got_v1 = tokio::time::timeout(Duration::from_secs(3), in2a_rx.recv())
            .await
            .expect("DNS SAN mTLS delivery to v1 timed out")
            .expect("msg");
        assert!(matches!(got_v1, RaftMessage::PreVoteReq { term: 1, .. }));

        // Simulate Kubernetes Pod restart on a BRAND NEW IP/port (v2) with SAME DNS hostname!
        let _ = sd2a_tx.send(true);
        tokio::time::sleep(Duration::from_millis(80)).await;

        let (sd2b_tx, sd2b_rx) = watch::channel(false);
        let (in2b_tx, mut in2b_rx) = mpsc::channel(32);
        let _t2b = PeerTransport::start_with_resolver(
            2,
            0x2026,
            &[p2_addr_v2],
            &[],
            cc,
            in2b_tx,
            0,
            acc2,
            conn2,
            Some(make_resolver(Arc::clone(&dns_table))),
            sd2b_rx,
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        dns_table.write().insert(
            "kvox-1.kvox-headless.default.svc.cluster.local".into(),
            p2_addr_v2,
        );

        // Send messages until PeerTransport observes dead v1 TCP socket, re-resolves DNS -> v2,
        // and reconnects over DNS SAN mTLS!
        let mut got_v2 = None;
        for term in 2..=10u64 {
            t1.send(OutboundMessage {
                to: 2,
                msg: RaftMessage::PreVoteReq {
                    term,
                    candidate_id: 1,
                    last_log_index: 0,
                    last_log_term: 0,
                },
            });
            if let Ok(Some(m)) =
                tokio::time::timeout(Duration::from_millis(200), in2b_rx.recv()).await
            {
                got_v2 = Some(m);
                break;
            }
        }
        assert!(
            got_v2.is_some(),
            "PeerTransport must dynamically re-resolve DNS and reconnect after Pod IP change"
        );

        let _ = sd1_tx.send(true);
        let _ = sd2b_tx.send(true);
    }

    #[tokio::test]
    async fn test_r16_cross_version_peer_capability_negotiation_legacy_interoperability() {
        use kvox_consensus::wire::{
            PEER_FEAT_FOLLOWER_READ_INDEX, PEER_FEAT_MEMBER_ATTRS, PEER_FEAT_PEER_CLOCK_ECHO,
            PEER_FEAT_PEER_FORWARD, PEER_FEAT_STREAM_SNAPSHOT, PEER_WIRE_MAX_VERSION,
            PEER_WIRE_MIN_VERSION,
        };

        let (tx, mut rx) = mpsc::channel(16);
        let (_sd_tx, mut sd_rx) = watch::channel(false);
        let caps = Arc::new(RwLock::new(FxHashMap::default()));
        let cc = Arc::new(RwLock::new(ClusterConfig::from_voters(&[1, 2, 3])));

        // Phase 1: Legacy pre-R16 peer (node 2) connects advertising only v0.5 features
        // (NO PEER_FEAT_FOLLOWER_READ_INDEX and NO PEER_FEAT_PEER_FORWARD).
        let legacy_features =
            PEER_FEAT_MEMBER_ATTRS | PEER_FEAT_PEER_CLOCK_ECHO | PEER_FEAT_STREAM_SNAPSHOT;
        let (mut legacy_client, server1) = tokio::io::duplex(4096);
        let mut sd1 = sd_rx.clone();
        let tx1 = tx.clone();
        let caps1 = Arc::clone(&caps);
        let cc1 = Arc::clone(&cc);
        let srv1 = tokio::spawn(async move {
            read_peer_stream(1, 0xCAFE, server1, None, tx1, caps1, cc1, &mut sd1).await
        });

        let legacy_hs = PeerHandshake {
            min_version: PEER_WIRE_MIN_VERSION,
            max_version: PEER_WIRE_MAX_VERSION,
            features: legacy_features,
            sender_id: 2,
            cluster_id: 0xCAFE,
        };
        legacy_client
            .write_all(&legacy_hs.encode())
            .await
            .expect("write legacy hs");
        let mut srv_hs_buf = [0u8; PEER_HANDSHAKE_LEN];
        legacy_client
            .read_exact(&mut srv_hs_buf)
            .await
            .expect("read server hs");
        let srv_hs = PeerHandshake::decode(&srv_hs_buf).expect("decode server hs");
        assert_eq!(srv_hs.sender_id, 1);
        assert_eq!(srv_hs.cluster_id, 0xCAFE);
        assert_eq!(
            srv_hs.features & PEER_FEAT_FOLLOWER_READ_INDEX,
            PEER_FEAT_FOLLOWER_READ_INDEX
        );

        // Send a standard Raft message over the mixed-version connection to prove clean interop.
        let mut scratch = BytesMut::new();
        let mut frame = BytesMut::new();
        append_framed(
            &RaftMessage::PreVoteReq {
                term: 5,
                candidate_id: 2,
                last_log_index: 10,
                last_log_term: 4,
            },
            &mut scratch,
            &mut frame,
        );
        legacy_client
            .write_all(&frame)
            .await
            .expect("write raft msg");
        let delivered = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("recv timeout")
            .expect("msg");
        assert!(matches!(
            delivered,
            RaftMessage::PreVoteReq {
                term: 5,
                candidate_id: 2,
                ..
            }
        ));

        // Server MUST record legacy peer's reduced feature bitmask (forcing tonic fallback, no R16 frames).
        let recorded_legacy = caps.read().get(&2).copied().expect("legacy caps recorded");
        assert!(!recorded_legacy.supports_follower_read_index());
        assert!(!recorded_legacy.supports_peer_forward());
        assert!(recorded_legacy.supports_stream_snapshot());
        assert_eq!(recorded_legacy.features & PEER_FEAT_FOLLOWER_READ_INDEX, 0);
        assert_eq!(recorded_legacy.features & PEER_FEAT_PEER_FORWARD, 0);

        drop(legacy_client);
        let _ = srv1.await;

        // Phase 2: Rolling upgrade completes — node 2 reconnects as an R16 peer advertising full features.
        let (mut r16_client, server2) = tokio::io::duplex(4096);
        let caps2 = Arc::clone(&caps);
        let srv2 = tokio::spawn(async move {
            read_peer_stream(1, 0xCAFE, server2, None, tx, caps2, cc, &mut sd_rx).await
        });

        let r16_hs = PeerHandshake::current(2, 0xCAFE);
        r16_client
            .write_all(&r16_hs.encode())
            .await
            .expect("write r16 hs");
        r16_client
            .read_exact(&mut srv_hs_buf)
            .await
            .expect("read server hs 2");
        r16_client.write_all(&frame).await.expect("write msg 2");
        let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("recv 2 timeout")
            .expect("msg 2");

        // Negotiated capabilities MUST flip on dynamically without restarting node 1!
        let recorded_r16 = caps.read().get(&2).copied().expect("r16 caps recorded");
        assert!(recorded_r16.supports_follower_read_index());
        assert!(recorded_r16.supports_peer_forward());
        assert_ne!(recorded_r16.features & PEER_FEAT_FOLLOWER_READ_INDEX, 0);
        assert_ne!(recorded_r16.features & PEER_FEAT_PEER_FORWARD, 0);

        drop(r16_client);
        let _ = srv2.await;
    }
}
