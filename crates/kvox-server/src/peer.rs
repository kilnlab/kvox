use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use kvox_consensus::wire::{
    decode_message, encode_message, negotiate_handshake, NegotiatedPeerCaps, PeerHandshake,
    PEER_HANDSHAKE_LEN, PEER_WIRE_MAGIC,
};
use kvox_consensus::{ClusterConfig, NodeId, OutboundMessage, RaftMessage};
use parking_lot::{Mutex, RwLock};
use rustc_hash::FxHashMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Notify};

use crate::config::{parse_url_socket_addr, PeerSpec};
use crate::tls::{server_name_for_addr, ReloadableTlsAcceptor, ReloadableTlsConnector};

const MAX_FRAME_LEN: usize = 64 * 1024 * 1024;
/// Hard cap on queued outbound Raft frames per peer (count & byte budget).
/// When exceeded (e.g. partitioned or slow peer), oldest queued frames are safely dropped;
/// Raft automatically retransmits via `match_index` or transitions to streaming `InstallSnapshot`.
const MAX_PEER_OUT_MSGS: usize = 512;
const MAX_PEER_OUT_BYTES: usize = 16 * 1024 * 1024;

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
        _ => 128,
    }
}

struct OutQueueInner {
    items: VecDeque<(RaftMessage, usize)>,
    total_bytes: usize,
    closed: bool,
}

/// Bounded drop-oldest outbound queue per peer (zero `mpsc::unbounded_channel`).
pub struct PeerOutQueue {
    inner: Mutex<OutQueueInner>,
    notify: Notify,
}

impl PeerOutQueue {
    fn new() -> Self {
        Self {
            inner: Mutex::new(OutQueueInner {
                items: VecDeque::with_capacity(64),
                total_bytes: 0,
                closed: false,
            }),
            notify: Notify::new(),
        }
    }

    pub fn push(&self, msg: RaftMessage) {
        let sz = estimate_msg_bytes(&msg);
        let mut q = self.inner.lock();
        if q.closed {
            return;
        }
        // Drop oldest frames when exceeding either count or byte ceiling so a dead/slow peer
        // can NEVER inflate server heap!
        while !q.items.is_empty()
            && (q.items.len() >= MAX_PEER_OUT_MSGS
                || q.total_bytes.saturating_add(sz) > MAX_PEER_OUT_BYTES)
        {
            if let Some((_, old_sz)) = q.items.pop_front() {
                q.total_bytes = q.total_bytes.saturating_sub(old_sz);
            }
        }
        q.total_bytes = q.total_bytes.saturating_add(sz);
        q.items.push_back((msg, sz));
        drop(q);
        self.notify.notify_one();
    }

    fn close(&self) {
        self.inner.lock().closed = true;
        self.notify.notify_waiters();
    }

    fn try_pop(&self) -> Option<RaftMessage> {
        let mut q = self.inner.lock();
        let (msg, sz) = q.items.pop_front()?;
        q.total_bytes = q.total_bytes.saturating_sub(sz);
        Some(msg)
    }

    async fn pop(&self) -> Option<RaftMessage> {
        loop {
            let notified = self.notify.notified();
            {
                let mut q = self.inner.lock();
                if let Some((msg, sz)) = q.items.pop_front() {
                    q.total_bytes = q.total_bytes.saturating_sub(sz);
                    return Some(msg);
                }
                if q.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
}

struct PeerLink {
    addr: SocketAddr,
    queue: Arc<PeerOutQueue>,
    stop_tx: watch::Sender<bool>,
}

/// High-throughput persistent multiplexed binary TCP transport between cluster peers,
/// supporting explicit wire protocol version/capability handshakes (`KVPX` v2 with
/// transparent v0.5.0 fallback), bounded drop-oldest outbound queues, dynamic online
/// peer addition/updates/removal, and optional pure-`rustls` peer TLS / mTLS.
pub struct PeerTransport {
    self_id: NodeId,
    cluster_id: u64,
    peer_latency_ms: u64,
    tls_connector: Option<Arc<ReloadableTlsConnector>>,
    shutdown: watch::Receiver<bool>,
    senders: FxHashMap<NodeId, PeerLink>,
    peer_caps: Arc<RwLock<FxHashMap<NodeId, NegotiatedPeerCaps>>>,
}

impl PeerTransport {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        self_id: NodeId,
        cluster_id: u64,
        listen_addr: SocketAddr,
        peers: &[PeerSpec],
        inbound_tx: mpsc::Sender<RaftMessage>,
        peer_latency_ms: u64,
        tls_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
        tls_connector: Option<Arc<ReloadableTlsConnector>>,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        let peer_caps = Arc::new(RwLock::new(FxHashMap::default()));
        // Spawn inbound TCP (or rustls mTLS) listener
        let in_tx = inbound_tx.clone();
        let in_shutdown = shutdown.clone();
        let in_caps = Arc::clone(&peer_caps);
        tokio::spawn(async move {
            inbound_listener_loop(
                self_id,
                cluster_id,
                listen_addr,
                in_tx,
                tls_acceptor,
                in_caps,
                in_shutdown,
            )
            .await;
        });

        let mut transport = Self {
            self_id,
            cluster_id,
            peer_latency_ms,
            tls_connector,
            shutdown,
            senders: FxHashMap::default(),
            peer_caps,
        };

        for p in peers {
            if p.id != self_id {
                transport.upsert_peer(p.id, p.peer_addr);
            }
        }
        transport
    }

    pub fn upsert_peer(&mut self, peer_id: NodeId, addr: SocketAddr) {
        if peer_id == self.self_id {
            return;
        }
        if let Some(existing) = self.senders.get(&peer_id) {
            if existing.addr == addr {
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
        let caps = Arc::clone(&self.peer_caps);
        let self_id = self.self_id;
        let cluster_id = self.cluster_id;
        let q_clone = Arc::clone(&queue);
        tokio::spawn(async move {
            outbound_peer_loop(
                self_id, cluster_id, peer_id, addr, q_clone, latency, tls_conn, caps, sd, stop_rx,
            )
            .await;
        });
        self.senders.insert(
            peer_id,
            PeerLink {
                addr,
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

    /// Reconciles active outbound TCP peer links with an updated [`ClusterConfig`].
    pub fn sync_cluster_config(&mut self, cc: &ClusterConfig) {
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
            if let Some(addr) = m
                .peer_urls
                .iter()
                .find_map(|u| parse_url_socket_addr(u).ok())
            {
                self.upsert_peer(m.id, addr);
            }
        }
    }

    /// Returns whether `peer_id` supports v0.6.0+ chunked streaming `InstallSnapshot`.
    /// Defaults to `true` before first handshake completes (v0.6.0 homogeneous clusters),
    /// and returns `false` if a legacy v0.5.0 peer was explicitly detected.
    pub fn peer_supports_stream_snapshot(&self, peer_id: NodeId) -> bool {
        self.peer_caps
            .read()
            .get(&peer_id)
            .is_none_or(|c| c.supports_stream_snapshot())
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

async fn inbound_listener_loop(
    self_id: NodeId,
    cluster_id: u64,
    listen_addr: SocketAddr,
    inbound_tx: mpsc::Sender<RaftMessage>,
    tls_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    peer_caps: Arc<RwLock<FxHashMap<NodeId, NegotiatedPeerCaps>>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let listener = match TcpListener::bind(listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(%listen_addr, error = %e, "failed to bind peer TCP listener");
            return;
        }
    };
    tracing::info!(
        %listen_addr,
        tls = tls_acceptor.is_some(),
        "peer binary TCP transport listening (wire v2 handshake enabled)"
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
                let _ = stream.set_nodelay(true);
                let tx = inbound_tx.clone();
                let mut sd = shutdown.clone();
                let acc = tls_acceptor.as_ref().map(|r| r.current());
                let caps = Arc::clone(&peer_caps);
                tokio::spawn(async move {
                    if let Some(acceptor) = acc {
                        match acceptor.accept(stream).await {
                            Ok(tls_stream) => {
                                if let Err(e) = read_peer_stream(
                                    self_id,
                                    cluster_id,
                                    tls_stream,
                                    tx,
                                    caps,
                                    &mut sd,
                                )
                                .await
                                {
                                    tracing::debug!(%remote, error = %e, "peer inbound TLS connection closed");
                                }
                            }
                            Err(e) => {
                                tracing::warn!(%remote, error = %e, "peer inbound TLS/mTLS handshake failed");
                            }
                        }
                    } else if let Err(e) =
                        read_peer_stream(self_id, cluster_id, stream, tx, caps, &mut sd).await
                    {
                        tracing::debug!(%remote, error = %e, "peer inbound connection closed");
                    }
                });
            }
        }
    }
}

async fn read_peer_stream<S: AsyncRead + AsyncWrite + Unpin>(
    self_id: NodeId,
    cluster_id: u64,
    mut stream: S,
    inbound_tx: mpsc::Sender<RaftMessage>,
    peer_caps: Arc<RwLock<FxHashMap<NodeId, NegotiatedPeerCaps>>>,
    shutdown: &mut watch::Receiver<bool>,
) -> std::io::Result<()> {
    let mut first4 = [0u8; 4];
    tokio::select! {
        _ = shutdown.changed() => {
            if *shutdown.borrow() {
                return Ok(());
            }
        }
        res = stream.read_exact(&mut first4) => {
            res?;
        }
    }

    // Negotiate v2 peer handshake (`KVPX`) or seamlessly fall back to legacy v0.5.0 framing!
    let mut pending_first_len: Option<[u8; 4]> = None;
    if first4 == PEER_WIRE_MAGIC {
        let mut hs_buf = [0u8; PEER_HANDSHAKE_LEN];
        hs_buf[0..4].copy_from_slice(&first4);
        stream.read_exact(&mut hs_buf[4..]).await?;
        let remote_hs = PeerHandshake::decode(&hs_buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let local_hs = PeerHandshake::current(self_id, cluster_id);
        // Reply with our handshake BEFORE negotiating so incompatible peers get a clean error.
        stream.write_all(&local_hs.encode()).await?;
        stream.flush().await?;
        let negotiated = negotiate_handshake(local_hs, remote_hs).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string())
        })?;
        if negotiated.remote_id != 0 {
            peer_caps.write().insert(negotiated.remote_id, negotiated);
        }
    } else {
        // Legacy v0.5.0 peer: `first4` is the length prefix of frame #1.
        pending_first_len = Some(first4);
    }

    let mut len_buf = [0u8; 4];
    loop {
        if let Some(first_len) = pending_first_len.take() {
            len_buf = first_len;
        } else {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return Ok(());
                    }
                    continue;
                }
                res = stream.read_exact(&mut len_buf) => {
                    res?;
                }
            }
        }

        let frame_len = u32::from_le_bytes(len_buf) as usize;
        if frame_len == 0 || frame_len > MAX_FRAME_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid peer frame length {frame_len}"),
            ));
        }
        let mut body = vec![0u8; frame_len];
        stream.read_exact(&mut body).await?;
        match decode_message(Bytes::from(body)) {
            Ok(msg) => {
                if inbound_tx.send(msg).await.is_err() {
                    return Ok(());
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to decode peer RaftMessage");
            }
        }
    }
}

enum PeerConn {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl PeerConn {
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
    addr: SocketAddr,
    queue: Arc<PeerOutQueue>,
    peer_latency_ms: u64,
    tls_connector: Option<Arc<ReloadableTlsConnector>>,
    peer_caps: Arc<RwLock<FxHashMap<NodeId, NegotiatedPeerCaps>>>,
    mut shutdown: watch::Receiver<bool>,
    mut peer_stop: watch::Receiver<bool>,
) {
    let mut stream: Option<PeerConn> = None;
    let mut write_buf = BytesMut::with_capacity(64 * 1024);
    let mut frame_scratch = BytesMut::with_capacity(16 * 1024);

    loop {
        let first = tokio::select! {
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
            msg = queue.pop() => {
                match msg {
                    Some(m) => m,
                    None => break,
                }
            }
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
                addr,
                tls_connector.as_ref(),
                &peer_caps,
                &payload,
            )
            .await
            {
                tracing::debug!(peer_id, %addr, error = %e, "peer send error");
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
            addr,
            tls_connector.as_ref(),
            &peer_caps,
            &write_buf,
        )
        .await
        {
            tracing::debug!(peer_id, %addr, error = %e, "peer write error, reconnecting");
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
    addr: SocketAddr,
    tls_connector: Option<&Arc<ReloadableTlsConnector>>,
    peer_caps: &Arc<RwLock<FxHashMap<NodeId, NegotiatedPeerCaps>>>,
    payload: &[u8],
) -> std::io::Result<()> {
    if stream_opt.is_none() {
        let tcp = tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(addr))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout"))??;
        let _ = tcp.set_nodelay(true);
        let mut conn = if let Some(reloader) = tls_connector {
            let connector = reloader.current();
            let server_name = server_name_for_addr(addr);
            let tls = tokio::time::timeout(
                Duration::from_millis(1000),
                connector.connect(server_name, tcp),
            )
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "peer TLS timeout"))??;
            PeerConn::Tls(Box::new(tls))
        } else {
            PeerConn::Plain(tcp)
        };

        // Perform explicit Peer wire protocol v2 handshake (KVPX).
        let local_hs = PeerHandshake::current(self_id, cluster_id);
        conn.write_all_and_flush(&local_hs.encode()).await?;
        let mut reply_buf = [0u8; PEER_HANDSHAKE_LEN];
        match tokio::time::timeout(Duration::from_millis(500), conn.read_exact(&mut reply_buf))
            .await
        {
            Ok(Ok(())) => {
                let remote_hs = PeerHandshake::decode(&reply_buf).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })?;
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
        conn.write_all_and_flush(payload).await?;
    }
    Ok(())
}
