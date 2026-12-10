use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use retcd_consensus::wire::{decode_message, encode_message};
use retcd_consensus::{ClusterConfig, NodeId, OutboundMessage, RaftMessage};
use rustc_hash::FxHashMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

use crate::config::{parse_url_socket_addr, PeerSpec};
use crate::tls::{server_name_for_addr, ReloadableTlsAcceptor, ReloadableTlsConnector};

const MAX_FRAME_LEN: usize = 64 * 1024 * 1024;

struct PeerLink {
    addr: SocketAddr,
    tx: mpsc::UnboundedSender<RaftMessage>,
    stop_tx: watch::Sender<bool>,
}

/// High-throughput persistent multiplexed binary TCP transport between cluster peers,
/// supporting dynamic online peer addition, URL updates, removal, and optional pure-`rustls`
/// peer TLS / mTLS.
///
/// Outbound tasks greedily coalesce queued frames into a single `write_all` syscall
/// with `TCP_NODELAY`, eliminating HTTP/2 and protobuf overhead on internal Raft traffic.
pub struct PeerTransport {
    self_id: NodeId,
    peer_latency_ms: u64,
    tls_connector: Option<Arc<ReloadableTlsConnector>>,
    shutdown: watch::Receiver<bool>,
    senders: FxHashMap<NodeId, PeerLink>,
}

impl PeerTransport {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        self_id: NodeId,
        listen_addr: SocketAddr,
        peers: &[PeerSpec],
        inbound_tx: mpsc::UnboundedSender<RaftMessage>,
        peer_latency_ms: u64,
        tls_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
        tls_connector: Option<Arc<ReloadableTlsConnector>>,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        // Spawn inbound TCP (or rustls mTLS) listener
        let in_tx = inbound_tx.clone();
        let in_shutdown = shutdown.clone();
        tokio::spawn(async move {
            inbound_listener_loop(listen_addr, in_tx, tls_acceptor, in_shutdown).await;
        });

        let mut transport = Self {
            self_id,
            peer_latency_ms,
            tls_connector,
            shutdown,
            senders: FxHashMap::default(),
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
            let _ = existing.stop_tx.send(true);
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = watch::channel(false);
        let sd = self.shutdown.clone();
        let latency = self.peer_latency_ms;
        let tls_conn = self.tls_connector.clone();
        tokio::spawn(async move {
            outbound_peer_loop(peer_id, addr, rx, latency, tls_conn, sd, stop_rx).await;
        });
        self.senders.insert(peer_id, PeerLink { addr, tx, stop_tx });
    }

    pub fn remove_peer(&mut self, peer_id: NodeId) {
        if let Some(old) = self.senders.remove(&peer_id) {
            let _ = old.stop_tx.send(true);
        }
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

    #[inline]
    pub fn send(&self, msg: OutboundMessage) {
        if let Some(link) = self.senders.get(&msg.to) {
            let _ = link.tx.send(msg.msg);
        }
    }
}

async fn inbound_listener_loop(
    listen_addr: SocketAddr,
    inbound_tx: mpsc::UnboundedSender<RaftMessage>,
    tls_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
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
        "peer binary TCP transport listening"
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
                tokio::spawn(async move {
                    if let Some(acceptor) = acc {
                        match acceptor.accept(stream).await {
                            Ok(tls_stream) => {
                                if let Err(e) = read_peer_stream(tls_stream, tx, &mut sd).await {
                                    tracing::debug!(%remote, error = %e, "peer inbound TLS connection closed");
                                }
                            }
                            Err(e) => {
                                tracing::warn!(%remote, error = %e, "peer inbound TLS/mTLS handshake failed");
                            }
                        }
                    } else if let Err(e) = read_peer_stream(stream, tx, &mut sd).await {
                        tracing::debug!(%remote, error = %e, "peer inbound connection closed");
                    }
                });
            }
        }
    }
}

async fn read_peer_stream<S: AsyncRead + Unpin>(
    mut stream: S,
    inbound_tx: mpsc::UnboundedSender<RaftMessage>,
    shutdown: &mut watch::Receiver<bool>,
) -> std::io::Result<()> {
    let mut len_buf = [0u8; 4];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return Ok(());
                }
            }
            res = stream.read_exact(&mut len_buf) => {
                res?;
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
                        if inbound_tx.send(msg).is_err() {
                            return Ok(());
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to decode peer RaftMessage");
                    }
                }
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
}

async fn outbound_peer_loop(
    peer_id: NodeId,
    addr: SocketAddr,
    mut rx: mpsc::UnboundedReceiver<RaftMessage>,
    peer_latency_ms: u64,
    tls_connector: Option<Arc<ReloadableTlsConnector>>,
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
            msg = rx.recv() => {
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
                match rx.try_recv() {
                    Ok(m) => batch.push(m),
                    Err(_) => break,
                }
            }
            write_buf.clear();
            for m in batch {
                append_framed(&m, &mut frame_scratch, &mut write_buf);
            }
            let payload = write_buf.split().freeze();
            tokio::time::sleep(Duration::from_millis(peer_latency_ms)).await;
            if let Err(e) = send_payload(&mut stream, addr, tls_connector.as_ref(), &payload).await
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
            match rx.try_recv() {
                Ok(m) => {
                    append_framed(&m, &mut frame_scratch, &mut write_buf);
                    count += 1;
                }
                Err(_) => break,
            }
        }

        if let Err(e) = send_payload(&mut stream, addr, tls_connector.as_ref(), &write_buf).await {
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

async fn send_payload(
    stream_opt: &mut Option<PeerConn>,
    addr: SocketAddr,
    tls_connector: Option<&Arc<ReloadableTlsConnector>>,
    payload: &[u8],
) -> std::io::Result<()> {
    if stream_opt.is_none() {
        let tcp = tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(addr))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout"))??;
        let _ = tcp.set_nodelay(true);
        let conn = if let Some(reloader) = tls_connector {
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
        *stream_opt = Some(conn);
    }
    if let Some(ref mut conn) = stream_opt {
        conn.write_all_and_flush(payload).await?;
    }
    Ok(())
}
