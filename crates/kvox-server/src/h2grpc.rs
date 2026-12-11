//! Zero-allocation, lock-free, connection-owned HTTP/2 + gRPC server (with HTTP/1.1
//! `/health`, `/version`, `/metrics` multiplexing on the client port and full RFC 7540
//! flow control for multi-MiB Kubernetes objects).
//!
//! Eliminates `tonic`/`hyper`/`axum`/`h2` cross-thread mutex contention and per-frame
//! `writev` syscalls:
//! - Each TCP connection runs inside one dedicated task with reusable `read_buf` & `write_buf`.
//! - Single-key latest `KV/Range` requests execute **completely inline** on the connection task
//!   with zero heap allocations, zero `tokio::spawn`, zero `HeaderMap`, and direct protobuf encoding.
//! - All ready responses (both inline `Range` and completed async `Put`/`Txn`/stream frames) are
//!   coalesced into a single batched `write_all` syscall per loop turn while strictly respecting
//!   HTTP/2 connection & per-stream flow-control windows.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use kvox_mvcc::{CommandResult, KeyRange, PutCmd, StateMachineCommand, StoredKv, TxnCmd};
use kvox_proto::curppb::curp_server::Curp;
use kvox_proto::etcdserverpb;
use kvox_proto::etcdserverpb::auth_server::Auth;
use kvox_proto::etcdserverpb::cluster_server::Cluster;
use kvox_proto::etcdserverpb::kv_server::Kv;
use kvox_proto::etcdserverpb::lease_client::LeaseClient;
use kvox_proto::etcdserverpb::lease_server::Lease;
use kvox_proto::etcdserverpb::maintenance_server::Maintenance;
use prost::Message;
use rustc_hash::{FxHashMap, FxHashSet};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch as tokio_watch, Notify, OwnedSemaphorePermit, Semaphore};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{StreamExt, StreamMap};
use tonic::metadata::MetadataValue;
use tonic::{Request, Status};

use crate::grpc::{map_node_err, GrpcService, PeerCertCn, ETCD_COMPAT_VERSION};
use crate::hpack::{
    encode_grpc_error_headers, HpackDecoder, RpcMethod, GRPC_OK_TRAILERS, GRPC_RESP_HEADERS,
    HTTP_503_JSON_HEADERS, HTTP_JSON_RESP_HEADERS,
};
use crate::node::{AuthCreds, KvoxNode};
use crate::tls::{extract_cert_common_name, ReloadableTlsAcceptor};
use crate::watch::{RegisterOutcome, Watcher, FILTER_NO_DELETE, FILTER_NO_PUT};

pub(crate) const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub(crate) const FRAME_DATA: u8 = 0x00;
pub(crate) const FRAME_HEADERS: u8 = 0x01;
pub(crate) const FRAME_PRIORITY: u8 = 0x02;
pub(crate) const FRAME_RST_STREAM: u8 = 0x03;
pub(crate) const FRAME_SETTINGS: u8 = 0x04;
pub(crate) const FRAME_PING: u8 = 0x06;
pub(crate) const FRAME_GOAWAY: u8 = 0x07;
pub(crate) const FRAME_WINDOW_UPDATE: u8 = 0x08;
pub(crate) const FRAME_CONTINUATION: u8 = 0x09;

pub(crate) const FLAG_END_STREAM: u8 = 0x01;
pub(crate) const FLAG_ACK: u8 = 0x01;
pub(crate) const FLAG_END_HEADERS: u8 = 0x04;
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;

const INITIAL_RECV_WINDOW: u32 = 16 * 1024 * 1024; // 16 MiB per stream (supports >4MiB K8s objects!)
pub(crate) const CONN_WINDOW_INC: u32 = 32 * 1024 * 1024; // 32 MiB connection window
const WATCH_FRAGMENT_BYTES: usize = 1_500_000; // Split large watch responses when `fragment = true`
pub(crate) const WATCH_STREAM_MAX_INFLIGHT: usize = 32; // Bounded per-stream H2 flow-control backpressure
pub(crate) const MAX_FORWARD_MSG_BYTES: usize = 64 * 1024 * 1024;
/// Hard per-connection outbound buffer cap (32 MiB): slow clients stalled beyond this
/// threshold receive `GOAWAY(ENHANCE_YOUR_CALM)` and are disconnected to protect server RAM.
pub(crate) const MAX_CONN_PENDING_OUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_STREAMS_PER_CONN: usize = 2048;
const CONN_DRAIN_TIMEOUT: Duration = Duration::from_millis(1_200);
const GRACEFUL_CLOSE_TIMEOUT: Duration = Duration::from_millis(1_500);

struct ActiveConnGuard {
    active: Arc<AtomicUsize>,
    zero_notify: Arc<Notify>,
    _permit: OwnedSemaphorePermit,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.zero_notify.notify_waiters();
        }
    }
}

struct InflightCounterGuard(Arc<AtomicUsize>);
impl Drop for InflightCounterGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Serves gRPC over HTTP/2 (plus HTTP/1.1 `/health`, `/livez`, `/readyz`, `/version`, `/metrics`)
/// on `listen_addr`, optionally wrapped in hot-reloadable pure-Rust `rustls` TLS / mTLS with
/// ALPN `["h2", "http/1.1"]`, enforcing `RLIMIT_NOFILE`-adaptive connection limits and graceful
/// HTTP/2 `GOAWAY` stream draining on shutdown.
pub async fn serve_h2_grpc(
    listen_addr: SocketAddr,
    node: Arc<KvoxNode>,
    tls_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    mut shutdown: tokio_watch::Receiver<bool>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    let svc = GrpcService::new(Arc::clone(&node));
    let conn_limit = node.cfg.effective_max_client_conns().max(8);
    let conn_sem = Arc::new(Semaphore::new(conn_limit));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let zero_notify = Arc::new(Notify::new());

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, remote) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "client TCP accept error");
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                    node.metrics
                        .connections_rejected_total
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(%remote, conn_limit, "client connection rejected: max_client_conns reached");
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                active_conns.fetch_add(1, Ordering::AcqRel);
                let guard = ActiveConnGuard {
                    active: Arc::clone(&active_conns),
                    zero_notify: Arc::clone(&zero_notify),
                    _permit: permit,
                };
                let n = Arc::clone(&node);
                let s = svc.clone();
                let sd = shutdown.clone();
                let acc = tls_acceptor.as_ref().map(|r| r.current());
                tokio::spawn(async move {
                    let _guard = guard;
                    if let Some(acceptor) = acc {
                        match acceptor.accept(stream).await {
                            Ok(tls_stream) => {
                                // Extract verified X.509 client cert CN once per mTLS connection.
                                let peer_cn: Option<Arc<str>> = if n.cfg.client_tls.client_cert_auth
                                {
                                    tls_stream
                                        .get_ref()
                                        .1
                                        .peer_certificates()
                                        .and_then(|certs| certs.first())
                                        .and_then(|leaf| extract_cert_common_name(leaf.as_ref()))
                                        .map(Arc::from)
                                } else {
                                    None
                                };
                                if let Err(e) =
                                    handle_connection(tls_stream, peer_cn, n, s, sd).await
                                {
                                    tracing::debug!(%remote, error = %e, "h2 TLS client connection ended");
                                }
                            }
                            Err(e) => {
                                tracing::debug!(%remote, error = %e, "client TLS/mTLS handshake failed");
                            }
                        }
                    } else if let Err(e) = handle_connection(stream, None, n, s, sd).await {
                        tracing::debug!(%remote, error = %e, "h2 client connection ended");
                    }
                });
            }
        }
    }

    // Wait briefly for existing HTTP/2 connections to emit GOAWAY and drain in-flight RPCs.
    let deadline = tokio::time::Instant::now() + GRACEFUL_CLOSE_TIMEOUT;
    while active_conns.load(Ordering::Acquire) > 0 {
        let notified = zero_notify.notified();
        if active_conns.load(Ordering::Acquire) == 0 {
            break;
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            break;
        }
    }
    Ok(())
}

pub(crate) enum ConnOut {
    UnaryOk {
        stream_id: u32,
        proto_bytes: Bytes,
    },
    UnaryErr {
        stream_id: u32,
        code: u32,
        message: String,
    },
    StreamHeaders {
        stream_id: u32,
    },
    StreamData {
        stream_id: u32,
        proto_bytes: Bytes,
        permit: Option<OwnedSemaphorePermit>,
    },
    StreamEnd {
        stream_id: u32,
        code: u32,
        message: String,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GoAwayPhase {
    Active,
    /// Phase 1 (gRFC A9): sent `GOAWAY(0x7fff_ffff, NO_ERROR)` + `PING`; still executing
    /// any in-flight `HEADERS` already on the wire until `PING ACK` arrives (or 100ms timeout).
    PrePing,
    /// Phase 2 (gRFC A9): sent final `GOAWAY(last_stream_id, NO_ERROR)`; rejecting any late
    /// `HEADERS` with `RST_STREAM(REFUSED_STREAM)` and draining all remaining in-flight RPCs.
    Draining,
}

const DRAIN_PING_OPAQUE: [u8; 8] = *b"KVOXDRN1";

struct ActiveStream {
    method: RpcMethod,
    auth_token: Option<Arc<str>>,
    header_buf: Vec<u8>,
    headers_complete: bool,
    data_buf: BytesMut,
    /// Present for bidirectional streaming RPCs (`Watch`, `LeaseKeepAlive`).
    stream_in_tx: Option<mpsc::Sender<Bytes>>,
    recv_unacked: u32,
    /// Global in-flight byte permits acquired incrementally while buffering multi-frame DATA
    /// (boxed cold field so single-frame hot RPCs keep `ActiveStream` tiny with 0 heap alloc).
    in_permits: Option<Box<(usize, Vec<OwnedSemaphorePermit>)>>,
}

struct PendingOutItem {
    stream_id: u32,
    /// Remaining gRPC-framed bytes (5-byte gRPC prefix + protobuf body) to send via DATA frames.
    remaining: Bytes,
    /// Optional trailing HEADERS (`END_STREAM`) to emit once `remaining` drains completely.
    trailers: Option<(u32, String)>,
    /// Optional stream backpressure permit released only after bytes are flushed to TCP.
    _permit: Option<OwnedSemaphorePermit>,
}

/// RFC 7540 outbound connection & per-stream flow-control tracker.
///
/// Zero-overhead fast path for normal small responses: checks 3 integers and writes directly.
/// For large (>64 KiB / multi-MiB) responses, chunks DATA frames respecting both peer
/// `MAX_FRAME_SIZE` and peer flow-control windows, queuing remainders until `WINDOW_UPDATE`.
pub(crate) struct H2FlowState {
    peer_conn_window: i64,
    peer_initial_stream_window: i64,
    pub(crate) peer_max_frame_size: usize,
    stream_windows: FxHashMap<u32, i64>,
    pending: VecDeque<PendingOutItem>,
    pending_bytes: usize,
}

impl H2FlowState {
    pub(crate) fn new() -> Self {
        Self {
            peer_conn_window: 65_535,
            peer_initial_stream_window: 65_535,
            peer_max_frame_size: 16_384,
            stream_windows: FxHashMap::default(),
            pending: VecDeque::new(),
            pending_bytes: 0,
        }
    }

    #[inline]
    pub(crate) fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    #[inline]
    fn stream_window(&self, stream_id: u32) -> i64 {
        if self.stream_windows.is_empty() {
            return self.peer_initial_stream_window;
        }
        self.stream_windows
            .get(&stream_id)
            .copied()
            .unwrap_or(self.peer_initial_stream_window)
    }

    #[inline]
    fn has_pending_for(&self, stream_id: u32) -> bool {
        !self.pending.is_empty() && self.pending.iter().any(|p| p.stream_id == stream_id)
    }

    #[inline]
    fn can_send_inline(&self, stream_id: u32, data_len: usize) -> bool {
        data_len <= self.peer_max_frame_size
            && self.pending.is_empty()
            && self.peer_conn_window >= data_len as i64
            && self.stream_window(stream_id) >= data_len as i64
    }

    #[inline]
    fn consume_inline_complete(&mut self, stream_id: u32, data_len: usize) {
        self.peer_conn_window -= data_len as i64;
        if !self.stream_windows.is_empty() {
            self.stream_windows.remove(&stream_id);
        }
    }

    pub(crate) fn on_peer_initial_window(&mut self, new_init: i64) {
        let delta = new_init - self.peer_initial_stream_window;
        self.peer_initial_stream_window = new_init;
        for w in self.stream_windows.values_mut() {
            *w += delta;
        }
    }

    pub(crate) fn on_window_update(&mut self, stream_id: u32, inc: u32) {
        if stream_id == 0 {
            self.peer_conn_window = self.peer_conn_window.saturating_add(inc as i64);
        } else {
            let entry = self
                .stream_windows
                .entry(stream_id)
                .or_insert(self.peer_initial_stream_window);
            *entry = entry.saturating_add(inc as i64);
        }
    }

    pub(crate) fn on_stream_reset(&mut self, stream_id: u32) {
        self.stream_windows.remove(&stream_id);
        let mut removed = 0usize;
        self.pending.retain(|p| {
            if p.stream_id == stream_id {
                removed = removed.saturating_add(p.remaining.len());
                false
            } else {
                true
            }
        });
        self.pending_bytes = self.pending_bytes.saturating_sub(removed);
    }

    #[inline]
    pub(crate) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    fn send_grpc_payload(
        &mut self,
        stream_id: u32,
        proto_bytes: &[u8],
        trailers: Option<(u32, String)>,
        permit: Option<OwnedSemaphorePermit>,
        dst: &mut BytesMut,
    ) {
        let total = 5 + proto_bytes.len();
        // Fast path: no backlog on this stream and window covers the entire message.
        if !self.has_pending_for(stream_id)
            && self.peer_conn_window >= total as i64
            && self.stream_window(stream_id) >= total as i64
        {
            write_grpc_data_chunked(dst, stream_id, proto_bytes, self.peer_max_frame_size);
            self.peer_conn_window -= total as i64;
            if let Some((code, msg)) = trailers {
                write_trailers(dst, stream_id, code, &msg);
                self.stream_windows.remove(&stream_id);
            } else {
                let sw = self
                    .stream_windows
                    .entry(stream_id)
                    .or_insert(self.peer_initial_stream_window);
                *sw -= total as i64;
            }
            drop(permit);
            return;
        }

        // Slow/large path: build gRPC-framed Bytes and queue into flow-controlled sender.
        // Hold `permit` until the peer sends WINDOW_UPDATE and bytes flush to TCP so slow
        // Watch clients propagate backpressure into `WatchHub`'s synced/unsynced machine!
        let mut framed = BytesMut::with_capacity(total);
        framed.put_u8(0);
        framed.put_u32(proto_bytes.len() as u32);
        framed.put_slice(proto_bytes);
        let remaining = framed.freeze();
        self.pending_bytes = self.pending_bytes.saturating_add(remaining.len());
        self.pending.push_back(PendingOutItem {
            stream_id,
            remaining,
            trailers,
            _permit: permit,
        });
        self.flush_pending(dst);
    }

    fn send_stream_end(&mut self, stream_id: u32, code: u32, message: String, dst: &mut BytesMut) {
        if self.has_pending_for(stream_id) {
            self.pending.push_back(PendingOutItem {
                stream_id,
                remaining: Bytes::new(),
                trailers: Some((code, message)),
                _permit: None,
            });
            self.flush_pending(dst);
        } else {
            write_trailers(dst, stream_id, code, &message);
            self.stream_windows.remove(&stream_id);
        }
    }

    #[inline]
    pub(crate) fn has_sendable_pending(&self) -> bool {
        if self.pending.is_empty() {
            return false;
        }
        self.pending.iter().any(|item| {
            item.remaining.is_empty()
                || (self.peer_conn_window > 0 && self.stream_window(item.stream_id) > 0)
        })
    }

    /// Emits as many queued DATA chunks & trailing HEADERS as current flow-control windows allow.
    pub(crate) fn flush_pending(&mut self, dst: &mut BytesMut) {
        let mut rotated = VecDeque::with_capacity(self.pending.len());
        while let Some(mut item) = self.pending.pop_front() {
            while !item.remaining.is_empty() {
                let sw = self.stream_window(item.stream_id);
                let avail = self.peer_conn_window.min(sw);
                if avail <= 0 {
                    break;
                }
                let to_send = item
                    .remaining
                    .len()
                    .min(self.peer_max_frame_size)
                    .min(avail as usize);
                if to_send == 0 {
                    break;
                }
                let chunk = item.remaining.split_to(to_send);
                self.pending_bytes = self.pending_bytes.saturating_sub(to_send);
                write_frame_header(dst, chunk.len(), FRAME_DATA, 0, item.stream_id);
                dst.put_slice(&chunk);
                self.peer_conn_window -= to_send as i64;
                let entry = self
                    .stream_windows
                    .entry(item.stream_id)
                    .or_insert(self.peer_initial_stream_window);
                *entry -= to_send as i64;
                if dst.len() >= 512 * 1024 {
                    break;
                }
            }

            if item.remaining.is_empty() {
                if let Some((code, msg)) = item.trailers.take() {
                    write_trailers(dst, item.stream_id, code, &msg);
                    self.stream_windows.remove(&item.stream_id);
                }
            } else {
                rotated.push_back(item);
                if self.peer_conn_window <= 0 || dst.len() >= 512 * 1024 {
                    // Preserve FIFO ordering of remaining items.
                    while let Some(rest) = self.pending.pop_front() {
                        rotated.push_back(rest);
                    }
                    break;
                }
            }
        }
        self.pending = rotated;
    }
}

pub(crate) async fn flush_write_buf<S: AsyncWrite + Unpin>(
    tcp: &mut S,
    write_buf: &mut BytesMut,
    flow: &mut H2FlowState,
) -> std::io::Result<()> {
    loop {
        if !write_buf.is_empty() {
            tcp.write_all(write_buf).await?;
            write_buf.clear();
        }
        if !flow.has_sendable_pending() {
            break;
        }
        flow.flush_pending(write_buf);
        if write_buf.is_empty() {
            break;
        }
    }
    tcp.flush().await?;
    if write_buf.is_empty() && write_buf.capacity() > 1024 * 1024 {
        *write_buf = BytesMut::with_capacity(64 * 1024);
    }
    Ok(())
}

/// Handles HTTP/1.1 probes (`/health`, `/livez`, `/readyz`, `/version`, `/metrics`) on the
/// client port so `kube-apiserver` health checks work out of the box without interfering
/// with HTTP/2 gRPC connections (works over both plaintext and TLS/mTLS!).
async fn handle_http1_request<S: AsyncRead + AsyncWrite + Unpin>(
    mut tcp: S,
    first4: [u8; 4],
    node: &KvoxNode,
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

    let (status, content_type, body) = match path_clean {
        "/health" => {
            if node.is_ready() {
                (
                    "200 OK",
                    "application/json",
                    "{\"health\":\"true\",\"reason\":\"\"}\n".to_string(),
                )
            } else {
                (
                    "503 Service Unavailable",
                    "application/json",
                    "{\"health\":\"false\",\"reason\":\"not ready\"}\n".to_string(),
                )
            }
        }
        "/livez" => ("200 OK", "text/plain", "ok\n".to_string()),
        "/readyz" => {
            if node.is_ready() {
                ("200 OK", "text/plain", "ok\n".to_string())
            } else {
                (
                    "503 Service Unavailable",
                    "text/plain",
                    "not ready\n".to_string(),
                )
            }
        }
        "/version" => (
            "200 OK",
            "application/json",
            format!(
                "{{\"etcdserver\":\"{ETCD_COMPAT_VERSION}\",\"etcdcluster\":\"3.7.0\",\"storage\":\"3.7.0\"}}\n"
            ),
        ),
        "/metrics" => (
            "200 OK",
            "text/plain; version=0.0.4",
            node.metrics.render_prometheus(&node.wal_metrics),
        ),
        _ => ("404 Not Found", "text/plain", "404 page not found\n".to_string()),
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tcp.write_all(resp.as_bytes()).await;
    let _ = tcp.flush().await;
    let _ = tcp.shutdown().await;
    Ok(())
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut tcp: S,
    peer_cn: Option<Arc<str>>,
    node: Arc<KvoxNode>,
    svc: GrpcService,
    mut shutdown: tokio_watch::Receiver<bool>,
) -> std::io::Result<()> {
    // 1. Demux HTTP/2 client preface vs HTTP/1.1 health/version probes on client port!
    let mut first4 = [0u8; 4];
    tcp.read_exact(&mut first4).await?;
    if &first4 != b"PRI " {
        return handle_http1_request(tcp, first4, &node).await;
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
    let mut streams: FxHashMap<u32, ActiveStream> = FxHashMap::default();
    let mut rejected_streams: FxHashSet<u32> = FxHashSet::default();
    let mut flow = H2FlowState::new();
    let mut conn_recv_unacked: u32 = 0;
    let mut last_stream_id: u32 = 0;
    let mut inflight_direct: usize = 0;
    let inflight_unary = Arc::new(AtomicUsize::new(0));
    let mut goaway_phase = GoAwayPhase::Active;
    let mut ping_deadline: Option<tokio::time::Instant> = None;
    let mut drain_deadline: Option<tokio::time::Instant> = None;
    let max_request_bytes = node.cfg.max_request_bytes.max(16 * 1024);

    let (out_tx, mut out_rx) = mpsc::channel::<ConnOut>(1024);
    let (direct_tx, mut direct_rx) =
        mpsc::channel::<(u32, u64, crate::node::NodeResult<CommandResult>)>(2048);

    // 2. Send Server SETTINGS + initial Connection WINDOW_UPDATE.
    write_server_settings(&mut write_buf);
    write_window_update(&mut write_buf, 0, CONN_WINDOW_INC);
    tcp.write_all(&write_buf).await?;
    tcp.flush().await?;
    write_buf.clear();

    let cluster_id = node.cfg.cluster_id;
    let member_id = node.cfg.node_id;

    // 3. Main connection loop: batch reads & writes on ONE task with ZERO mutexes!
    loop {
        if goaway_phase == GoAwayPhase::Draining
            && inflight_direct == 0
            && inflight_unary.load(Ordering::Acquire) == 0
            && streams.values().all(|s| s.method.is_streaming())
            && !flow.has_pending()
        {
            break;
        }
        let ping_sleep = async {
            match ping_deadline {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending::<()>().await,
            }
        };
        let drain_sleep = async {
            match drain_deadline {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;

            _ = shutdown.changed(), if goaway_phase == GoAwayPhase::Active => {
                if *shutdown.borrow() {
                    // gRFC A9 Phase 1: send GOAWAY(2^31 - 1, NO_ERROR) + PING so clients stop
                    // creating new streams without canceling streams already on the wire!
                    goaway_phase = GoAwayPhase::PrePing;
                    ping_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(100));
                    drain_deadline = Some(tokio::time::Instant::now() + CONN_DRAIN_TIMEOUT);
                    write_goaway(&mut write_buf, 0x7fff_ffff, 0);
                    write_frame_header(&mut write_buf, 8, FRAME_PING, 0, 0);
                    write_buf.put_slice(&DRAIN_PING_OPAQUE);
                    let _ = flush_write_buf(&mut tcp, &mut write_buf, &mut flow).await;
                }
            }

            _ = ping_sleep, if goaway_phase == GoAwayPhase::PrePing => {
                goaway_phase = GoAwayPhase::Draining;
                ping_deadline = None;
                streams.retain(|_, s| !s.method.is_streaming());
                write_goaway(&mut write_buf, last_stream_id, 0);
                let _ = flush_write_buf(&mut tcp, &mut write_buf, &mut flow).await;
            }

            _ = drain_sleep, if goaway_phase != GoAwayPhase::Active => {
                break;
            }

            Some((sid, term, res)) = direct_rx.recv() => {
                inflight_direct = inflight_direct.saturating_sub(1);
                encode_direct_cmd_result(
                    sid,
                    cluster_id,
                    member_id,
                    term,
                    res,
                    &mut flow,
                    &mut write_buf,
                );
                // Greedily coalesce ALL completed Put/Txn replies from the committed wave into ONE write_all!
                for _ in 0..1024 {
                    match direct_rx.try_recv() {
                        Ok((sid2, term2, res2)) => {
                            inflight_direct = inflight_direct.saturating_sub(1);
                            encode_direct_cmd_result(
                                sid2,
                                cluster_id,
                                member_id,
                                term2,
                                res2,
                                &mut flow,
                                &mut write_buf,
                            );
                        }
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
                    tracing::warn!(
                        pending_bytes = flow.pending_bytes(),
                        "closing slow HTTP/2 client exceeding outbound buffer cap"
                    );
                    write_goaway(&mut write_buf, last_stream_id, 0x0b);
                    let _ = tcp.write_all(&write_buf).await;
                    let _ = tcp.flush().await;
                    return Ok(());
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
                    tracing::warn!(
                        pending_bytes = flow.pending_bytes(),
                        "closing slow HTTP/2 client exceeding outbound buffer cap"
                    );
                    write_goaway(&mut write_buf, last_stream_id, 0x0b);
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

                // Process EVERY complete HTTP/2 frame in `read_buf` before flushing `write_buf`!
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

                        FRAME_PING if (flags & FLAG_ACK) != 0 && payload.len() == 8 => {
                            if goaway_phase == GoAwayPhase::PrePing
                                && payload.as_ref() == DRAIN_PING_OPAQUE
                            {
                                // gRFC A9 Phase 2: client acknowledged GOAWAY(2^31-1); lock in
                                // final `last_stream_id` and drain all remaining in-flight streams.
                                goaway_phase = GoAwayPhase::Draining;
                                ping_deadline = None;
                                streams.retain(|_, s| !s.method.is_streaming());
                                write_goaway(&mut write_buf, last_stream_id, 0);
                            }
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

                        FRAME_GOAWAY => {
                            return Ok(());
                        }

                        FRAME_RST_STREAM => {
                            streams.remove(&stream_id);
                            rejected_streams.remove(&stream_id);
                            flow.on_stream_reset(stream_id);
                        }

                        FRAME_HEADERS => {
                            if goaway_phase == GoAwayPhase::Draining {
                                // REFUSED_STREAM (0x7) tells gRPC clients stream was never processed
                                // and may be safely retried on a healthy node!
                                write_frame_header(&mut write_buf, 4, FRAME_RST_STREAM, 0, stream_id);
                                write_buf.put_u32(0x07);
                                continue;
                            }
                            if stream_id > last_stream_id {
                                last_stream_id = stream_id;
                            }
                            let frag = strip_header_padding_and_priority(&payload, flags)?;
                            if frag.len() > MAX_HEADER_BLOCK_BYTES {
                                write_goaway(&mut write_buf, last_stream_id, 0x0b);
                                let _ = tcp.write_all(&write_buf).await;
                                return Ok(());
                            }
                            let end_headers = (flags & FLAG_END_HEADERS) != 0;
                            let end_stream = (flags & FLAG_END_STREAM) != 0;

                            if streams.len() >= MAX_CONCURRENT_STREAMS_PER_CONN {
                                write_unary_error(
                                    &mut write_buf,
                                    stream_id,
                                    8,
                                    "etcdserver: too many concurrent streams",
                                );
                                if !end_stream {
                                    rejected_streams.insert(stream_id);
                                }
                                continue;
                            }

                            if end_headers {
                                let (method, auth_token) = hpack
                                    .decode_headers(frag, node.is_auth_enabled())
                                    .map_err(|e| {
                                        std::io::Error::new(std::io::ErrorKind::InvalidData, e)
                                    })?;
                                if method.is_streaming() {
                                    let st = start_streaming_rpc(
                                        stream_id,
                                        method,
                                        auth_token,
                                        peer_cn.clone(),
                                        &node,
                                        &svc,
                                        out_tx.clone(),
                                    );
                                    streams.insert(stream_id, st);
                                    if end_stream {
                                        if let Some(s) = streams.get_mut(&stream_id) {
                                            s.stream_in_tx = None;
                                        }
                                    }
                                } else if method.is_http_get() {
                                    write_h2_http_get_response(
                                        &mut write_buf,
                                        stream_id,
                                        method,
                                        &node,
                                    );
                                } else if end_stream {
                                    dispatch_unary(
                                        stream_id,
                                        method,
                                        auth_token,
                                        peer_cn.clone(),
                                        Bytes::new(),
                                        None,
                                        &node,
                                        &svc,
                                        &out_tx,
                                        &inflight_unary,
                                        &mut write_buf,
                                    );
                                } else {
                                    streams.insert(
                                        stream_id,
                                        ActiveStream {
                                            method,
                                            auth_token,
                                            header_buf: Vec::new(),
                                            headers_complete: true,
                                            data_buf: BytesMut::new(),
                                            stream_in_tx: None,
                                            recv_unacked: 0,
                                            in_permits: None,
                                        },
                                    );
                                }
                            } else {
                                let mut hb = Vec::with_capacity(frag.len());
                                hb.extend_from_slice(frag);
                                streams.insert(
                                    stream_id,
                                    ActiveStream {
                                        method: RpcMethod::Unknown,
                                        auth_token: None,
                                        header_buf: hb,
                                        headers_complete: false,
                                        data_buf: BytesMut::new(),
                                        stream_in_tx: None,
                                        recv_unacked: 0,
                                        in_permits: None,
                                    },
                                );
                            }
                        }

                        FRAME_CONTINUATION => {
                            let end_headers = (flags & FLAG_END_HEADERS) != 0;
                            if let Some(st) = streams.get_mut(&stream_id) {
                                if st.header_buf.len() + payload.len() > MAX_HEADER_BLOCK_BYTES {
                                    write_goaway(&mut write_buf, last_stream_id, 0x0b);
                                    let _ = tcp.write_all(&write_buf).await;
                                    return Ok(());
                                }
                                st.header_buf.extend_from_slice(&payload);
                                if end_headers {
                                    let (method, auth_token) = hpack
                                        .decode_headers(&st.header_buf, node.is_auth_enabled())
                                        .map_err(|e| {
                                            std::io::Error::new(
                                                std::io::ErrorKind::InvalidData,
                                                e,
                                            )
                                        })?;
                                    st.header_buf.clear();
                                    st.method = method;
                                    st.auth_token = auth_token.clone();
                                    st.headers_complete = true;
                                    if method.is_streaming() {
                                        let new_st = start_streaming_rpc(
                                            stream_id,
                                            method,
                                            auth_token,
                                            peer_cn.clone(),
                                            &node,
                                            &svc,
                                            out_tx.clone(),
                                        );
                                        *st = new_st;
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

                            if !rejected_streams.is_empty()
                                && rejected_streams.contains(&stream_id)
                            {
                                if end_stream {
                                    rejected_streams.remove(&stream_id);
                                }
                                continue;
                            }

                            if let Some(mut st) = streams.remove(&stream_id) {
                                if st.method.is_streaming() {
                                    if st.data_buf.len() + data_slice.len() > max_request_bytes + 5
                                    {
                                        st.stream_in_tx = None;
                                        write_unary_error(
                                            &mut write_buf,
                                            stream_id,
                                            8,
                                            "etcdserver: request is too large",
                                        );
                                        if !end_stream {
                                            rejected_streams.insert(stream_id);
                                        }
                                        continue;
                                    }
                                    st.data_buf.extend_from_slice(data_slice);
                                    st.recv_unacked = st.recv_unacked.saturating_add(raw_len);
                                    if st.recv_unacked >= 2 * 1024 * 1024 {
                                        write_window_update(&mut write_buf, stream_id, st.recv_unacked);
                                        st.recv_unacked = 0;
                                    }
                                    while st.data_buf.len() >= 5 {
                                        let msg_len = u32::from_be_bytes([
                                            st.data_buf[1],
                                            st.data_buf[2],
                                            st.data_buf[3],
                                            st.data_buf[4],
                                        ]) as usize;
                                        if msg_len > max_request_bytes {
                                            st.stream_in_tx = None;
                                            write_unary_error(
                                                &mut write_buf,
                                                stream_id,
                                                8,
                                                "etcdserver: request is too large",
                                            );
                                            if !end_stream {
                                                rejected_streams.insert(stream_id);
                                            }
                                            break;
                                        }
                                        if st.data_buf.len() < 5 + msg_len {
                                            break;
                                        }
                                        st.data_buf.advance(5);
                                        let msg = st.data_buf.split_to(msg_len).freeze();
                                        if let Some(ref tx) = st.stream_in_tx {
                                            let _ = tx.try_send(msg);
                                        }
                                    }
                                    if rejected_streams.contains(&stream_id) {
                                        continue;
                                    }
                                    if end_stream {
                                        st.stream_in_tx = None;
                                    } else {
                                        streams.insert(stream_id, st);
                                    }
                                } else if end_stream {
                                    // Enforce --max-request-bytes before buffering/decoding!
                                    let total_payload = st.data_buf.len() + data_slice.len();
                                    if total_payload > max_request_bytes + 5 {
                                        write_unary_error(
                                            &mut write_buf,
                                            stream_id,
                                            8,
                                            "etcdserver: request is too large",
                                        );
                                        continue;
                                    }
                                    // HOT PATH: Single-DATA-frame unary RPC (99.99% of Range & Put)!
                                    if st.data_buf.is_empty() {
                                        let proto_slice = extract_grpc_payload_slice(data_slice);
                                        // ZERO-ALLOC INLINE FAST PATH for KV/Range (single AtomicBool gate when Auth disabled)!
                                        if st.method == RpcMethod::KvRange
                                            && !node.is_auth_enabled()
                                            && !node.is_draining()
                                        {
                                            if let Some(body) = proto_slice {
                                                if try_handle_inline_range(
                                                    stream_id,
                                                    body,
                                                    cluster_id,
                                                    member_id,
                                                    &mut flow,
                                                    &node,
                                                    &mut write_buf,
                                                ) {
                                                    continue;
                                                }
                                            }
                                        }
                                        // ZERO-SPAWN DIRECT SUBMISSION for small mutating KV/Put and KV/Txn on Leader!
                                        // Payloads > 8 KiB take `dispatch_unary` so `InFlightByteLimiter` gates huge-packet storms.
                                        if !node.is_auth_enabled()
                                            && !node.is_draining()
                                            && (st.method == RpcMethod::KvPut
                                                || st.method == RpcMethod::KvTxn)
                                            && node.is_leader()
                                        {
                                            if let Some(body) = proto_slice {
                                                if body.len() <= 8192 {
                                                    let body_b = Bytes::copy_from_slice(body);
                                                    if try_submit_direct_write(
                                                        stream_id,
                                                        st.method,
                                                        &body_b,
                                                        &node,
                                                        &direct_tx,
                                                    ) {
                                                        inflight_direct += 1;
                                                        continue;
                                                    }
                                                }
                                            }
                                        }
                                        let body_bytes = proto_slice
                                            .map(Bytes::copy_from_slice)
                                            .unwrap_or_default();
                                        dispatch_unary(
                                            stream_id,
                                            st.method,
                                            st.auth_token,
                                            peer_cn.clone(),
                                            body_bytes,
                                            st.in_permits,
                                            &node,
                                            &svc,
                                            &out_tx,
                                            &inflight_unary,
                                            &mut write_buf,
                                        );
                                    } else {
                                        st.data_buf.extend_from_slice(data_slice);
                                        let body_bytes = extract_grpc_payload_owned(st.data_buf);
                                        dispatch_unary(
                                            stream_id,
                                            st.method,
                                            st.auth_token,
                                            peer_cn.clone(),
                                            body_bytes,
                                            st.in_permits,
                                            &node,
                                            &svc,
                                            &out_tx,
                                            &inflight_unary,
                                            &mut write_buf,
                                        );
                                    }
                                } else {
                                    // Multi-DATA unary request (e.g. >4 MiB K8s object Put!):
                                    // Reject immediately if accumulated size exceeds `--max-request-bytes`.
                                    let new_len = st.data_buf.len() + data_slice.len();
                                    if new_len > max_request_bytes + 5 {
                                        write_unary_error(
                                            &mut write_buf,
                                            stream_id,
                                            8,
                                            "etcdserver: request is too large",
                                        );
                                        rejected_streams.insert(stream_id);
                                        continue;
                                    }
                                    // Enforce global InFlightByteLimiter BEFORE buffering multi-frame
                                    // chunks so concurrent trickling large streams cannot cause OOM!
                                    let cur_permitted =
                                        st.in_permits.as_ref().map_or(0, |b| b.0);
                                    if new_len > cur_permitted {
                                        let need = new_len - cur_permitted;
                                        let grant = need.max(64 * 1024);
                                        match node.inflight_limiter.try_acquire(grant) {
                                            Some(p) => {
                                                let slot = st
                                                    .in_permits
                                                    .get_or_insert_with(|| Box::new((0, Vec::new())));
                                                slot.1.push(p);
                                                slot.0 += grant;
                                            }
                                            None => {
                                                node.metrics
                                                    .inflight_rejected_total
                                                    .fetch_add(1, Ordering::Relaxed);
                                                write_unary_error(
                                                    &mut write_buf,
                                                    stream_id,
                                                    8,
                                                    "etcdserver: in-flight request memory budget exceeded",
                                                );
                                                rejected_streams.insert(stream_id);
                                                continue;
                                            }
                                        }
                                    }
                                    // Replenish per-stream recv window so valid large requests never stall!
                                    st.data_buf.extend_from_slice(data_slice);
                                    st.recv_unacked = st.recv_unacked.saturating_add(raw_len);
                                    if st.recv_unacked >= 2 * 1024 * 1024 {
                                        write_window_update(&mut write_buf, stream_id, st.recv_unacked);
                                        st.recv_unacked = 0;
                                    }
                                    streams.insert(stream_id, st);
                                }
                            }
                        }

                        _ => {}
                    }
                }

                if read_buf.is_empty() && read_buf.capacity() > 1024 * 1024 {
                    read_buf = BytesMut::with_capacity(64 * 1024);
                }

                // Drain any immediately ready async/direct responses before single batched write!
                while let Ok((sid2, term2, res2)) = direct_rx.try_recv() {
                    inflight_direct = inflight_direct.saturating_sub(1);
                    encode_direct_cmd_result(
                        sid2,
                        cluster_id,
                        member_id,
                        term2,
                        res2,
                        &mut flow,
                        &mut write_buf,
                    );
                    if write_buf.len() >= 256 * 1024 {
                        break;
                    }
                }
                while let Ok(m) = out_rx.try_recv() {
                    encode_conn_out(m, &mut flow, &mut write_buf);
                    if write_buf.len() >= 256 * 1024 {
                        break;
                    }
                }
                if !flow.pending.is_empty() && write_buf.len() < 256 * 1024 {
                    flow.flush_pending(&mut write_buf);
                }

                // ONE batched write_all syscall for ALL responses processed from this read
                // (plus chunked drain of any large multi-MiB flow-controlled pending frames).
                if !write_buf.is_empty() || flow.has_sendable_pending() {
                    flush_write_buf(&mut tcp, &mut write_buf, &mut flow).await?;
                }
                if flow.pending_bytes() > MAX_CONN_PENDING_OUT_BYTES {
                    tracing::warn!(
                        pending_bytes = flow.pending_bytes(),
                        "closing slow HTTP/2 client exceeding outbound buffer cap"
                    );
                    write_goaway(&mut write_buf, last_stream_id, 0x0b);
                    let _ = tcp.write_all(&write_buf).await;
                    let _ = tcp.flush().await;
                    return Ok(());
                }
            }
        }
    }

    Ok(())
}

/// Attempts to handle `/etcdserverpb.KV/Range` **completely inline** with ZERO heap allocation,
/// ZERO `tokio::spawn`, ZERO `RangeRequest`/`RangeResponse` struct allocation, and direct
/// protobuf serialization straight into `write_buf`!
#[inline]
fn try_handle_inline_range(
    stream_id: u32,
    proto: &[u8],
    cluster_id: u64,
    member_id: u64,
    flow: &mut H2FlowState,
    node: &KvoxNode,
    write_buf: &mut BytesMut,
) -> bool {
    let Some(req) = parse_simple_range_req(proto) else {
        return false;
    };
    let Some(res) = node.try_inline_fast_get(req.key, req.serializable) else {
        return false;
    };

    match res {
        Ok((rev, kv_opt)) => {
            let raft_term = node.current_term();
            let hdr_len = pb_response_header_len(cluster_id, member_id, rev, raft_term);
            let mut resp_len = 1 + varint_len(hdr_len as u64) + hdr_len;
            let kv_len = match &kv_opt {
                Some(kv) if !req.count_only => {
                    let l = pb_kv_len(kv, req.keys_only);
                    resp_len += 1 + varint_len(l as u64) + l;
                    l
                }
                _ => 0,
            };
            let count: i64 = i64::from(kv_opt.is_some());
            if count != 0 {
                resp_len += 1 + varint_len(count as u64);
            }

            let grpc_frame_len = 5 + resp_len;
            if !flow.can_send_inline(stream_id, grpc_frame_len) {
                // Large response or exhausted flow-control window -> use flow-controlled queue!
                let mut proto_buf = BytesMut::with_capacity(resp_len);
                proto_buf.put_u8(0x0a);
                put_varint(&mut proto_buf, hdr_len as u64);
                write_pb_response_header(&mut proto_buf, cluster_id, member_id, rev, raft_term);
                if let Some(ref kv) = kv_opt {
                    if !req.count_only {
                        proto_buf.put_u8(0x12);
                        put_varint(&mut proto_buf, kv_len as u64);
                        write_pb_kv(&mut proto_buf, kv, req.keys_only);
                    }
                }
                if count != 0 {
                    proto_buf.put_u8(0x20);
                    put_varint(&mut proto_buf, count as u64);
                }
                encode_conn_out(
                    ConnOut::UnaryOk {
                        stream_id,
                        proto_bytes: proto_buf.freeze(),
                    },
                    flow,
                    write_buf,
                );
                return true;
            }

            // 1. Response HEADERS frame (static 20 bytes)
            write_frame_header(
                write_buf,
                GRPC_RESP_HEADERS.len(),
                FRAME_HEADERS,
                FLAG_END_HEADERS,
                stream_id,
            );
            write_buf.put_slice(GRPC_RESP_HEADERS);

            // 2. Response DATA frame (5-byte gRPC prefix + direct protobuf bytes)
            write_frame_header(write_buf, grpc_frame_len, FRAME_DATA, 0, stream_id);
            write_buf.put_u8(0); // compressed = false
            write_buf.put_u32(resp_len as u32); // big-endian gRPC length

            write_buf.put_u8(0x0a);
            put_varint(write_buf, hdr_len as u64);
            write_pb_response_header(write_buf, cluster_id, member_id, rev, raft_term);

            if let Some(ref kv) = kv_opt {
                if !req.count_only {
                    write_buf.put_u8(0x12);
                    put_varint(write_buf, kv_len as u64);
                    write_pb_kv(write_buf, kv, req.keys_only);
                }
            }

            if count != 0 {
                write_buf.put_u8(0x20);
                put_varint(write_buf, count as u64);
            }

            // 3. Response TRAILERS frame (static 15 bytes, END_STREAM | END_HEADERS)
            write_frame_header(
                write_buf,
                GRPC_OK_TRAILERS.len(),
                FRAME_HEADERS,
                FLAG_END_STREAM | FLAG_END_HEADERS,
                stream_id,
            );
            write_buf.put_slice(GRPC_OK_TRAILERS);
            flow.consume_inline_complete(stream_id, grpc_frame_len);
            true
        }
        Err(e) => {
            let status = map_node_err(e);
            write_unary_error(write_buf, stream_id, status.code() as u32, status.message());
            true
        }
    }
}

struct SimpleRangeReq<'a> {
    key: &'a [u8],
    serializable: bool,
    keys_only: bool,
    count_only: bool,
}

#[inline]
fn parse_simple_range_req(buf: &[u8]) -> Option<SimpleRangeReq<'_>> {
    let mut pos = 0usize;
    let mut key: &[u8] = &[];
    let mut serializable = false;
    let mut keys_only = false;
    let mut count_only = false;

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (1, 2) => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos + len > buf.len() {
                    return None;
                }
                key = &buf[pos..pos + len];
                pos += len;
            }
            (2, 2) => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos + len > buf.len() {
                    return None;
                }
                if len > 0 {
                    return None;
                }
                pos += len;
            }
            (3, 0) | (4, 0) | (5, 0) | (6, 0) | (10, 0) | (11, 0) | (12, 0) | (13, 0) => {
                let v = read_varint(buf, &mut pos)?;
                if v != 0 {
                    return None;
                }
            }
            (7, 0) => {
                serializable = read_varint(buf, &mut pos)? != 0;
            }
            (8, 0) => {
                keys_only = read_varint(buf, &mut pos)? != 0;
            }
            (9, 0) => {
                count_only = read_varint(buf, &mut pos)? != 0;
            }
            _ => return None,
        }
    }
    if key.is_empty() {
        return None;
    }
    Some(SimpleRangeReq {
        key,
        serializable,
        keys_only,
        count_only,
    })
}

#[inline]
fn make_tonic_req<T>(msg: T, auth_token: Option<&str>, peer_cn: Option<&Arc<str>>) -> Request<T> {
    let mut req = Request::new(msg);
    if let Some(tok) = auth_token {
        if let Ok(val) = MetadataValue::try_from(tok) {
            req.metadata_mut().insert("token", val);
        }
    }
    if let Some(cn) = peer_cn {
        req.extensions_mut().insert(PeerCertCn(Arc::clone(cn)));
    }
    req
}

#[allow(clippy::too_many_arguments)]
fn dispatch_unary(
    stream_id: u32,
    method: RpcMethod,
    auth_token: Option<Arc<str>>,
    peer_cn: Option<Arc<str>>,
    body: Bytes,
    pre_permits: Option<Box<(usize, Vec<OwnedSemaphorePermit>)>>,
    node: &Arc<KvoxNode>,
    svc: &GrpcService,
    out_tx: &mpsc::Sender<ConnOut>,
    inflight_unary: &Arc<AtomicUsize>,
    write_buf: &mut BytesMut,
) {
    if method == RpcMethod::Unknown {
        write_unary_error(write_buf, stream_id, 12, "unimplemented method");
        return;
    }
    let (permitted_bytes, mut permits_vec) = match pre_permits {
        Some(b) => (b.0, b.1),
        None => (0, Vec::new()),
    };
    let need = body.len().max(1024).saturating_sub(permitted_bytes);
    if need > 0 {
        let Some(extra_permit) = node.inflight_limiter.try_acquire(need) else {
            node.metrics
                .inflight_rejected_total
                .fetch_add(1, Ordering::Relaxed);
            write_unary_error(
                write_buf,
                stream_id,
                8,
                "etcdserver: in-flight request memory budget exceeded",
            );
            return;
        };
        permits_vec.push(extra_permit);
    }

    inflight_unary.fetch_add(1, Ordering::AcqRel);
    let inflight_guard = InflightCounterGuard(Arc::clone(inflight_unary));
    let svc = svc.clone();
    let tx = out_tx.clone();
    tokio::spawn(async move {
        let _byte_permits = permits_vec;
        let _inflight_guard = inflight_guard;
        let tok = auth_token.as_deref();
        let cn = peer_cn.as_ref();
        let res: Result<Bytes, Status> = match method {
            RpcMethod::KvRange => {
                decode_and_call(body, |r| async move {
                    svc.range(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::KvPut => {
                decode_and_call(body, |r| async move {
                    svc.put(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::KvDeleteRange => {
                decode_and_call(body, |r| async move {
                    svc.delete_range(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::KvTxn => {
                decode_and_call(body, |r| async move {
                    svc.txn(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::KvCompact => {
                decode_and_call(body, |r| async move {
                    svc.compact(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::LeaseGrant => {
                decode_and_call(body, |r| async move {
                    svc.lease_grant(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::LeaseRevoke => {
                decode_and_call(body, |r| async move {
                    svc.lease_revoke(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::LeaseTimeToLive => {
                decode_and_call(body, |r| async move {
                    svc.lease_time_to_live(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::LeaseLeases => {
                decode_and_call(body, |r| async move {
                    svc.lease_leases(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::MaintenanceStatus => {
                decode_and_call(body, |r| async move {
                    svc.status(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::MaintenanceAlarm => {
                decode_and_call(body, |r| async move {
                    svc.alarm(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::MaintenanceDefragment => {
                decode_and_call(body, |r| async move {
                    svc.defragment(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::MaintenanceHash => {
                decode_and_call(body, |r| async move {
                    svc.hash(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::MaintenanceHashKv => {
                decode_and_call(body, |r| async move {
                    svc.hash_kv(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::MaintenanceMoveLeader => {
                decode_and_call(body, |r| async move {
                    svc.move_leader(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::ClusterMemberList => {
                decode_and_call(body, |r| async move {
                    svc.member_list(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::ClusterMemberAdd => {
                decode_and_call(body, |r| async move {
                    svc.member_add(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::ClusterMemberRemove => {
                decode_and_call(body, |r| async move {
                    svc.member_remove(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::ClusterMemberUpdate => {
                decode_and_call(body, |r| async move {
                    svc.member_update(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::ClusterMemberPromote => {
                decode_and_call(body, |r| async move {
                    svc.member_promote(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthEnable => {
                decode_and_call(body, |r| async move {
                    svc.auth_enable(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthDisable => {
                decode_and_call(body, |r| async move {
                    svc.auth_disable(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthStatus => {
                decode_and_call(body, |r| async move {
                    svc.auth_status(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthAuthenticate => {
                decode_and_call(body, |r| async move {
                    svc.authenticate(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthUserAdd => {
                decode_and_call(body, |r| async move {
                    svc.user_add(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthUserGet => {
                decode_and_call(body, |r| async move {
                    svc.user_get(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthUserList => {
                decode_and_call(body, |r| async move {
                    svc.user_list(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthUserDelete => {
                decode_and_call(body, |r| async move {
                    svc.user_delete(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthUserChangePassword => {
                decode_and_call(body, |r| async move {
                    svc.user_change_password(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthUserGrantRole => {
                decode_and_call(body, |r| async move {
                    svc.user_grant_role(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthUserRevokeRole => {
                decode_and_call(body, |r| async move {
                    svc.user_revoke_role(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthRoleAdd => {
                decode_and_call(body, |r| async move {
                    svc.role_add(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthRoleGet => {
                decode_and_call(body, |r| async move {
                    svc.role_get(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthRoleList => {
                decode_and_call(body, |r| async move {
                    svc.role_list(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthRoleDelete => {
                decode_and_call(body, |r| async move {
                    svc.role_delete(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthRoleGrantPermission => {
                decode_and_call(body, |r| async move {
                    svc.role_grant_permission(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::AuthRoleRevokePermission => {
                decode_and_call(body, |r| async move {
                    svc.role_revoke_permission(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::CurpPropose => {
                decode_and_call(body, |r| async move {
                    svc.propose(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::CurpWaitSynced => {
                decode_and_call(body, |r| async move {
                    svc.wait_synced(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::CurpFetchCluster => {
                decode_and_call(body, |r| async move {
                    svc.fetch_cluster(make_tonic_req(r, tok, cn))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            _ => Err(Status::unimplemented("unimplemented RPC")),
        };

        match res {
            Ok(proto_bytes) => {
                let _ = tx
                    .send(ConnOut::UnaryOk {
                        stream_id,
                        proto_bytes,
                    })
                    .await;
            }
            Err(status) => {
                let _ = tx
                    .send(ConnOut::UnaryErr {
                        stream_id,
                        code: status.code() as u32,
                        message: status.message().to_string(),
                    })
                    .await;
            }
        }
    });
}

#[allow(clippy::result_large_err)]
async fn decode_and_call<Req, Resp, F, Fut>(body: Bytes, f: F) -> Result<Bytes, Status>
where
    Req: Message + Default,
    Resp: Message,
    F: FnOnce(Req) -> Fut,
    Fut: std::future::Future<Output = Result<Resp, Status>>,
{
    let req = Req::decode(body).map_err(|e| Status::invalid_argument(e.to_string()))?;
    let resp = f(req).await?;
    let mut out = BytesMut::with_capacity(resp.encoded_len());
    resp.encode(&mut out)
        .map_err(|e| Status::internal(e.to_string()))?;
    Ok(out.freeze())
}

fn start_streaming_rpc(
    stream_id: u32,
    method: RpcMethod,
    auth_token: Option<Arc<str>>,
    peer_cn: Option<Arc<str>>,
    node: &Arc<KvoxNode>,
    svc: &GrpcService,
    out_tx: mpsc::Sender<ConnOut>,
) -> ActiveStream {
    let (in_tx, mut in_rx) = mpsc::channel::<Bytes>(256);
    let node = Arc::clone(node);
    let svc = svc.clone();

    match method {
        RpcMethod::Watch => {
            let tok = auth_token.clone();
            let cn = peer_cn.clone();
            tokio::spawn(async move {
                if out_tx
                    .send(ConnOut::StreamHeaders { stream_id })
                    .await
                    .is_err()
                {
                    return;
                }
                run_watch_stream(stream_id, node, tok, cn, &mut in_rx, out_tx).await;
            });
        }
        RpcMethod::LeaseKeepAlive => {
            let tok = auth_token.clone();
            let cn = peer_cn.clone();
            tokio::spawn(async move {
                if out_tx
                    .send(ConnOut::StreamHeaders { stream_id })
                    .await
                    .is_err()
                {
                    return;
                }
                run_lease_keepalive_stream(stream_id, node, tok, cn, &mut in_rx, out_tx).await;
            });
        }
        RpcMethod::KvRangeStream => {
            let tok = auth_token.clone();
            let cn = peer_cn.clone();
            tokio::spawn(async move {
                if out_tx
                    .send(ConnOut::StreamHeaders { stream_id })
                    .await
                    .is_err()
                {
                    return;
                }
                if let Some(body) = in_rx.recv().await {
                    match etcdserverpb::RangeRequest::decode(body) {
                        Ok(req) => match svc
                            .range_stream(make_tonic_req(req, tok.as_deref(), cn.as_ref()))
                            .await
                        {
                            Ok(resp) => {
                                let inflight = Arc::new(Semaphore::new(8));
                                let mut stream = resp.into_inner();
                                let mut end_status = (0u32, String::new());
                                while let Some(item) = stream.next().await {
                                    match item {
                                        Ok(sr) => {
                                            let Ok(permit) =
                                                Arc::clone(&inflight).acquire_owned().await
                                            else {
                                                break;
                                            };
                                            let mut buf = BytesMut::with_capacity(sr.encoded_len());
                                            if sr.encode(&mut buf).is_ok()
                                                && out_tx
                                                    .send(ConnOut::StreamData {
                                                        stream_id,
                                                        proto_bytes: buf.freeze(),
                                                        permit: Some(permit),
                                                    })
                                                    .await
                                                    .is_err()
                                            {
                                                return;
                                            }
                                        }
                                        Err(st) => {
                                            end_status =
                                                (st.code() as u32, st.message().to_string());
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
                        },
                        Err(e) => {
                            let _ = out_tx
                                .send(ConnOut::StreamEnd {
                                    stream_id,
                                    code: 3,
                                    message: e.to_string(),
                                })
                                .await;
                        }
                    }
                }
            });
        }
        RpcMethod::MaintenanceSnapshot => {
            let tok = auth_token.clone();
            let cn = peer_cn.clone();
            tokio::spawn(async move {
                // Consume initial empty SnapshotRequest frame (if any).
                let _ = in_rx.recv().await;
                if out_tx
                    .send(ConnOut::StreamHeaders { stream_id })
                    .await
                    .is_err()
                {
                    return;
                }
                if node.is_auth_enabled() {
                    let creds = AuthCreds::from_optional(tok.as_deref(), cn.as_deref());
                    if let Err(e) = node.check_root_permission(&creds) {
                        let st = map_node_err(e);
                        let _ = out_tx
                            .send(ConnOut::StreamEnd {
                                stream_id,
                                code: st.code() as u32,
                                message: st.message().to_string(),
                            })
                            .await;
                        return;
                    }
                }
                // True end-to-end O(64 KiB) streaming snapshot export with H2 flow-control pacing!
                let (snap_tx, mut snap_rx) =
                    mpsc::channel::<Result<etcdserverpb::SnapshotResponse, Status>>(4);
                let node_for_snap = Arc::clone(&node);
                tokio::task::spawn_blocking(move || {
                    crate::snapshot_io::stream_offline_snapshot(node_for_snap, snap_tx);
                });

                let inflight = Arc::new(Semaphore::new(8));
                let mut end_status = (0u32, String::new());
                while let Some(item) = snap_rx.recv().await {
                    match item {
                        Ok(resp) => {
                            let Ok(permit) = Arc::clone(&inflight).acquire_owned().await else {
                                return;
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
                                return;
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

    ActiveStream {
        method,
        auth_token,
        header_buf: Vec::new(),
        headers_complete: true,
        data_buf: BytesMut::new(),
        stream_in_tx: Some(in_tx),
        recv_unacked: 0,
        in_permits: None,
    }
}

async fn send_watch_response_maybe_fragmented(
    stream_id: u32,
    tx: &mpsc::Sender<ConnOut>,
    inflight: &Arc<Semaphore>,
    resp: etcdserverpb::WatchResponse,
    fragment: bool,
) -> bool {
    if !fragment || resp.events.len() <= 1 || resp.encoded_len() <= WATCH_FRAGMENT_BYTES {
        let Ok(permit) = Arc::clone(inflight).acquire_owned().await else {
            return false;
        };
        let mut buf = BytesMut::with_capacity(resp.encoded_len());
        if resp.encode(&mut buf).is_ok() {
            return tx
                .send(ConnOut::StreamData {
                    stream_id,
                    proto_bytes: buf.freeze(),
                    permit: Some(permit),
                })
                .await
                .is_ok();
        }
        return true;
    }

    let mut idx = 0usize;
    let total = resp.events.len();
    while idx < total {
        let mut chunk_events = Vec::new();
        let mut approx = 64usize;
        while idx < total {
            let ev_len = resp.events[idx].encoded_len() + 4;
            if !chunk_events.is_empty() && approx + ev_len > WATCH_FRAGMENT_BYTES {
                break;
            }
            approx += ev_len;
            chunk_events.push(resp.events[idx].clone());
            idx += 1;
        }
        let is_frag = idx < total;
        let part = etcdserverpb::WatchResponse {
            header: resp.header,
            watch_id: resp.watch_id,
            created: resp.created,
            canceled: resp.canceled,
            compact_revision: resp.compact_revision,
            cancel_reason: resp.cancel_reason.clone(),
            fragment: is_frag,
            events: chunk_events,
        };
        let Ok(permit) = Arc::clone(inflight).acquire_owned().await else {
            return false;
        };
        let mut buf = BytesMut::with_capacity(part.encoded_len());
        if part.encode(&mut buf).is_ok()
            && tx
                .send(ConnOut::StreamData {
                    stream_id,
                    proto_bytes: buf.freeze(),
                    permit: Some(permit),
                })
                .await
                .is_err()
        {
            return false;
        }
    }
    true
}

struct ActiveStreamWatch {
    watcher: Arc<Watcher>,
    last_rev: i64,
    progress_notify: bool,
    fragment: bool,
    sent_since_tick: bool,
}

/// Single multiplexed event pump per HTTP/2 Watch stream (ZERO per-Watcher `tokio::spawn`!).
/// Eliminates task/stack explosion under thousands of leaked Watchers while enforcing
/// per-stream and global watcher quotas and full RFC 7540 flow-control backpressure.
async fn run_watch_stream(
    stream_id: u32,
    node: Arc<KvoxNode>,
    auth_token: Option<Arc<str>>,
    peer_cn: Option<Arc<str>>,
    in_rx: &mut mpsc::Receiver<Bytes>,
    out_tx: mpsc::Sender<ConnOut>,
) {
    let mut active: FxHashMap<i64, ActiveStreamWatch> = FxHashMap::default();
    let mut rx_map: StreamMap<i64, ReceiverStream<etcdserverpb::WatchResponse>> = StreamMap::new();
    let progress_secs = node.cfg.watch_progress_notify_interval_secs.max(1);
    let max_per_stream = node.cfg.max_watchers_per_stream.max(1);
    let inflight = Arc::new(Semaphore::new(WATCH_STREAM_MAX_INFLIGHT));
    let mut progress_ticker = tokio::time::interval(Duration::from_secs(progress_secs));
    progress_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    progress_ticker.tick().await;

    let mut progress_notify_count = 0usize;

    async fn send_ctrl_resp(
        stream_id: u32,
        tx: &mpsc::Sender<ConnOut>,
        resp: &etcdserverpb::WatchResponse,
    ) -> bool {
        let mut buf = BytesMut::with_capacity(resp.encoded_len());
        if resp.encode(&mut buf).is_ok() {
            return tx
                .send(ConnOut::StreamData {
                    stream_id,
                    proto_bytes: buf.freeze(),
                    permit: None,
                })
                .await
                .is_ok();
        }
        true
    }

    loop {
        tokio::select! {
            maybe_raw = in_rx.recv() => {
                let Some(raw) = maybe_raw else { break };
                let Ok(req) = etcdserverpb::WatchRequest::decode(raw) else {
                    break;
                };
                match req.request_union {
                    Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(create)) => {
                        if node.is_auth_enabled() {
                            let creds =
                                AuthCreds::from_optional(auth_token.as_deref(), peer_cn.as_deref());
                            if let Err(e) = node.check_kv_permission(
                                &creds,
                                &create.key,
                                &create.range_end,
                                false,
                            ) {
                                let st = map_node_err(e);
                                for (_, entry) in active {
                                    node.watch_hub.unregister(&entry.watcher);
                                }
                                let _ = out_tx
                                    .send(ConnOut::StreamEnd {
                                        stream_id,
                                        code: st.code() as u32,
                                        message: st.message().to_string(),
                                    })
                                    .await;
                                return;
                            }
                        }
                        if active.len() >= max_per_stream {
                            let cur_rev = node.mvcc.current_revision();
                            if !send_ctrl_resp(
                                stream_id,
                                &out_tx,
                                &etcdserverpb::WatchResponse {
                                    header: Some(make_header(&node, cur_rev)),
                                    watch_id: -1,
                                    canceled: true,
                                    cancel_reason: "etcdserver: per-stream watcher quota exceeded"
                                        .into(),
                                    ..Default::default()
                                },
                            )
                            .await
                            {
                                break;
                            }
                            continue;
                        }

                        let range = KeyRange::from_etcd(create.key, create.range_end);
                        let mut filters = 0u8;
                        for f in &create.filters {
                            if *f == etcdserverpb::watch_create_request::FilterType::Noput as i32 {
                                filters |= FILTER_NO_PUT;
                            } else if *f
                                == etcdserverpb::watch_create_request::FilterType::Nodelete as i32
                            {
                                filters |= FILTER_NO_DELETE;
                            }
                        }

                        let (w_tx, w_rx) = mpsc::channel::<etcdserverpb::WatchResponse>(
                            node.watch_hub.channel_capacity(),
                        );
                        match node.watch_hub.register_with_mvcc(
                            &node.mvcc,
                            create.watch_id,
                            range,
                            create.start_revision,
                            filters,
                            create.prev_kv,
                            create.progress_notify,
                            w_tx,
                        ) {
                            RegisterOutcome::QuotaExceeded => {
                                let cur_rev = node.mvcc.current_revision();
                                if !send_ctrl_resp(
                                    stream_id,
                                    &out_tx,
                                    &etcdserverpb::WatchResponse {
                                        header: Some(make_header(&node, cur_rev)),
                                        watch_id: -1,
                                        canceled: true,
                                        cancel_reason:
                                            "etcdserver: global watcher quota exceeded".into(),
                                        ..Default::default()
                                    },
                                )
                                .await
                                {
                                    break;
                                }
                            }
                            RegisterOutcome::Compacted {
                                watch_id,
                                current_rev,
                                compact_rev,
                            } => {
                                if !send_ctrl_resp(
                                    stream_id,
                                    &out_tx,
                                    &etcdserverpb::WatchResponse {
                                        header: Some(make_header(&node, current_rev)),
                                        watch_id,
                                        created: true,
                                        ..Default::default()
                                    },
                                )
                                .await
                                {
                                    break;
                                }
                                if !send_ctrl_resp(
                                    stream_id,
                                    &out_tx,
                                    &etcdserverpb::WatchResponse {
                                        header: Some(make_header(&node, current_rev)),
                                        watch_id,
                                        canceled: true,
                                        compact_revision: compact_rev,
                                        cancel_reason:
                                            "mvcc: required revision has been compacted".into(),
                                        ..Default::default()
                                    },
                                )
                                .await
                                {
                                    break;
                                }
                            }
                            RegisterOutcome::Registered {
                                watcher,
                                created_rev,
                            } => {
                                let watch_id = watcher.watch_id;
                                if !send_ctrl_resp(
                                    stream_id,
                                    &out_tx,
                                    &etcdserverpb::WatchResponse {
                                        header: Some(make_header(&node, created_rev)),
                                        watch_id,
                                        created: true,
                                        ..Default::default()
                                    },
                                )
                                .await
                                {
                                    node.watch_hub.unregister(&watcher);
                                    break;
                                }
                                let start_floor = if create.start_revision > 0 {
                                    create.start_revision - 1
                                } else {
                                    created_rev
                                };
                                if create.progress_notify {
                                    progress_notify_count += 1;
                                }
                                active.insert(
                                    watch_id,
                                    ActiveStreamWatch {
                                        watcher,
                                        last_rev: start_floor,
                                        progress_notify: create.progress_notify,
                                        fragment: create.fragment,
                                        sent_since_tick: false,
                                    },
                                );
                                rx_map.insert(watch_id, ReceiverStream::new(w_rx));
                            }
                        }
                    }
                    Some(etcdserverpb::watch_request::RequestUnion::CancelRequest(cancel)) => {
                        if let Some(entry) = active.remove(&cancel.watch_id) {
                            if entry.progress_notify {
                                progress_notify_count = progress_notify_count.saturating_sub(1);
                            }
                            node.watch_hub.unregister(&entry.watcher);
                        }
                        rx_map.remove(&cancel.watch_id);
                        let cur_rev = node.mvcc.current_revision();
                        if !send_ctrl_resp(
                            stream_id,
                            &out_tx,
                            &etcdserverpb::WatchResponse {
                                header: Some(make_header(&node, cur_rev)),
                                watch_id: cancel.watch_id,
                                canceled: true,
                                ..Default::default()
                            },
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Some(etcdserverpb::watch_request::RequestUnion::ProgressRequest(_)) => {
                        let cur_rev = node.mvcc.current_revision();
                        if !send_ctrl_resp(
                            stream_id,
                            &out_tx,
                            &etcdserverpb::WatchResponse {
                                header: Some(make_header(&node, cur_rev)),
                                watch_id: -1,
                                ..Default::default()
                            },
                        )
                        .await
                        {
                            break;
                        }
                    }
                    None => {}
                }
            }

            Some((wid, resp)) = rx_map.next(), if !rx_map.is_empty() => {
                let Some(entry) = active.get_mut(&wid) else {
                    continue;
                };
                if entry.watcher.is_unsynced() {
                    node.watch_hub.notify_unsynced();
                }
                if resp.canceled {
                    let ok = send_watch_response_maybe_fragmented(
                        stream_id,
                        &out_tx,
                        &inflight,
                        resp,
                        false,
                    )
                    .await;
                    if let Some(removed) = active.remove(&wid) {
                        if removed.progress_notify {
                            progress_notify_count = progress_notify_count.saturating_sub(1);
                        }
                        node.watch_hub.unregister(&removed.watcher);
                    }
                    rx_map.remove(&wid);
                    if !ok {
                        break;
                    }
                    continue;
                }
                let ev_rev = resp.header.as_ref().map_or(0, |h| h.revision);
                if ev_rev <= entry.last_rev {
                    continue;
                }
                entry.last_rev = ev_rev;
                entry.sent_since_tick = true;
                let frag = entry.fragment;
                if !send_watch_response_maybe_fragmented(
                    stream_id,
                    &out_tx,
                    &inflight,
                    resp,
                    frag,
                )
                .await
                {
                    break;
                }
            }

            _ = progress_ticker.tick(), if progress_notify_count > 0 => {
                let cur_rev = node.mvcc.current_revision();
                let mut due = Vec::new();
                for (&wid, entry) in &mut active {
                    if entry.progress_notify {
                        if !entry.sent_since_tick {
                            due.push(wid);
                        }
                        entry.sent_since_tick = false;
                    }
                }
                let mut broken = false;
                for wid in due {
                    let prog = etcdserverpb::WatchResponse {
                        header: Some(make_header(&node, cur_rev)),
                        watch_id: wid,
                        ..Default::default()
                    };
                    if !send_watch_response_maybe_fragmented(
                        stream_id,
                        &out_tx,
                        &inflight,
                        prog,
                        false,
                    )
                    .await
                    {
                        broken = true;
                        break;
                    }
                }
                if broken {
                    break;
                }
            }
        }
    }

    for (_, entry) in active {
        node.watch_hub.unregister(&entry.watcher);
    }
    let _ = out_tx
        .send(ConnOut::StreamEnd {
            stream_id,
            code: 0,
            message: String::new(),
        })
        .await;
}

async fn run_lease_keepalive_stream(
    stream_id: u32,
    node: Arc<KvoxNode>,
    auth_token: Option<Arc<str>>,
    peer_cn: Option<Arc<str>>,
    in_rx: &mut mpsc::Receiver<Bytes>,
    out_tx: mpsc::Sender<ConnOut>,
) {
    let creds = AuthCreds::from_optional(auth_token.as_deref(), peer_cn.as_deref());
    if node.is_auth_enabled() {
        if let Err(e) = node.check_authenticated(&creds) {
            let st = map_node_err(e);
            let _ = out_tx
                .send(ConnOut::StreamEnd {
                    stream_id,
                    code: st.code() as u32,
                    message: st.message().to_string(),
                })
                .await;
            return;
        }
    }
    while let Some(raw) = in_rx.recv().await {
        let Ok(req) = etcdserverpb::LeaseKeepAliveRequest::decode(raw) else {
            break;
        };
        if !node.is_leader() || node.is_draining() {
            if let Ok(ch) = node.leader_channel().await {
                let mut client = LeaseClient::new(ch)
                    .max_decoding_message_size(MAX_FORWARD_MSG_BYTES)
                    .max_encoding_message_size(MAX_FORWARD_MSG_BYTES);
                let fwd_tok = node.forward_token(&creds);
                let single = make_tonic_req(tokio_stream::once(req), fwd_tok.as_deref(), None);
                if let Ok(resp_stream) = client.lease_keep_alive(single).await {
                    let mut inner = resp_stream.into_inner();
                    if let Some(Ok(resp)) = inner.next().await {
                        let mut buf = BytesMut::with_capacity(resp.encoded_len());
                        if resp.encode(&mut buf).is_ok() {
                            let _ = out_tx
                                .send(ConnOut::StreamData {
                                    stream_id,
                                    proto_bytes: buf.freeze(),
                                    permit: None,
                                })
                                .await;
                        }
                        continue;
                    }
                }
            }
            let _ = out_tx
                .send(ConnOut::StreamEnd {
                    stream_id,
                    code: 14, // UNAVAILABLE
                    message: "etcdserver: no leader".into(),
                })
                .await;
            return;
        }
        let ttl = node.lease_tracker.keep_alive(req.id).unwrap_or(0);
        let cur_rev = node.mvcc.current_revision();
        let resp = etcdserverpb::LeaseKeepAliveResponse {
            header: Some(make_header(&node, cur_rev)),
            id: req.id,
            ttl,
        };
        let mut buf = BytesMut::with_capacity(resp.encoded_len());
        if resp.encode(&mut buf).is_ok() {
            let _ = out_tx
                .send(ConnOut::StreamData {
                    stream_id,
                    proto_bytes: buf.freeze(),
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

#[inline]
fn make_header(node: &KvoxNode, revision: i64) -> etcdserverpb::ResponseHeader {
    etcdserverpb::ResponseHeader {
        cluster_id: node.cfg.cluster_id,
        member_id: node.cfg.node_id,
        revision,
        raft_term: node.current_term(),
    }
}

pub(crate) fn encode_conn_out(msg: ConnOut, flow: &mut H2FlowState, dst: &mut BytesMut) {
    match msg {
        ConnOut::UnaryOk {
            stream_id,
            proto_bytes,
        } => {
            write_frame_header(
                dst,
                GRPC_RESP_HEADERS.len(),
                FRAME_HEADERS,
                FLAG_END_HEADERS,
                stream_id,
            );
            dst.put_slice(GRPC_RESP_HEADERS);
            flow.send_grpc_payload(stream_id, &proto_bytes, Some((0, String::new())), None, dst);
        }
        ConnOut::UnaryErr {
            stream_id,
            code,
            message,
        } => {
            write_unary_error(dst, stream_id, code, &message);
            flow.stream_windows.remove(&stream_id);
        }
        ConnOut::StreamHeaders { stream_id } => {
            write_frame_header(
                dst,
                GRPC_RESP_HEADERS.len(),
                FRAME_HEADERS,
                FLAG_END_HEADERS,
                stream_id,
            );
            dst.put_slice(GRPC_RESP_HEADERS);
        }
        ConnOut::StreamData {
            stream_id,
            proto_bytes,
            permit,
        } => {
            flow.send_grpc_payload(stream_id, &proto_bytes, None, permit, dst);
        }
        ConnOut::StreamEnd {
            stream_id,
            code,
            message,
        } => {
            flow.send_stream_end(stream_id, code, message, dst);
        }
    }
}

fn write_trailers(dst: &mut BytesMut, stream_id: u32, code: u32, message: &str) {
    if code == 0 {
        write_frame_header(
            dst,
            GRPC_OK_TRAILERS.len(),
            FRAME_HEADERS,
            FLAG_END_STREAM | FLAG_END_HEADERS,
            stream_id,
        );
        dst.put_slice(GRPC_OK_TRAILERS);
    } else {
        let mut hdr = BytesMut::with_capacity(64);
        encode_grpc_error_headers(&mut hdr, false, code, message);
        write_frame_header(
            dst,
            hdr.len(),
            FRAME_HEADERS,
            FLAG_END_STREAM | FLAG_END_HEADERS,
            stream_id,
        );
        dst.put_slice(&hdr);
    }
}

fn write_grpc_data_chunked(
    dst: &mut BytesMut,
    stream_id: u32,
    proto_bytes: &[u8],
    max_frame: usize,
) {
    let total_len = 5 + proto_bytes.len();
    if total_len <= max_frame {
        write_frame_header(dst, total_len, FRAME_DATA, 0, stream_id);
        dst.put_u8(0);
        dst.put_u32(proto_bytes.len() as u32);
        dst.put_slice(proto_bytes);
        return;
    }
    let first_body = (max_frame - 5).min(proto_bytes.len());
    write_frame_header(dst, 5 + first_body, FRAME_DATA, 0, stream_id);
    dst.put_u8(0);
    dst.put_u32(proto_bytes.len() as u32);
    dst.put_slice(&proto_bytes[..first_body]);
    let mut offset = first_body;
    while offset < proto_bytes.len() {
        let chunk = (proto_bytes.len() - offset).min(max_frame);
        write_frame_header(dst, chunk, FRAME_DATA, 0, stream_id);
        dst.put_slice(&proto_bytes[offset..offset + chunk]);
        offset += chunk;
    }
}

fn write_h2_http_get_response(
    dst: &mut BytesMut,
    stream_id: u32,
    method: RpcMethod,
    node: &KvoxNode,
) {
    let (ok, body): (bool, Vec<u8>) = match method {
        RpcMethod::HttpHealth => {
            let healthy = node.is_ready();
            if healthy {
                (true, b"{\"health\":\"true\"}\n".to_vec())
            } else {
                (false, b"{\"health\":\"false\"}\n".to_vec())
            }
        }
        RpcMethod::HttpVersion => (
            true,
            format!(
                "{{\"etcdserver\":\"{}\",\"etcdcluster\":\"3.7.0\"}}\n",
                ETCD_COMPAT_VERSION
            )
            .into_bytes(),
        ),
        RpcMethod::HttpMetrics => (
            true,
            node.metrics
                .render_prometheus(&node.wal_metrics)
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

pub(crate) fn write_unary_error(dst: &mut BytesMut, stream_id: u32, code: u32, message: &str) {
    let mut hdr = BytesMut::with_capacity(96);
    encode_grpc_error_headers(&mut hdr, true, code, message);
    write_frame_header(
        dst,
        hdr.len(),
        FRAME_HEADERS,
        FLAG_END_STREAM | FLAG_END_HEADERS,
        stream_id,
    );
    dst.put_slice(&hdr);
}

fn try_submit_direct_write(
    stream_id: u32,
    method: RpcMethod,
    body: &Bytes,
    node: &KvoxNode,
    direct_tx: &mpsc::Sender<(u32, u64, crate::node::NodeResult<CommandResult>)>,
) -> bool {
    let cmd = match method {
        RpcMethod::KvPut => {
            if !node.write_quota_fast_ok(body.len() + 256) {
                return false;
            }
            let Ok(req) = etcdserverpb::PutRequest::decode(body.clone()) else {
                return false;
            };
            node.metrics.kv_put_total.fetch_add(1, Ordering::Relaxed);
            StateMachineCommand::Put(PutCmd::from_proto(req))
        }
        RpcMethod::KvTxn => {
            let Ok(req) = etcdserverpb::TxnRequest::decode(body.clone()) else {
                return false;
            };
            let txn_cmd = TxnCmd::from_proto(req);
            if txn_cmd.is_readonly() {
                // Read-only Txn takes the 0-RTT linearizable fast path in `svc.txn`!
                return false;
            }
            let est = txn_cmd.estimated_write_bytes();
            if est > 0 && !node.write_quota_fast_ok(est) {
                return false;
            }
            node.metrics.kv_txn_total.fetch_add(1, Ordering::Relaxed);
            StateMachineCommand::Txn(txn_cmd)
        }
        _ => return false,
    };
    node.try_propose_direct(cmd, stream_id, direct_tx.clone())
        .is_ok()
}

fn encode_direct_cmd_result(
    stream_id: u32,
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    res: crate::node::NodeResult<CommandResult>,
    flow: &mut H2FlowState,
    write_buf: &mut BytesMut,
) {
    match res {
        Ok(CommandResult::Put(out)) => {
            if out.prev_kv.is_none() {
                let hdr_len =
                    pb_response_header_len(cluster_id, member_id, out.revision, raft_term);
                let resp_len = 1 + varint_len(hdr_len as u64) + hdr_len;
                let grpc_len = 5 + resp_len;
                if flow.can_send_inline(stream_id, grpc_len) {
                    write_frame_header(
                        write_buf,
                        GRPC_RESP_HEADERS.len(),
                        FRAME_HEADERS,
                        FLAG_END_HEADERS,
                        stream_id,
                    );
                    write_buf.put_slice(GRPC_RESP_HEADERS);
                    write_frame_header(write_buf, grpc_len, FRAME_DATA, 0, stream_id);
                    write_buf.put_u8(0);
                    write_buf.put_u32(resp_len as u32);
                    write_buf.put_u8(0x0a);
                    put_varint(write_buf, hdr_len as u64);
                    write_pb_response_header(
                        write_buf,
                        cluster_id,
                        member_id,
                        out.revision,
                        raft_term,
                    );
                    write_frame_header(
                        write_buf,
                        GRPC_OK_TRAILERS.len(),
                        FRAME_HEADERS,
                        FLAG_END_STREAM | FLAG_END_HEADERS,
                        stream_id,
                    );
                    write_buf.put_slice(GRPC_OK_TRAILERS);
                    flow.consume_inline_complete(stream_id, grpc_len);
                    return;
                }
            }
            let resp = etcdserverpb::PutResponse {
                header: Some(etcdserverpb::ResponseHeader {
                    cluster_id,
                    member_id,
                    revision: out.revision,
                    raft_term,
                }),
                prev_kv: out.prev_kv.map(|kv| kv.to_proto(false)),
            };
            encode_conn_out(
                ConnOut::UnaryOk {
                    stream_id,
                    proto_bytes: Bytes::from(resp.encode_to_vec()),
                },
                flow,
                write_buf,
            );
        }
        Ok(CommandResult::Txn(out)) => {
            let resp = convert_txn_direct(cluster_id, member_id, raft_term, out);
            encode_conn_out(
                ConnOut::UnaryOk {
                    stream_id,
                    proto_bytes: Bytes::from(resp.encode_to_vec()),
                },
                flow,
                write_buf,
            );
        }
        Ok(_) => {
            write_unary_error(write_buf, stream_id, 13, "unexpected direct command result");
        }
        Err(e) => {
            let st = map_node_err(e);
            write_unary_error(write_buf, stream_id, st.code() as u32, st.message());
        }
    }
}

fn convert_txn_direct(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: kvox_mvcc::TxnOutput,
) -> etcdserverpb::TxnResponse {
    let hdr = |rev: i64| etcdserverpb::ResponseHeader {
        cluster_id,
        member_id,
        revision: rev,
        raft_term,
    };
    let responses = out
        .responses
        .into_iter()
        .map(|r| {
            let inner = match r {
                kvox_mvcc::TxnOpResult::Range(ro) => {
                    etcdserverpb::response_op::Response::ResponseRange(
                        etcdserverpb::RangeResponse {
                            header: Some(hdr(ro.revision)),
                            kvs: ro.kvs.iter().map(|kv| kv.to_proto(false)).collect(),
                            more: ro.more,
                            count: ro.count,
                        },
                    )
                }
                kvox_mvcc::TxnOpResult::Put(po) => {
                    etcdserverpb::response_op::Response::ResponsePut(etcdserverpb::PutResponse {
                        header: Some(hdr(po.revision)),
                        prev_kv: po.prev_kv.map(|kv| kv.to_proto(false)),
                    })
                }
                kvox_mvcc::TxnOpResult::DeleteRange(do_) => {
                    etcdserverpb::response_op::Response::ResponseDeleteRange(
                        etcdserverpb::DeleteRangeResponse {
                            header: Some(hdr(do_.revision)),
                            deleted: do_.deleted,
                            prev_kvs: do_.prev_kvs.iter().map(|kv| kv.to_proto(false)).collect(),
                        },
                    )
                }
                kvox_mvcc::TxnOpResult::Txn(to) => {
                    etcdserverpb::response_op::Response::ResponseTxn(convert_txn_direct(
                        cluster_id, member_id, raft_term, to,
                    ))
                }
            };
            etcdserverpb::ResponseOp {
                response: Some(inner),
            }
        })
        .collect();
    etcdserverpb::TxnResponse {
        header: Some(hdr(out.revision)),
        succeeded: out.succeeded,
        responses,
    }
}

#[inline]
pub(crate) fn write_frame_header(
    dst: &mut BytesMut,
    len: usize,
    ftype: u8,
    flags: u8,
    stream_id: u32,
) {
    dst.put_u8(((len >> 16) & 0xff) as u8);
    dst.put_u8(((len >> 8) & 0xff) as u8);
    dst.put_u8((len & 0xff) as u8);
    dst.put_u8(ftype);
    dst.put_u8(flags);
    dst.put_u32(stream_id & 0x7fff_ffff);
}

pub(crate) fn write_server_settings(dst: &mut BytesMut) {
    // 3 settings * 6 bytes = 18 bytes
    write_frame_header(dst, 18, FRAME_SETTINGS, 0, 0);
    // MAX_CONCURRENT_STREAMS (0x03) = 4096
    dst.put_u16(0x03);
    dst.put_u32(4096);
    // INITIAL_WINDOW_SIZE (0x04) = 16 MiB
    dst.put_u16(0x04);
    dst.put_u32(INITIAL_RECV_WINDOW);
    // MAX_FRAME_SIZE (0x05) = 1 MiB
    dst.put_u16(0x05);
    dst.put_u32(1024 * 1024);
}

#[inline]
pub(crate) fn write_settings_ack(dst: &mut BytesMut) {
    write_frame_header(dst, 0, FRAME_SETTINGS, FLAG_ACK, 0);
}

#[inline]
pub(crate) fn write_window_update(dst: &mut BytesMut, stream_id: u32, inc: u32) {
    write_frame_header(dst, 4, FRAME_WINDOW_UPDATE, 0, stream_id);
    dst.put_u32(inc & 0x7fff_ffff);
}

pub(crate) fn write_goaway(dst: &mut BytesMut, last_stream_id: u32, error_code: u32) {
    write_frame_header(dst, 8, FRAME_GOAWAY, 0, 0);
    dst.put_u32(last_stream_id & 0x7fff_ffff);
    dst.put_u32(error_code);
}

pub(crate) fn strip_header_padding_and_priority(
    payload: &[u8],
    flags: u8,
) -> std::io::Result<&[u8]> {
    let mut start = 0usize;
    let mut pad_len = 0usize;
    if (flags & FLAG_PADDED) != 0 {
        if payload.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "padded headers empty",
            ));
        }
        pad_len = payload[0] as usize;
        start += 1;
    }
    if (flags & FLAG_PRIORITY) != 0 {
        start += 5;
    }
    if start + pad_len > payload.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid headers framing",
        ));
    }
    Ok(&payload[start..payload.len() - pad_len])
}

pub(crate) fn strip_data_padding(payload: &[u8], flags: u8) -> std::io::Result<&[u8]> {
    if (flags & FLAG_PADDED) == 0 {
        return Ok(payload);
    }
    if payload.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "padded data empty",
        ));
    }
    let pad_len = payload[0] as usize;
    if 1 + pad_len > payload.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid data padding",
        ));
    }
    Ok(&payload[1..payload.len() - pad_len])
}

#[inline]
pub(crate) fn extract_grpc_payload_slice(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 5 {
        return None;
    }
    let msg_len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
    if 5 + msg_len > data.len() {
        return None;
    }
    Some(&data[5..5 + msg_len])
}

pub(crate) fn extract_grpc_payload_owned(mut buf: BytesMut) -> Bytes {
    if buf.len() < 5 {
        return Bytes::new();
    }
    let msg_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    buf.advance(5);
    if msg_len <= buf.len() {
        buf.truncate(msg_len);
    }
    buf.freeze()
}

// ---- Direct zero-alloc protobuf varint & RangeResponse encoding helpers ----

#[inline]
fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() || shift >= 64 {
            return None;
        }
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
}

#[inline]
fn varint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

#[inline]
fn put_varint(dst: &mut BytesMut, mut v: u64) {
    while v >= 0x80 {
        dst.put_u8(((v & 0x7f) as u8) | 0x80);
        v >>= 7;
    }
    dst.put_u8(v as u8);
}

#[inline]
fn pb_response_header_len(cluster_id: u64, member_id: u64, rev: i64, term: u64) -> usize {
    let mut len = 0;
    if cluster_id != 0 {
        len += 1 + varint_len(cluster_id);
    }
    if member_id != 0 {
        len += 1 + varint_len(member_id);
    }
    if rev != 0 {
        len += 1 + varint_len(rev as u64);
    }
    if term != 0 {
        len += 1 + varint_len(term);
    }
    len
}

#[inline]
fn write_pb_response_header(
    dst: &mut BytesMut,
    cluster_id: u64,
    member_id: u64,
    rev: i64,
    term: u64,
) {
    if cluster_id != 0 {
        dst.put_u8(0x08);
        put_varint(dst, cluster_id);
    }
    if member_id != 0 {
        dst.put_u8(0x10);
        put_varint(dst, member_id);
    }
    if rev != 0 {
        dst.put_u8(0x18);
        put_varint(dst, rev as u64);
    }
    if term != 0 {
        dst.put_u8(0x20);
        put_varint(dst, term);
    }
}

#[inline]
fn pb_kv_len(kv: &StoredKv, keys_only: bool) -> usize {
    let mut len = 0;
    if !kv.key.is_empty() {
        len += 1 + varint_len(kv.key.len() as u64) + kv.key.len();
    }
    if kv.create_revision != 0 {
        len += 1 + varint_len(kv.create_revision as u64);
    }
    if kv.mod_revision != 0 {
        len += 1 + varint_len(kv.mod_revision as u64);
    }
    if kv.version != 0 {
        len += 1 + varint_len(kv.version as u64);
    }
    if !keys_only && !kv.value.is_empty() {
        len += 1 + varint_len(kv.value.len() as u64) + kv.value.len();
    }
    if kv.lease != 0 {
        len += 1 + varint_len(kv.lease as u64);
    }
    len
}

#[inline]
fn write_pb_kv(dst: &mut BytesMut, kv: &StoredKv, keys_only: bool) {
    if !kv.key.is_empty() {
        dst.put_u8(0x0a);
        put_varint(dst, kv.key.len() as u64);
        dst.put_slice(&kv.key);
    }
    if kv.create_revision != 0 {
        dst.put_u8(0x10);
        put_varint(dst, kv.create_revision as u64);
    }
    if kv.mod_revision != 0 {
        dst.put_u8(0x18);
        put_varint(dst, kv.mod_revision as u64);
    }
    if kv.version != 0 {
        dst.put_u8(0x20);
        put_varint(dst, kv.version as u64);
    }
    if !keys_only && !kv.value.is_empty() {
        dst.put_u8(0x2a);
        put_varint(dst, kv.value.len() as u64);
        dst.put_slice(&kv.value);
    }
    if kv.lease != 0 {
        dst.put_u8(0x30);
        put_varint(dst, kv.lease as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_direct_protobuf_range_roundtrip_matches_prost() {
        let req = etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"bench/key/00000042"),
            serializable: false,
            keys_only: false,
            count_only: false,
            ..Default::default()
        };
        let mut req_buf = BytesMut::new();
        req.encode(&mut req_buf).expect("encode req");
        let parsed = parse_simple_range_req(&req_buf).expect("simple parse");
        assert_eq!(parsed.key, b"bench/key/00000042");
        assert!(!parsed.serializable);

        let kv = StoredKv {
            key: Bytes::from_static(b"bench/key/00000042"),
            value: Bytes::from_static(b"hello-zero-alloc-world"),
            create_revision: 5,
            mod_revision: 12,
            version: 3,
            lease: 99,
        };
        let mut out = BytesMut::new();
        let hdr_len = pb_response_header_len(1, 2, 12, 4);
        out.put_u8(0x0a);
        put_varint(&mut out, hdr_len as u64);
        write_pb_response_header(&mut out, 1, 2, 12, 4);
        let kv_len = pb_kv_len(&kv, false);
        out.put_u8(0x12);
        put_varint(&mut out, kv_len as u64);
        write_pb_kv(&mut out, &kv, false);
        out.put_u8(0x20);
        put_varint(&mut out, 1);

        let decoded = etcdserverpb::RangeResponse::decode(out.freeze()).expect("prost decode");
        let hdr = decoded.header.expect("hdr");
        assert_eq!(hdr.cluster_id, 1);
        assert_eq!(hdr.member_id, 2);
        assert_eq!(hdr.revision, 12);
        assert_eq!(hdr.raft_term, 4);
        assert_eq!(decoded.count, 1);
        assert_eq!(decoded.kvs.len(), 1);
        assert_eq!(decoded.kvs[0].key, kv.key);
        assert_eq!(decoded.kvs[0].value, kv.value);
        assert_eq!(decoded.kvs[0].create_revision, 5);
        assert_eq!(decoded.kvs[0].mod_revision, 12);
        assert_eq!(decoded.kvs[0].version, 3);
        assert_eq!(decoded.kvs[0].lease, 99);
    }

    #[test]
    fn test_h2_flow_control_large_payload_respects_window_updates() {
        let mut flow = H2FlowState::new();
        let mut dst = BytesMut::new();
        // Send a 200 KiB payload when initial window is 65,535 bytes -> must stop at 65,535!
        let payload = vec![0x42u8; 200 * 1024];
        flow.send_grpc_payload(1, &payload, Some((0, String::new())), None, &mut dst);
        assert_eq!(flow.peer_conn_window, 0);
        assert!(!flow.pending.is_empty());

        // Replenish window in 2 steps and verify complete drainage including trailers!
        flow.on_window_update(0, 100 * 1024);
        flow.on_window_update(1, 100 * 1024);
        flow.flush_pending(&mut dst);
        assert!(!flow.pending.is_empty());

        flow.on_window_update(0, 200 * 1024);
        flow.on_window_update(1, 200 * 1024);
        flow.flush_pending(&mut dst);
        assert!(flow.pending.is_empty());
        assert!(!flow.stream_windows.contains_key(&1));
    }

    #[tokio::test]
    async fn test_auth_rbac_bearer_token_over_h2_grpc() {
        use crate::config::{PeerSpec, ServerConfig, TlsConfig, DEFAULT_TLS_RELOAD_INTERVAL_SECS};
        use kvox_proto::authpb;
        use kvox_proto::etcdserverpb::auth_client::AuthClient;
        use kvox_proto::etcdserverpb::kv_client::KvClient;
        use kvox_storage::SyncMode;
        use tonic::transport::Endpoint;

        let tmp = tempfile::tempdir().expect("tempdir");
        let p_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind p");
        let peer_addr = p_sock.local_addr().expect("p addr");
        drop(p_sock);
        let c_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind c");
        let client_addr = c_sock.local_addr().expect("c addr");
        drop(c_sock);

        let cfg = ServerConfig {
            node_id: 1,
            name: "auth-node".into(),
            cluster_id: 1,
            listen_client_addr: client_addr,
            listen_peer_addr: peer_addr,
            metrics_addr: None,
            data_dir: tmp.path().join("data"),
            peers: vec![PeerSpec {
                id: 1,
                name: "auth-node".into(),
                peer_addr,
                client_addr,
            }],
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
            watch_progress_notify_interval_secs: 10,
            initial_cluster_state_existing: false,
            client_tls: TlsConfig::default(),
            peer_tls: TlsConfig::default(),
            tls_reload_interval_secs: DEFAULT_TLS_RELOAD_INTERVAL_SECS,
            ..ServerConfig::default()
        };

        let (sd_tx, sd_rx) = tokio_watch::channel(false);
        let node = KvoxNode::start(cfg, sd_rx.clone()).expect("start node");
        let srv_node = Arc::clone(&node);
        let srv_sd = sd_rx.clone();
        let srv_task = tokio::spawn(async move {
            let _ = serve_h2_grpc(client_addr, srv_node, None, srv_sd).await;
        });

        for _ in 0..50 {
            if node.is_leader() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(node.is_leader());

        let ch = Endpoint::from_shared(format!("http://{client_addr}"))
            .expect("ep")
            .connect()
            .await
            .expect("connect");
        let mut auth = AuthClient::new(ch.clone());
        let mut kv = KvClient::new(ch);

        // 1. Auth disabled by default -> unauthenticated Put/Range works!
        assert!(!node.is_auth_enabled());
        kv.put(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"pub/k1"),
            value: Bytes::from_static(b"v1"),
            ..Default::default()
        })
        .await
        .expect("unauth put while disabled");

        // 2. Bootstrap root user + root role + enable Auth.
        auth.user_add(etcdserverpb::AuthUserAddRequest {
            name: "root".into(),
            password: "root-secret".into(),
            ..Default::default()
        })
        .await
        .expect("add root");
        auth.role_add(etcdserverpb::AuthRoleAddRequest {
            name: "root".into(),
        })
        .await
        .expect("add root role");
        auth.user_grant_role(etcdserverpb::AuthUserGrantRoleRequest {
            user: "root".into(),
            role: "root".into(),
        })
        .await
        .expect("grant root role");
        auth.auth_enable(etcdserverpb::AuthEnableRequest {})
            .await
            .expect("auth enable");
        assert!(node.is_auth_enabled());

        // 3. Unauthenticated Range MUST fail with Unauthenticated!
        let err = kv
            .range(etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"pub/k1"),
                ..Default::default()
            })
            .await
            .expect_err("unauth range must fail");
        assert_eq!(err.code(), tonic::Code::Unauthenticated);

        // 4. Authenticate as root and create limited user `alice` on prefix `app/`.
        let root_tok = auth
            .authenticate(etcdserverpb::AuthenticateRequest {
                name: "root".into(),
                password: "root-secret".into(),
            })
            .await
            .expect("auth root")
            .into_inner()
            .token;

        fn with_bearer<T>(msg: T, tok: &str, use_bearer: bool) -> Request<T> {
            let mut req = Request::new(msg);
            if use_bearer {
                req.metadata_mut().insert(
                    "authorization",
                    MetadataValue::try_from(format!("Bearer {tok}")).expect("hdr"),
                );
            } else {
                req.metadata_mut()
                    .insert("token", MetadataValue::try_from(tok).expect("hdr"));
            }
            req
        }

        auth.user_add(with_bearer(
            etcdserverpb::AuthUserAddRequest {
                name: "alice".into(),
                password: "alice-pw".into(),
                ..Default::default()
            },
            &root_tok,
            true,
        ))
        .await
        .expect("add alice");
        auth.role_add(with_bearer(
            etcdserverpb::AuthRoleAddRequest {
                name: "app-rw".into(),
            },
            &root_tok,
            true,
        ))
        .await
        .expect("add app-rw");
        auth.role_grant_permission(with_bearer(
            etcdserverpb::AuthRoleGrantPermissionRequest {
                name: "app-rw".into(),
                perm: Some(authpb::Permission {
                    perm_type: authpb::permission::Type::Readwrite as i32,
                    key: Bytes::from_static(b"app/"),
                    range_end: Bytes::from_static(b"app0"),
                }),
            },
            &root_tok,
            true,
        ))
        .await
        .expect("grant perm");
        auth.user_grant_role(with_bearer(
            etcdserverpb::AuthUserGrantRoleRequest {
                user: "alice".into(),
                role: "app-rw".into(),
            },
            &root_tok,
            true,
        ))
        .await
        .expect("grant role");

        let alice_tok = auth
            .authenticate(etcdserverpb::AuthenticateRequest {
                name: "alice".into(),
                password: "alice-pw".into(),
            })
            .await
            .expect("auth alice")
            .into_inner()
            .token;

        // 5. Alice can Put & Range under `app/` using BOTH `Authorization: Bearer` AND `token` header!
        kv.put(with_bearer(
            etcdserverpb::PutRequest {
                key: Bytes::from_static(b"app/hello"),
                value: Bytes::from_static(b"world"),
                ..Default::default()
            },
            &alice_tok,
            true,
        ))
        .await
        .expect("alice put app/hello");

        let got = kv
            .range(with_bearer(
                etcdserverpb::RangeRequest {
                    key: Bytes::from_static(b"app/hello"),
                    ..Default::default()
                },
                &alice_tok,
                false,
            ))
            .await
            .expect("alice get app/hello")
            .into_inner();
        assert_eq!(got.kvs[0].value.as_ref(), b"world");

        // 6. Alice CANNOT read or write outside `app/` -> PermissionDenied!
        let denied = kv
            .range(with_bearer(
                etcdserverpb::RangeRequest {
                    key: Bytes::from_static(b"pub/k1"),
                    ..Default::default()
                },
                &alice_tok,
                true,
            ))
            .await
            .expect_err("alice must be denied pub/k1");
        assert_eq!(denied.code(), tonic::Code::PermissionDenied);

        // 7. Delete alice -> token immediately invalidated!
        auth.user_delete(with_bearer(
            etcdserverpb::AuthUserDeleteRequest {
                name: "alice".into(),
            },
            &root_tok,
            false,
        ))
        .await
        .expect("delete alice");
        let revoked = kv
            .range(with_bearer(
                etcdserverpb::RangeRequest {
                    key: Bytes::from_static(b"app/hello"),
                    ..Default::default()
                },
                &alice_tok,
                true,
            ))
            .await
            .expect_err("deleted user token must be rejected");
        assert_eq!(revoked.code(), tonic::Code::Unauthenticated);

        // 8. Disable Auth -> fast unauthenticated path immediately resumes!
        auth.auth_disable(with_bearer(
            etcdserverpb::AuthDisableRequest {},
            &root_tok,
            true,
        ))
        .await
        .expect("auth disable");
        assert!(!node.is_auth_enabled());
        let ok_after = kv
            .range(etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"app/hello"),
                ..Default::default()
            })
            .await
            .expect("unauth range after disable")
            .into_inner();
        assert_eq!(ok_after.kvs[0].value.as_ref(), b"world");

        let _ = sd_tx.send(true);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_e2e_h2_watch_slow_consumer_zero_drop_and_compact_cancel() {
        use crate::config::{PeerSpec, ServerConfig, TlsConfig, DEFAULT_TLS_RELOAD_INTERVAL_SECS};
        use kvox_mvcc::prefix_end;
        use kvox_proto::etcdserverpb::kv_client::KvClient;
        use kvox_proto::etcdserverpb::watch_client::WatchClient;
        use kvox_storage::SyncMode;
        use tokio_stream::wrappers::ReceiverStream;
        use tonic::transport::Endpoint;

        let tmp = tempfile::tempdir().expect("tempdir");
        let p_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind p");
        let peer_addr = p_sock.local_addr().expect("p addr");
        drop(p_sock);
        let c_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind c");
        let client_addr = c_sock.local_addr().expect("c addr");
        drop(c_sock);

        let cfg = ServerConfig {
            node_id: 1,
            name: "watch-bp-node".into(),
            cluster_id: 1,
            listen_client_addr: client_addr,
            listen_peer_addr: peer_addr,
            metrics_addr: None,
            data_dir: tmp.path().join("data"),
            peers: vec![PeerSpec {
                id: 1,
                name: "watch-bp-node".into(),
                peer_addr,
                client_addr,
            }],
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

        let (sd_tx, sd_rx) = tokio_watch::channel(false);
        let node = KvoxNode::start(cfg, sd_rx.clone()).expect("start node");
        let srv_node = Arc::clone(&node);
        let srv_sd = sd_rx.clone();
        let srv_task = tokio::spawn(async move {
            let _ = serve_h2_grpc(client_addr, srv_node, None, srv_sd).await;
        });

        for _ in 0..50 {
            if node.is_leader() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(node.is_leader());

        // Use standard 64 KiB HTTP/2 flow-control window on the slow watcher connection so
        // blocking client reads exerts genuine RFC 7540 TCP/H2 flow-control backpressure!
        let watch_ch = Endpoint::from_shared(format!("http://{client_addr}"))
            .expect("ep")
            .initial_connection_window_size(65_535)
            .initial_stream_window_size(65_535)
            .connect()
            .await
            .expect("watch connect");
        let write_ch = Endpoint::from_shared(format!("http://{client_addr}"))
            .expect("ep")
            .connect()
            .await
            .expect("write connect");

        let mut wc = WatchClient::new(watch_ch);
        let mut kv = KvClient::new(write_ch);

        // --- Part 1: Block client consumption across 2,200 Puts -> zero dropped events! ---
        let (req_tx, req_rx) = mpsc::channel(8);
        req_tx
            .send(etcdserverpb::WatchRequest {
                request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                    etcdserverpb::WatchCreateRequest {
                        key: Bytes::from_static(b"bp/"),
                        range_end: prefix_end(b"bp/"),
                        ..Default::default()
                    },
                )),
            })
            .await
            .expect("send create");
        let mut stream = wc
            .watch(ReceiverStream::new(req_rx))
            .await
            .expect("watch")
            .into_inner();
        let created = stream
            .next()
            .await
            .expect("created msg")
            .expect("created ok");
        assert!(created.created);

        // Intentionally DO NOT poll `stream` while writing 2,200 Puts (~1 KiB payload each => ~2.2 MiB > 64 KiB H2 window)!
        let total_puts = 2_200usize;
        let pad = "P".repeat(900);
        for i in 1..=total_puts {
            kv.put(etcdserverpb::PutRequest {
                key: Bytes::from(format!("bp/item-{:04}", i % 100)),
                value: Bytes::from(format!("{i:05}:{pad}")),
                ..Default::default()
            })
            .await
            .expect("put");
        }

        // Wait briefly for apply & backpressure demotion to settle.
        for _ in 0..30 {
            if node.watch_hub.unsynced_count() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            node.watch_hub.unsynced_count() >= 1,
            "slow watcher must be demoted to unsynced under H2 flow-control backpressure"
        );

        // Resume reading from `stream` -> MUST receive 100% of all 2,200 events with ZERO gaps!
        let mut got_seq = Vec::with_capacity(total_puts);
        let mut prev_rev = 0i64;
        while got_seq.len() < total_puts {
            let resp = tokio::time::timeout(Duration::from_secs(15), stream.next())
                .await
                .expect("watch recv timeout")
                .expect("stream open")
                .expect("resp ok");
            assert!(!resp.canceled, "unexpected cancel during catchup");
            for ev in resp.events {
                let kv_pb = ev.kv.expect("kv");
                assert!(
                    kv_pb.mod_revision > prev_rev,
                    "revisions must be strictly increasing"
                );
                prev_rev = kv_pb.mod_revision;
                let s = std::str::from_utf8(&kv_pb.value).expect("utf8");
                let num: usize = s[..5].parse().expect("seq prefix");
                got_seq.push(num);
            }
        }
        for (idx, &seq) in got_seq.iter().enumerate() {
            assert_eq!(seq, idx + 1, "missing or out-of-order event at index {idx}");
        }
        // Verify recovery promoted watcher back to synced!
        for _ in 0..50 {
            if node.watch_hub.unsynced_count() == 0 && node.watch_hub.slow_recoveries_total() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(node.watch_hub.unsynced_count(), 0);
        assert!(node.watch_hub.slow_recoveries_total() >= 1);

        // --- Part 2: Slow watcher overtaken by Compact -> receives exact compact_revision cancel! ---
        let mut last_rev = 0i64;
        for i in 1..=1_500usize {
            let pr = kv
                .put(etcdserverpb::PutRequest {
                    key: Bytes::from(format!("bp/comp-{:04}", i % 50)),
                    value: Bytes::from(format!("{i:05}:{pad}")),
                    ..Default::default()
                })
                .await
                .expect("put comp")
                .into_inner();
            last_rev = pr.header.expect("hdr").revision;
        }
        for _ in 0..30 {
            if node.watch_hub.unsynced_count() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(node.watch_hub.unsynced_count() >= 1);

        let compact_rev = last_rev - 5;
        kv.compact(etcdserverpb::CompactionRequest {
            revision: compact_rev,
            physical: false,
        })
        .await
        .expect("compact");

        // Resume reading -> drain pre-gap buffered events until exact `canceled=true, compact_revision`!
        let mut saw_compact_cancel = false;
        for _ in 0..2_000 {
            let resp = tokio::time::timeout(Duration::from_secs(10), stream.next())
                .await
                .expect("cancel recv timeout")
                .expect("stream open")
                .expect("resp ok");
            if resp.canceled {
                assert_eq!(resp.compact_revision, compact_rev);
                saw_compact_cancel = true;
                break;
            }
        }
        assert!(
            saw_compact_cancel,
            "slow watcher overtaken by Compact must receive compact_revision cancellation"
        );

        drop(req_tx);
        drop(stream);
        let _ = sd_tx.send(true);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_mtls_client_cert_cn_auto_rbac_without_bearer_token() {
        use crate::config::{PeerSpec, ServerConfig, TlsConfig, DEFAULT_TLS_RELOAD_INTERVAL_SECS};
        use crate::tls::{build_tonic_client_tls, ReloadableTlsAcceptor};
        use kvox_proto::authpb;
        use kvox_proto::etcdserverpb::auth_client::AuthClient;
        use kvox_proto::etcdserverpb::kv_client::KvClient;
        use kvox_storage::SyncMode;
        use std::process::Command;
        use tonic::transport::Endpoint;

        let tmp = tempfile::tempdir().expect("tempdir");
        let ext_file = tmp.path().join("ext.cnf");
        std::fs::write(
            &ext_file,
            "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth,clientAuth\n",
        )
        .expect("write ext");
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

        let ca_key = tmp.path().join("ca.key");
        let ca_crt = tmp.path().join("ca.crt");
        let srv_key = tmp.path().join("srv.key");
        let srv_csr = tmp.path().join("srv.csr");
        let srv_crt = tmp.path().join("srv.crt");
        let root_key = tmp.path().join("root.key");
        let root_csr = tmp.path().join("root.csr");
        let root_crt = tmp.path().join("root.crt");
        let alice_key = tmp.path().join("alice.key");
        let alice_csr = tmp.path().join("alice.csr");
        let alice_crt = tmp.path().join("alice.crt");
        let ghost_key = tmp.path().join("ghost.key");
        let ghost_csr = tmp.path().join("ghost.csr");
        let ghost_crt = tmp.path().join("ghost.crt");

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
            "/CN=kvox-rbac-ca",
        ]);
        for (cn, k, csr, crt) in [
            ("127.0.0.1", &srv_key, &srv_csr, &srv_crt),
            ("root", &root_key, &root_csr, &root_crt),
            ("alice", &alice_key, &alice_csr, &alice_crt),
            ("ghost", &ghost_key, &ghost_csr, &ghost_crt),
        ] {
            run_ssl(&[
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                &p(k),
                "-out",
                &p(csr),
                "-subj",
                &format!("/CN={cn}"),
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
                &p(&ext_file),
            ]);
        }

        let p_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind p");
        let peer_addr = p_sock.local_addr().expect("p addr");
        drop(p_sock);
        let c_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind c");
        let client_addr = c_sock.local_addr().expect("c addr");
        drop(c_sock);

        let srv_tls = TlsConfig {
            cert_file: Some(srv_crt),
            key_file: Some(srv_key),
            trusted_ca_file: Some(ca_crt.clone()),
            client_cert_auth: true,
        };
        let cfg = ServerConfig {
            node_id: 1,
            name: "mtls-rbac-node".into(),
            cluster_id: 1,
            listen_client_addr: client_addr,
            listen_peer_addr: peer_addr,
            metrics_addr: None,
            data_dir: tmp.path().join("data"),
            peers: vec![PeerSpec {
                id: 1,
                name: "mtls-rbac-node".into(),
                peer_addr,
                client_addr,
            }],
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
            client_tls: srv_tls.clone(),
            peer_tls: TlsConfig::default(),
            tls_reload_interval_secs: DEFAULT_TLS_RELOAD_INTERVAL_SECS,
            ..ServerConfig::default()
        };

        let acceptor = ReloadableTlsAcceptor::new("test-mtls", srv_tls, &[b"h2"])
            .expect("acceptor")
            .expect("some");
        let (sd_tx, sd_rx) = tokio_watch::channel(false);
        let node = KvoxNode::start(cfg, sd_rx.clone()).expect("start node");
        let srv_node = Arc::clone(&node);
        let srv_sd = sd_rx.clone();
        let srv_task = tokio::spawn(async move {
            let _ = serve_h2_grpc(client_addr, srv_node, Some(acceptor), srv_sd).await;
        });

        for _ in 0..50 {
            if node.is_leader() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(node.is_leader());

        let connect_as = |cert: std::path::PathBuf, key: std::path::PathBuf| {
            let ca = ca_crt.clone();
            async move {
                let tcfg = TlsConfig {
                    cert_file: Some(cert),
                    key_file: Some(key),
                    trusted_ca_file: Some(ca),
                    client_cert_auth: false,
                };
                let client_tls = build_tonic_client_tls(&tcfg, "127.0.0.1")
                    .expect("tls")
                    .expect("some");
                Endpoint::from_shared(format!("https://{client_addr}"))
                    .expect("ep")
                    .tls_config(client_tls)
                    .expect("tls_config")
                    .connect()
                    .await
                    .expect("connect")
            }
        };

        // 1. Bootstrap RBAC using root cert (no Bearer token needed after enable either!).
        let root_ch = connect_as(root_crt, root_key).await;
        let mut root_auth = AuthClient::new(root_ch.clone());
        let mut root_kv = KvClient::new(root_ch);

        root_kv
            .put(etcdserverpb::PutRequest {
                key: Bytes::from_static(b"secret/top"),
                value: Bytes::from_static(b"classified"),
                ..Default::default()
            })
            .await
            .expect("seed secret");

        root_auth
            .user_add(etcdserverpb::AuthUserAddRequest {
                name: "root".into(),
                password: "rpw".into(),
                ..Default::default()
            })
            .await
            .expect("add root");
        root_auth
            .role_add(etcdserverpb::AuthRoleAddRequest {
                name: "root".into(),
            })
            .await
            .expect("add root role");
        root_auth
            .user_grant_role(etcdserverpb::AuthUserGrantRoleRequest {
                user: "root".into(),
                role: "root".into(),
            })
            .await
            .expect("grant root");
        root_auth
            .role_add(etcdserverpb::AuthRoleAddRequest {
                name: "app-role".into(),
            })
            .await
            .expect("add app-role");
        root_auth
            .role_grant_permission(etcdserverpb::AuthRoleGrantPermissionRequest {
                name: "app-role".into(),
                perm: Some(authpb::Permission {
                    perm_type: authpb::permission::Type::Readwrite as i32,
                    key: Bytes::from_static(b"app/"),
                    range_end: Bytes::from_static(b"app0"),
                }),
            })
            .await
            .expect("grant perm");
        // Create `alice` with `--no-password` (pure mTLS cert CN user!)
        root_auth
            .user_add(etcdserverpb::AuthUserAddRequest {
                name: "alice".into(),
                options: Some(authpb::UserAddOptions { no_password: true }),
                ..Default::default()
            })
            .await
            .expect("add alice");
        root_auth
            .user_grant_role(etcdserverpb::AuthUserGrantRoleRequest {
                user: "alice".into(),
                role: "app-role".into(),
            })
            .await
            .expect("grant alice");
        root_auth
            .auth_enable(etcdserverpb::AuthEnableRequest {})
            .await
            .expect("auth enable");

        // 2. Connect ONLY with `alice.crt` + `alice.key` (NO Bearer token!):
        let alice_ch = connect_as(alice_crt, alice_key).await;
        let mut alice_kv = KvClient::new(alice_ch);

        // Allowed: Put & Range under `app/`
        alice_kv
            .put(etcdserverpb::PutRequest {
                key: Bytes::from_static(b"app/k1"),
                value: Bytes::from_static(b"mtls-cn-ok"),
                ..Default::default()
            })
            .await
            .expect("alice mTLS CN put app/k1");
        let got = alice_kv
            .range(etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"app/k1"),
                ..Default::default()
            })
            .await
            .expect("alice mTLS CN get app/k1")
            .into_inner();
        assert_eq!(got.kvs[0].value.as_ref(), b"mtls-cn-ok");

        // Denied: Range & Put under `secret/` -> PermissionDenied!
        let denied_get = alice_kv
            .range(etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"secret/top"),
                ..Default::default()
            })
            .await
            .expect_err("alice must be denied secret/top");
        assert_eq!(denied_get.code(), tonic::Code::PermissionDenied);

        let denied_put = alice_kv
            .put(etcdserverpb::PutRequest {
                key: Bytes::from_static(b"secret/pwn"),
                value: Bytes::from_static(b"no"),
                ..Default::default()
            })
            .await
            .expect_err("alice must be denied secret/pwn");
        assert_eq!(denied_put.code(), tonic::Code::PermissionDenied);

        // 3. Connect with valid CA-signed cert whose CN (`ghost`) is NOT a user -> Unauthenticated!
        let ghost_ch = connect_as(ghost_crt, ghost_key).await;
        let mut ghost_kv = KvClient::new(ghost_ch);
        let unauth = ghost_kv
            .range(etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"app/k1"),
                ..Default::default()
            })
            .await
            .expect_err("unregistered CN ghost must fail");
        assert_eq!(unauth.code(), tonic::Code::Unauthenticated);

        let _ = sd_tx.send(true);
        let _ = srv_task.await;
    }
}
