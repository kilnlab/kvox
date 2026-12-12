//! Production RFC 7540/7541-compliant HTTP/2 + HTTP/1.1 gRPC server powered by
//! `h2core` + `hpack` (`h2spec --strict` 146/146), `hyper 1.x`, and `tonic 0.12`.
//!
//! Architecture:
//! - HTTP/1.1 (`/health`, `/livez`, `/readyz`, `/version`, `/metrics`) is served via
//!   `hyper::server::conn::http1` with Slowloris `header_read_timeout` and `max_headers`.
//! - HTTP/2 (gRPC + HTTP/2 GET probes) is served directly via `crate::h2core` (zero-mutex
//!   single-task connection loop with full RFC 7541 dynamic HPACK + Huffman, RFC 7540 flow
//!   control, CVE-2023-44487 Rapid Reset & CONTINUATION caps, `max_header_list_size`,
//!   `max_concurrent_streams`, HTTP/2 PING keepalive, and gRFC A9 graceful `GOAWAY` drain).
//! - Hot unary KV RPCs (`Range`, `Put`, `Txn`, `DeleteRange`, uncompressed) and bidirectional
//!   `Watch` execute directly on `h2core` (zero per-RPC `tokio::spawn`, zero `BoxBody`,
//!   256 KiB coalesced writes, `PendingReadBatch` wave sharing, and batched metric flushes)
//!   while enforcing unified `KvoxNode` RBAC/Auth, Learner, `hasleader`, `grpc-timeout`, and
//!   streaming `InFlightByteLimiter` invariants.
//! - Streaming RPCs (`LeaseKeepAlive`, `RangeStream`, `Maintenance.Snapshot`), `grpc-encoding: gzip`,
//!   and control-plane services (`Auth`, `Cluster`, `Lease`, `Maintenance`, `Curp`, `Health`,
//!   `Lock`, `Election`) bridge seamlessly to `tonic::service::Routes` (`GrpcService`).

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use http::{
    header, HeaderMap, HeaderValue, Method, Request as HttpRequest, Response as HttpResponse,
    StatusCode,
};
use http_body::{Body as HttpBody, Frame};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use kvox_mvcc::{
    DeleteRangeOutput, KvSliceRef, PutOutput, RangeOutput, StoredKv, TxnOpResult, TxnOutput,
};
use kvox_proto::curppb::curp_server::CurpServer;
use kvox_proto::etcdserverpb::auth_server::AuthServer;
use kvox_proto::etcdserverpb::cluster_server::ClusterServer;
use kvox_proto::etcdserverpb::kv_server::KvServer;
use kvox_proto::etcdserverpb::lease_server::LeaseServer;
use kvox_proto::etcdserverpb::maintenance_server::MaintenanceServer;
use kvox_proto::etcdserverpb::watch_server::WatchServer;
use kvox_proto::healthpb::health_server::HealthServer;
use kvox_proto::v3electionpb::election_server::ElectionServer;
use kvox_proto::v3lockpb::lock_server::LockServer;
use prost::encoding::{encode_key, encode_varint, encoded_len_varint, WireType};
use smallvec::SmallVec;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch as tokio_watch, Notify, OwnedSemaphorePermit, Semaphore};
use tonic::body::BoxBody;
use tonic::codec::CompressionEncoding;
use tonic::service::Routes;
use tonic::Status;
use tower_service::Service;

use crate::grpc::{GrpcService, PeerCertCn, ETCD_COMPAT_VERSION};
use crate::metrics::AtomicLatencyHistogram;
use crate::node::{KvoxNode, NodeError};
use crate::resource::InFlightByteLimiter;
use crate::tls::{extract_cert_common_name, ReloadableTlsAcceptor};

pub(crate) const MAX_FORWARD_MSG_BYTES: usize = 64 * 1024 * 1024;
const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_CONCURRENT_STREAMS_PER_CONN: u32 = 2048;
const MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;
const MAX_PENDING_ACCEPT_RESET_STREAMS: usize = 256;
const MAX_LOCAL_ERROR_RESET_STREAMS: usize = 1024;
const INITIAL_STREAM_WINDOW_SIZE: u32 = 512 * 1024;
const INITIAL_CONN_WINDOW_SIZE: u32 = 2 * 1024 * 1024;
const MAX_H2_FRAME_SIZE: u32 = 256 * 1024;
pub(crate) const INFLIGHT_ADMISSION_THRESHOLD_BYTES: usize = 8 * 1024;
const H1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const H2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);
const CONN_DRAIN_TIMEOUT: Duration = Duration::from_millis(1_200);
const GRACEFUL_CLOSE_TIMEOUT: Duration = Duration::from_millis(1_500);

/// Callback invoked for HTTP/1.1 and HTTP/2 `GET` probes (`/health`, `/livez`, `/readyz`,
/// `/version`, `/metrics`). Returns `(status_code, content_type, response_body)`.
pub(crate) type HttpProbeFn = Arc<dyn Fn(&str) -> (StatusCode, &'static str, String) + Send + Sync>;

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

#[inline]
fn configure_client_tcp_keepalive(stream: &TcpStream) {
    let sock = socket2::SockRef::from(stream);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    let _ = sock.set_tcp_keepalive(&ka);
}

/// Parses a gRPC `grpc-timeout` header value per the gRPC over HTTP/2 specification
/// (`<1..=8 ASCII digits><H|M|S|m|u|n>`). Returns `None` on invalid syntax.
pub fn parse_grpc_timeout(raw: &str) -> Option<Duration> {
    let s = raw.trim();
    if s.len() < 2 || s.len() > 9 || !s.is_ascii() {
        return None;
    }
    let (digits, unit) = s.split_at(s.len() - 1);
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val: u64 = digits.parse().ok()?;
    let dur = match unit {
        "H" => Duration::from_secs(val.saturating_mul(3600)),
        "M" => Duration::from_secs(val.saturating_mul(60)),
        "S" => Duration::from_secs(val),
        "m" => Duration::from_millis(val),
        "u" => Duration::from_micros(val),
        "n" => Duration::from_nanos(val),
        _ => return None,
    };
    Some(dur)
}

/// Prefix-rewinding `AsyncRead + AsyncWrite` adapter used to demultiplex HTTP/1.1 (`hyper 1.x`)
/// vs HTTP/2 (`h2 0.4`) on cleartext (or non-ALPN TLS) client connections without losing bytes.
struct RewindIo<S> {
    inner: S,
    prefix: [u8; 24],
    pos: usize,
    len: usize,
}

impl<S> RewindIo<S> {
    #[inline]
    fn new(inner: S, prefix: [u8; 24], len: usize) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
            len,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RewindIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.len {
            let rem = self.len - self.pos;
            let take = rem.min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + take]);
            self.pos += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RewindIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Response body wrapper enforcing a `grpc-timeout` deadline across streaming responses by
/// emitting canonical gRPC `DEADLINE_EXCEEDED` HTTP/2 trailers (instead of `RST_STREAM`).
pub(crate) struct DeadlineBody {
    pub(crate) inner: BoxBody,
    pub(crate) sleep: Pin<Box<tokio::time::Sleep>>,
    pub(crate) expired: bool,
}

impl HttpBody for DeadlineBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.expired {
            return Poll::Ready(None);
        }
        if self.sleep.as_mut().poll(cx).is_ready() {
            self.expired = true;
            let mut trailers = HeaderMap::new();
            let _ = Status::deadline_exceeded("grpc-timeout deadline exceeded")
                .add_header(&mut trailers);
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.expired || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// Shared admission state lazily allocated ONLY when a request exceeds 8 KiB or trips a limit.
pub(crate) struct LazyAdmissionState {
    pub(crate) held_permits: parking_lot::Mutex<SmallVec<[OwnedSemaphorePermit; 4]>>,
    pub(crate) rejected_oversize: AtomicBool,
    pub(crate) rejected_inflight: AtomicBool,
}

impl LazyAdmissionState {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            held_permits: parking_lot::Mutex::new(SmallVec::new()),
            rejected_oversize: AtomicBool::new(false),
            rejected_inflight: AtomicBool::new(false),
        })
    }
}

/// Incoming request body wrapper enforcing per-request byte ceilings (`max_request_bytes`) and
/// global in-flight byte admission (`InFlightByteLimiter`) **as DATA frames arrive**, preventing
/// high-concurrency multi-MiB storms from buffering hundreds of MiB inside `tonic`/`h2`.
struct ByteLimitedIncomingBody {
    inner: Incoming,
    limiter: Option<Arc<InFlightByteLimiter>>,
    metrics: Option<Arc<crate::metrics::ServerMetrics>>,
    state: Arc<LazyAdmissionState>,
    total_bytes: usize,
    acquired_bytes: usize,
    max_bytes: usize,
    is_client_stream: bool,
}

impl HttpBody for ByteLimitedIncomingBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(Status::unavailable(e.to_string())))),
            Poll::Ready(Some(Ok(frame))) => {
                if !self.is_client_stream {
                    if let Some(data) = frame.data_ref() {
                        let len = data.len();
                        self.total_bytes = self.total_bytes.saturating_add(len);
                        if self.total_bytes > self.max_bytes {
                            self.state.held_permits.lock().clear();
                            self.state.rejected_oversize.store(true, Ordering::Release);
                            return Poll::Ready(Some(Err(Status::resource_exhausted(
                                "etcdserver: request is too large",
                            ))));
                        }
                        if self.total_bytes >= INFLIGHT_ADMISSION_THRESHOLD_BYTES {
                            if let Some(ref lim) = self.limiter {
                                let delta = self.total_bytes.saturating_sub(self.acquired_bytes);
                                if delta > 0 {
                                    match lim.try_acquire(delta) {
                                        Some(permit) => {
                                            self.acquired_bytes = self.total_bytes;
                                            self.state.held_permits.lock().push(permit);
                                        }
                                        None => {
                                            self.state.held_permits.lock().clear();
                                            self.state
                                                .rejected_inflight
                                                .store(true, Ordering::Release);
                                            if let Some(ref m) = self.metrics {
                                                m.inflight_rejected_total
                                                    .fetch_add(1, Ordering::Relaxed);
                                            }
                                            return Poll::Ready(Some(Err(
                                                Status::resource_exhausted(
                                                    "etcdserver: too many in-flight request bytes",
                                                ),
                                            )));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

mod fast_proto;
pub use fast_proto::parse_simple_range_payload;
pub(crate) use fast_proto::*;

/// Builds a `tonic::service::Routes` table registering all etcd v3 + CURP services backed by
/// [`GrpcService`] with gzip compression and configured `max_decoding_message_size`.
pub fn build_tonic_routes(svc: GrpcService, max_decoding_bytes: usize) -> Routes {
    let max_dec = max_decoding_bytes.max(64 * 1024);
    let mut builder = Routes::builder();
    builder
        .add_service(
            KvServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(max_dec)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            WatchServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(max_dec)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            LeaseServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(max_dec)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            MaintenanceServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(max_dec)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            ClusterServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(max_dec)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            AuthServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(max_dec)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            CurpServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(max_dec)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            HealthServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(max_dec)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            LockServer::new(svc.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(max_dec)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        )
        .add_service(
            ElectionServer::new(svc)
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(max_dec)
                .max_encoding_message_size(MAX_FORWARD_MSG_BYTES),
        );
    builder.routes()
}

/// Serves gRPC over HTTP/2 (`h2 0.4` connection-owned zero-spawn engine + `tonic` fallback)
/// plus HTTP/1.1 (`hyper 1.x`) and HTTP/2 GET probes (`/health`, `/livez`, `/readyz`, `/version`,
/// `/metrics`) on `listen_addr`, optionally wrapped in hot-reloadable pure-Rust `rustls` TLS/mTLS
/// with ALPN `["h2", "http/1.1"]`.
pub async fn serve_h2_grpc(
    listen_addr: SocketAddr,
    node: Arc<KvoxNode>,
    tls_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    mut shutdown: tokio_watch::Receiver<bool>,
) -> std::io::Result<()> {
    let svc = GrpcService::new(Arc::clone(&node));
    // Allow slight protobuf envelope overhead above `max_request_bytes` while enforcing strict cap.
    let max_dec = node.cfg.max_request_bytes.saturating_add(64 * 1024);
    let routes = build_tonic_routes(svc.clone(), max_dec);
    let conn_limit = node.cfg.effective_max_client_conns().max(8);
    let extract_cn = node.cfg.client_tls.client_cert_auth;

    let probe_node = Arc::clone(&node);
    let http_probe: HttpProbeFn = Arc::new(move |path: &str| {
        match path {
        "/health" => {
            if probe_node.is_ready() {
                (
                    StatusCode::OK,
                    "application/json",
                    "{\"health\":\"true\",\"reason\":\"\"}\n".to_string(),
                )
            } else {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    "{\"health\":\"false\",\"reason\":\"not ready\"}\n".to_string(),
                )
            }
        }
        "/livez" => (StatusCode::OK, "text/plain", "ok\n".to_string()),
        "/readyz" => {
            if probe_node.is_ready() {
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
            probe_node.metrics.render_prometheus(&probe_node.wal_metrics),
        ),
        _ => (
            StatusCode::NOT_FOUND,
            "text/plain",
            "404 page not found\n".to_string(),
        ),
    }
    });

    let listener = TcpListener::bind(listen_addr).await?;
    let conn_sem = Arc::new(Semaphore::new(conn_limit.max(8)));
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
                configure_client_tcp_keepalive(&stream);
                active_conns.fetch_add(1, Ordering::AcqRel);
                let guard = ActiveConnGuard {
                    active: Arc::clone(&active_conns),
                    zero_notify: Arc::clone(&zero_notify),
                    _permit: permit,
                };
                let conn_node = Arc::clone(&node);
                let conn_svc = svc.clone();
                let conn_routes = routes.clone();
                let conn_probe = Arc::clone(&http_probe);
                let conn_sd = shutdown.clone();
                let acc = tls_acceptor.as_ref().map(|r| r.current());
                tokio::spawn(async move {
                    let _guard = guard;
                    if let Some(acceptor) = acc {
                        match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                            .await
                        {
                            Ok(Ok(tls_stream)) => {
                                let is_alpn_h2 = tls_stream
                                    .get_ref()
                                    .1
                                    .alpn_protocol()
                                    .is_some_and(|p| p == b"h2");
                                let peer_cn: Option<Arc<str>> = if extract_cn {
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
                                if is_alpn_h2 {
                                    crate::h2core::serve_h2_connection(
                                        tls_stream,
                                        false,
                                        peer_cn,
                                        conn_node,
                                        conn_svc,
                                        conn_routes,
                                        conn_probe,
                                        max_dec,
                                        conn_sd,
                                        remote,
                                    )
                                    .await;
                                } else {
                                    serve_demux_connection(
                                        tls_stream,
                                        peer_cn,
                                        conn_node,
                                        conn_svc,
                                        conn_routes,
                                        conn_probe,
                                        max_dec,
                                        conn_sd,
                                        remote,
                                    )
                                    .await;
                                }
                            }
                            Ok(Err(e)) => {
                                tracing::debug!(%remote, error = %e, "client TLS/mTLS handshake failed");
                            }
                            Err(_) => {
                                tracing::debug!(%remote, "client TLS/mTLS handshake timed out");
                            }
                        }
                    } else {
                        serve_demux_connection(
                            stream,
                            None,
                            conn_node,
                            conn_svc,
                            conn_routes,
                            conn_probe,
                            max_dec,
                            conn_sd,
                            remote,
                        )
                        .await;
                    }
                });
            }
        }
    }

    // Wait briefly for existing connections to emit HTTP/2 GOAWAY and drain in-flight RPCs.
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

/// Demultiplexes cleartext (or non-ALPN TLS) client connections between official `h2 0.4` (when
/// starting with RFC 7540 connection preface) and `hyper 1.x` HTTP/1.1 (for `/health`, `/metrics`,
/// etc.), enforcing `H1_HEADER_READ_TIMEOUT` against Slowloris attacks.
#[allow(clippy::too_many_arguments)]
async fn serve_demux_connection<S>(
    mut stream: S,
    peer_cn: Option<Arc<str>>,
    node: Arc<KvoxNode>,
    svc: GrpcService,
    routes: Routes,
    http_probe: HttpProbeFn,
    max_req_bytes: usize,
    mut shutdown: tokio_watch::Receiver<bool>,
    remote: SocketAddr,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut prefix = [0u8; 24];
    let mut filled = 0usize;
    let deadline = tokio::time::Instant::now() + H1_HEADER_READ_TIMEOUT;
    let mut is_h2 = true;

    while filled < H2_CLIENT_PREFACE.len() {
        let read_res = tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
                continue;
            }
            res = tokio::time::timeout_at(deadline, stream.read(&mut prefix[filled..])) => res,
        };
        match read_res {
            Ok(Ok(0)) => return,
            Ok(Ok(n)) => {
                filled += n;
                if prefix[..filled] != H2_CLIENT_PREFACE[..filled] {
                    is_h2 = false;
                    break;
                }
            }
            Ok(Err(_)) | Err(_) => return,
        }
    }

    if is_h2 {
        // Preface was already verified and consumed by `serve_demux_connection`:
        // pass the raw underlying `stream` directly without a `RewindIo` wrapper!
        crate::h2core::serve_h2_connection(
            stream,
            true,
            peer_cn,
            node,
            svc,
            routes,
            http_probe,
            max_req_bytes,
            shutdown,
            remote,
        )
        .await;
    } else {
        // Only hand off to HTTP/1.1 if the prefix actually starts with a valid HTTP/1.1 request
        // method (`GET `, `HEAD `, `POST `, `PUT `, `DELETE `, `OPTIONS `, `PATCH `). Invalid
        // HTTP/2 connection prefaces (RFC 7540 §3.5 / `h2spec` 3.5.2) terminate TCP immediately!
        const H1_METHODS: [&[u8]; 7] = [
            b"GET ",
            b"HEAD ",
            b"POST ",
            b"PUT ",
            b"DELETE ",
            b"OPTIONS ",
            b"PATCH ",
        ];
        loop {
            if H1_METHODS.iter().any(|m| prefix[..filled].starts_with(m)) {
                let io = RewindIo::new(stream, prefix, filled);
                serve_http1_probe_connection(io, http_probe, shutdown, remote).await;
                return;
            }
            let could_match = H1_METHODS
                .iter()
                .any(|m| filled < m.len() && m.starts_with(&prefix[..filled]));
            if !could_match || filled >= prefix.len() {
                // Send clean TCP FIN (drain unread invalid-preface bytes first so POSIX/macOS
                // does not emit TCP RST instead of clean connection close per RFC 7540 §3.5!).
                let _ = stream.shutdown().await;
                let mut sink = [0u8; 512];
                let _ =
                    tokio::time::timeout(Duration::from_millis(10), stream.read(&mut sink)).await;
                return;
            }
            let read_res = tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return;
                    }
                    continue;
                }
                res = tokio::time::timeout_at(deadline, stream.read(&mut prefix[filled..])) => res,
            };
            match read_res {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                Ok(Ok(n)) => filled += n,
            }
        }
    }
}

/// Serves HTTP/1.1 health/version/metrics probes via official `hyper 1.x` with strict Slowloris
/// `header_read_timeout` and `max_headers` limits.
async fn serve_http1_probe_connection<S>(
    stream: S,
    http_probe: HttpProbeFn,
    mut shutdown: tokio_watch::Receiver<bool>,
    remote: SocketAddr,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(H1_HEADER_READ_TIMEOUT)
        .max_headers(100)
        .keep_alive(true);

    let svc = service_fn(move |req: HttpRequest<Incoming>| {
        let probe = Arc::clone(&http_probe);
        async move {
            if req.method() == Method::GET || req.method() == Method::HEAD {
                let (status, ct, body_str) = probe(req.uri().path());
                let len = body_str.len();
                let body = if req.method() == Method::HEAD {
                    Full::new(Bytes::new())
                } else {
                    Full::new(Bytes::from(body_str))
                };
                let resp = HttpResponse::builder()
                    .status(status)
                    .header(header::CONTENT_TYPE, ct)
                    .header(header::CONTENT_LENGTH, len.to_string())
                    .body(body)
                    .unwrap_or_else(|_| HttpResponse::new(Full::new(Bytes::new())));
                return Ok::<HttpResponse<Full<Bytes>>, Infallible>(resp);
            }
            let resp = HttpResponse::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Full::new(Bytes::from_static(b"method not allowed\n")))
                .unwrap_or_else(|_| HttpResponse::new(Full::new(Bytes::new())));
            Ok(resp)
        }
    });

    let conn = builder.serve_connection(TokioIo::new(stream), svc);
    tokio::pin!(conn);

    tokio::select! {
        res = conn.as_mut() => {
            if let Err(e) = res {
                tracing::debug!(%remote, error = %e, "client HTTP/1.1 connection ended");
            }
        }
        _ = shutdown.changed() => {
            if *shutdown.borrow() {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(CONN_DRAIN_TIMEOUT, conn.as_mut()).await;
            }
        }
    }
}

/// Validates the 5-byte gRPC length prefix as soon as 5 bytes arrive, rejecting oversized
/// payloads immediately and acquiring the full declared frame size from `InFlightByteLimiter`
/// up front (BEFORE releasing HTTP/2 flow-control window or allocating a multi-MiB buffer).
#[inline]
#[allow(clippy::too_many_arguments, clippy::result_large_err)]
pub(crate) fn admit_grpc_frame_prefix(
    prefix5: &[u8],
    max_req_bytes: usize,
    node: &KvoxNode,
    acquired_bytes: &mut usize,
    permits: &mut SmallVec<[OwnedSemaphorePermit; 4]>,
    expected_total_out: &mut Option<usize>,
) -> Result<(), Status> {
    if expected_total_out.is_some() || prefix5.len() < 5 {
        return Ok(());
    }
    let msg_len = u32::from_be_bytes([prefix5[1], prefix5[2], prefix5[3], prefix5[4]]) as usize;
    if msg_len > max_req_bytes {
        permits.clear();
        return Err(Status::resource_exhausted(
            "etcdserver: request is too large",
        ));
    }
    let expected_total = 5usize.saturating_add(msg_len);
    if expected_total >= INFLIGHT_ADMISSION_THRESHOLD_BYTES && expected_total > *acquired_bytes {
        let delta = expected_total - *acquired_bytes;
        match node.inflight_limiter.try_acquire(delta) {
            Some(p) => {
                *acquired_bytes = expected_total;
                permits.push(p);
            }
            None => {
                permits.clear();
                node.metrics
                    .inflight_rejected_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(Status::resource_exhausted(
                    "etcdserver: too many in-flight request bytes",
                ));
            }
        }
    }
    *expected_total_out = Some(expected_total);
    Ok(())
}

/// Shared hardened `hyper 1.x` HTTP/1.1 + HTTP/2 + `tonic` gRPC server used by `kvox proxy`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_hyper_grpc(
    listen_addr: SocketAddr,
    routes: Routes,
    http_probe: HttpProbeFn,
    tls_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    extract_client_cert_cn: bool,
    conn_limit: usize,
    on_conn_rejected: Option<Arc<dyn Fn() + Send + Sync>>,
    has_leader_fn: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    is_learner_fn: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    server_metrics: Option<Arc<crate::metrics::ServerMetrics>>,
    inflight_limiter: Option<Arc<InFlightByteLimiter>>,
    max_req_bytes: usize,
    mut shutdown: tokio_watch::Receiver<bool>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    let conn_sem = Arc::new(Semaphore::new(conn_limit.max(8)));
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
                    if let Some(ref cb) = on_conn_rejected {
                        cb();
                    }
                    tracing::debug!(%remote, conn_limit, "client connection rejected: max_client_conns reached");
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                configure_client_tcp_keepalive(&stream);
                active_conns.fetch_add(1, Ordering::AcqRel);
                let guard = ActiveConnGuard {
                    active: Arc::clone(&active_conns),
                    zero_notify: Arc::clone(&zero_notify),
                    _permit: permit,
                };
                let conn_routes = routes.clone();
                let conn_probe = Arc::clone(&http_probe);
                let conn_leader = has_leader_fn.clone();
                let conn_learner = is_learner_fn.clone();
                let conn_metrics = server_metrics.clone();
                let conn_inflight = inflight_limiter.clone();
                let conn_sd = shutdown.clone();
                let acc = tls_acceptor.as_ref().map(|r| r.current());
                tokio::spawn(async move {
                    let _guard = guard;
                    if let Some(acceptor) = acc {
                        match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                            .await
                        {
                            Ok(Ok(tls_stream)) => {
                                let peer_cn: Option<Arc<str>> = if extract_client_cert_cn {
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
                                serve_single_connection(
                                    tls_stream,
                                    peer_cn,
                                    conn_routes,
                                    conn_probe,
                                    conn_leader,
                                    conn_learner,
                                    conn_metrics,
                                    conn_inflight,
                                    max_req_bytes,
                                    conn_sd,
                                    remote,
                                )
                                .await;
                            }
                            Ok(Err(e)) => {
                                tracing::debug!(%remote, error = %e, "client TLS/mTLS handshake failed");
                            }
                            Err(_) => {
                                tracing::debug!(%remote, "client TLS/mTLS handshake timed out");
                            }
                        }
                    } else {
                        serve_single_connection(
                            stream,
                            None,
                            conn_routes,
                            conn_probe,
                            conn_leader,
                            conn_learner,
                            conn_metrics,
                            conn_inflight,
                            max_req_bytes,
                            conn_sd,
                            remote,
                        )
                        .await;
                    }
                });
            }
        }
    }

    // Wait briefly for existing connections to emit HTTP/2 GOAWAY and drain in-flight RPCs.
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

#[allow(clippy::too_many_arguments)]
async fn serve_single_connection<S>(
    stream: S,
    peer_cn: Option<Arc<str>>,
    routes: Routes,
    http_probe: HttpProbeFn,
    has_leader_fn: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    is_learner_fn: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    server_metrics: Option<Arc<crate::metrics::ServerMetrics>>,
    inflight_limiter: Option<Arc<InFlightByteLimiter>>,
    max_req_bytes: usize,
    mut shutdown: tokio_watch::Receiver<bool>,
    remote: SocketAddr,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = AutoBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(H1_HEADER_READ_TIMEOUT)
        .max_headers(100)
        .keep_alive(true);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(MAX_CONCURRENT_STREAMS_PER_CONN)
        .max_header_list_size(MAX_HEADER_LIST_SIZE)
        .max_pending_accept_reset_streams(Some(MAX_PENDING_ACCEPT_RESET_STREAMS))
        .max_local_error_reset_streams(Some(MAX_LOCAL_ERROR_RESET_STREAMS))
        .initial_stream_window_size(INITIAL_STREAM_WINDOW_SIZE)
        .initial_connection_window_size(INITIAL_CONN_WINDOW_SIZE)
        .max_frame_size(Some(MAX_H2_FRAME_SIZE))
        .keep_alive_interval(Some(H2_KEEPALIVE_INTERVAL))
        .keep_alive_timeout(H2_KEEPALIVE_TIMEOUT)
        .adaptive_window(false);

    let svc = service_fn(move |req: HttpRequest<Incoming>| {
        let mut r = routes.clone();
        let probe = Arc::clone(&http_probe);
        let leader_chk = has_leader_fn.clone();
        let learner_chk = is_learner_fn.clone();
        let m_ref = server_metrics.clone();
        let lim_ref = inflight_limiter.clone();
        let cn = peer_cn.clone();
        async move {
            if req.method() == Method::GET || req.method() == Method::HEAD {
                let path = req.uri().path();
                let (status, ct, body_str) = probe(path);
                let len = body_str.len();
                let body = if req.method() == Method::HEAD {
                    tonic::body::empty_body()
                } else {
                    tonic::body::boxed(Full::new(Bytes::from(body_str)))
                };
                let resp = HttpResponse::builder()
                    .status(status)
                    .header(header::CONTENT_TYPE, ct)
                    .header(header::CONTENT_LENGTH, len.to_string())
                    .body(body)
                    .unwrap_or_else(|_| HttpResponse::new(tonic::body::empty_body()));
                return Ok::<HttpResponse<BoxBody>, Infallible>(resp);
            }

            if let Some(ref is_learner) = learner_chk {
                if is_learner() && !is_learner_allowed_path(req.uri().path()) {
                    return Ok(Status::failed_precondition(
                        "etcdserver: rpc not supported for learner",
                    )
                    .into_http());
                }
            }

            if req
                .headers()
                .get("hasleader")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v == "true")
            {
                if let Some(ref has_leader) = leader_chk {
                    if !has_leader() {
                        return Ok(Status::unavailable("etcdserver: no leader").into_http());
                    }
                }
            }

            let timeout_dur = match req.headers().get("grpc-timeout") {
                Some(hv) => match hv.to_str().ok().and_then(parse_grpc_timeout) {
                    Some(d) => Some(d),
                    None => {
                        return Ok(
                            Status::invalid_argument("invalid grpc-timeout header").into_http()
                        );
                    }
                },
                None => None,
            };

            let is_client_stream = matches!(
                req.uri().path(),
                "/etcdserverpb.Watch/Watch" | "/etcdserverpb.Lease/LeaseKeepAlive"
            );
            let state = LazyAdmissionState::new();

            let (mut parts, incoming) = req.into_parts();
            if let Some(cert_cn) = cn {
                parts.extensions.insert(PeerCertCn(cert_cn));
            }
            let limited_body = ByteLimitedIncomingBody {
                inner: incoming,
                limiter: lim_ref,
                metrics: m_ref.clone(),
                state: Arc::clone(&state),
                total_bytes: 0,
                acquired_bytes: 0,
                max_bytes: max_req_bytes,
                is_client_stream,
            };
            let tonic_req = HttpRequest::from_parts(parts, tonic::body::boxed(limited_body));

            let rpc_t0 = Instant::now();
            if let Some(ref m) = m_ref {
                m.grpc_started_total.fetch_add(1, Ordering::Relaxed);
            }
            let call_fut = r.call(tonic_req);
            let mut out_resp = if let Some(dur) = timeout_dur {
                let deadline_at = tokio::time::Instant::now() + dur;
                match tokio::time::timeout_at(deadline_at, call_fut).await {
                    Ok(Ok(resp)) => {
                        let (rparts, rbody) = resp.into_parts();
                        let wrapped = tonic::body::boxed(DeadlineBody {
                            inner: rbody,
                            sleep: Box::pin(tokio::time::sleep_until(deadline_at)),
                            expired: false,
                        });
                        HttpResponse::from_parts(rparts, wrapped)
                    }
                    Ok(Err(e)) => Status::internal(e.to_string()).into_http(),
                    Err(_) => {
                        Status::deadline_exceeded("grpc-timeout deadline exceeded").into_http()
                    }
                }
            } else {
                match call_fut.await {
                    Ok(resp) => resp,
                    Err(e) => Status::internal(e.to_string()).into_http(),
                }
            };
            state.held_permits.lock().clear();
            if state.rejected_oversize.load(Ordering::Acquire) {
                out_resp =
                    Status::resource_exhausted("etcdserver: request is too large").into_http();
            } else if state.rejected_inflight.load(Ordering::Acquire) {
                out_resp =
                    Status::resource_exhausted("etcdserver: too many in-flight request bytes")
                        .into_http();
            }
            if out_resp
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                == Some("11")
                && out_resp
                    .headers()
                    .get("grpc-message")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|m| {
                        m.contains("decoded%20message%20length%20too%20large")
                            || m.contains("decoded message length too large")
                    })
            {
                out_resp
                    .headers_mut()
                    .insert("grpc-status", HeaderValue::from_static("8"));
            }
            if let Some(ref m) = m_ref {
                let grpc_err = out_resp
                    .headers()
                    .get("grpc-status")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|s| s != "0");
                if grpc_err {
                    m.grpc_handled_err_total.fetch_add(1, Ordering::Relaxed);
                } else {
                    m.grpc_handled_ok_total.fetch_add(1, Ordering::Relaxed);
                }
                m.grpc_handling_latency
                    .observe_ns(rpc_t0.elapsed().as_nanos() as u64);
            }
            Ok(out_resp)
        }
    });

    let io = TokioIo::new(stream);
    let conn = builder.serve_connection(io, svc);
    tokio::pin!(conn);

    tokio::select! {
        res = conn.as_mut() => {
            if let Err(e) = res {
                tracing::debug!(%remote, error = %e, "client HTTP/gRPC connection ended");
            }
        }
        _ = shutdown.changed() => {
            if *shutdown.borrow() {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(CONN_DRAIN_TIMEOUT, conn.as_mut()).await;
            }
        }
    }
}

#[cfg(test)]
mod tests;
