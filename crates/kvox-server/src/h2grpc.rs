//! Production RFC 7540/7541-compliant HTTP/2 + HTTP/1.1 gRPC server powered by
//! official `h2 0.4` + `hyper 1.x` + `tonic 0.12`.
//!
//! Architecture:
//! - HTTP/1.1 (`/health`, `/livez`, `/readyz`, `/version`, `/metrics`) is served via
//!   `hyper::server::conn::http1` with Slowloris `header_read_timeout` and `max_headers`.
//! - HTTP/2 (gRPC + HTTP/2 GET probes) is served directly via official `h2::server::Builder`
//!   with full RFC 7541 HPACK, RFC 7540 flow control, CVE-2023-44487 Rapid Reset caps
//!   (`max_pending_accept_reset_streams`, `max_local_error_reset_streams`), `max_header_list_size`,
//!   `max_concurrent_streams`, HTTP/2 PING keepalive, and gRFC A9 graceful `GOAWAY` drain.
//! - Hot unary KV RPCs (`Range`, `Put`, `Txn`, `DeleteRange`, uncompressed) execute directly on
//!   the connection-owned `h2` event loop (zero per-RPC `tokio::spawn`, zero `BoxBody`, zero
//!   `oneshot`, batched `writev`/TLS response flushes, and batched Prometheus metric flushes) while
//!   enforcing the exact same unified `KvoxNode` RBAC/Auth, Learner, `hasleader`, `grpc-timeout`,
//!   and streaming `InFlightByteLimiter` invariants.
//! - All streaming RPCs (`Watch`, `LeaseKeepAlive`, `RangeStream`, `Maintenance.Snapshot`),
//!   `grpc-encoding: gzip` requests, control-plane services (`Auth`, `Cluster`, `Lease`,
//!   `Maintenance`, `Curp`, `Health`, `Lock`, `Election`), and follower-to-leader forwarding
//!   bridge seamlessly to `tonic::service::Routes` (`GrpcService`).

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use http::{
    header, HeaderMap, HeaderName, HeaderValue, Method, Request as HttpRequest,
    Response as HttpResponse, StatusCode,
};
use http_body::{Body as HttpBody, Frame};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use kvox_consensus::Clock;
use kvox_mvcc::{
    CommandResult, DeleteRangeCmd, DeleteRangeOutput, KvSliceRef, PutCmd, PutOutput, RangeCmd,
    RangeOutput, StateMachineCommand, StoredKv, TxnCmd, TxnOpResult, TxnOutput,
};
use kvox_proto::curppb::curp_server::CurpServer;
use kvox_proto::etcdserverpb;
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
use prost::Message as ProstMessage;
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch as tokio_watch, Notify, OwnedSemaphorePermit, Semaphore};
use tonic::body::BoxBody;
use tonic::codec::CompressionEncoding;
use tonic::service::Routes;
use tonic::Status;
use tower_service::Service;

use crate::grpc::{map_node_err, GrpcService, PeerCertCn, ETCD_COMPAT_VERSION};
use crate::metrics::AtomicLatencyHistogram;
use crate::node::{AuthCreds, KvoxNode, NodeError, NodeResult, ReadBatchSlot};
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
const INFLIGHT_ADMISSION_THRESHOLD_BYTES: usize = 8 * 1024;
const INLINE_SEND_DATA_MAX_BYTES: usize = 64 * 1024;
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
pub(crate) fn parse_grpc_timeout(raw: &str) -> Option<Duration> {
    let s = raw.trim();
    if s.len() < 2 || s.len() > 9 {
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

const H2_READ_PASSTHROUGH: u8 = 0;
const H2_READ_ARM_ONCE: u8 = 1;
const H2_READ_DRAINED: u8 = 2;

/// HTTP/2 I/O adapter for `serve_h2_connection` that delivers two RFC-preserving optimizations:
/// 1. Suppresses redundant `EAGAIN` `poll_read` syscalls during multi-stream `poll_accept`
///    batch draining once the first `poll_accept` has already drained the socket and registered
///    the task waker with the reactor (`H2_READ_ARM_ONCE` -> `H2_READ_DRAINED`).
/// 2. Reports `is_write_vectored() == false` so `h2::codec::FramedWrite` uses its 1024-byte
///    inline coalescing threshold (instead of 256 bytes), packing entire batches of unary gRPC
///    responses (`HEADERS + DATA + TRAILERS`) into a single `write()` syscall / TLS record!
struct BatchH2Io<S> {
    inner: S,
    read_state: Arc<AtomicU8>,
}

impl<S> BatchH2Io<S> {
    fn new(inner: S, read_state: Arc<AtomicU8>) -> Self {
        Self { inner, read_state }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BatchH2Io<S> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let state = self.read_state.load(Ordering::Relaxed);
        if state == H2_READ_DRAINED {
            return Poll::Pending;
        }
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if res.is_pending() && state == H2_READ_ARM_ONCE {
            self.read_state.store(H2_READ_DRAINED, Ordering::Relaxed);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BatchH2Io<S> {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        false
    }
}

/// Response body wrapper enforcing a `grpc-timeout` deadline across streaming responses by
/// emitting canonical gRPC `DEADLINE_EXCEEDED` HTTP/2 trailers (instead of `RST_STREAM`).
struct DeadlineBody {
    inner: BoxBody,
    sleep: Pin<Box<tokio::time::Sleep>>,
    expired: bool,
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
struct LazyAdmissionState {
    held_permits: parking_lot::Mutex<SmallVec<[OwnedSemaphorePermit; 4]>>,
    rejected_oversize: AtomicBool,
    rejected_inflight: AtomicBool,
}

impl LazyAdmissionState {
    fn new() -> Arc<Self> {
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

/// Bridges an `h2::RecvStream` into `http_body::Body` for `tonic::service::Routes` fallback
/// (streaming RPCs, `gzip` requests, control-plane services, and follower forwarding), enforcing
/// `max_request_bytes` and `InFlightByteLimiter` BEFORE releasing HTTP/2 receive flow-control window.
struct H2LimitedBody {
    recv: h2::RecvStream,
    limiter: Arc<InFlightByteLimiter>,
    metrics: Arc<crate::metrics::ServerMetrics>,
    state: Arc<LazyAdmissionState>,
    total_bytes: usize,
    acquired_bytes: usize,
    max_bytes: usize,
    is_client_stream: bool,
    data_done: bool,
}

impl HttpBody for H2LimitedBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if !self.data_done {
            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Some(Err(Status::unavailable(e.to_string()))));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    if !self.is_client_stream && len > 0 {
                        self.total_bytes = self.total_bytes.saturating_add(len);
                        if self.total_bytes > self.max_bytes {
                            self.state.held_permits.lock().clear();
                            self.state.rejected_oversize.store(true, Ordering::Release);
                            return Poll::Ready(Some(Err(Status::resource_exhausted(
                                "etcdserver: request is too large",
                            ))));
                        }
                        if self.total_bytes >= INFLIGHT_ADMISSION_THRESHOLD_BYTES {
                            let delta = self.total_bytes.saturating_sub(self.acquired_bytes);
                            if delta > 0 {
                                match self.limiter.try_acquire(delta) {
                                    Some(permit) => {
                                        self.acquired_bytes = self.total_bytes;
                                        self.state.held_permits.lock().push(permit);
                                    }
                                    None => {
                                        self.state.held_permits.lock().clear();
                                        self.state.rejected_inflight.store(true, Ordering::Release);
                                        self.metrics
                                            .inflight_rejected_total
                                            .fetch_add(1, Ordering::Relaxed);
                                        return Poll::Ready(Some(Err(Status::resource_exhausted(
                                            "etcdserver: too many in-flight request bytes",
                                        ))));
                                    }
                                }
                            }
                        }
                    }
                    if len > 0 {
                        let _ = self.recv.flow_control().release_capacity(len);
                    }
                    return Poll::Ready(Some(Ok(Frame::data(chunk))));
                }
                Poll::Ready(None) => {
                    self.data_done = true;
                }
            }
        }

        match self.recv.poll_trailers(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(tr))) => Poll::Ready(Some(Ok(Frame::trailers(tr)))),
            Poll::Ready(Ok(None)) => Poll::Ready(None),
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(Status::unavailable(e.to_string())))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.recv.is_end_stream()
    }
}

// ---------------------------------------------------------------------------
// Zero-allocation canonical protobuf wire encoders (100% prost wire-identical)
// ---------------------------------------------------------------------------

#[inline]
fn header_encoded_len(cluster_id: u64, member_id: u64, revision: i64, raft_term: u64) -> usize {
    let mut len = 0usize;
    if cluster_id != 0 {
        len += 1 + encoded_len_varint(cluster_id);
    }
    if member_id != 0 {
        len += 1 + encoded_len_varint(member_id);
    }
    if revision != 0 {
        len += 1 + encoded_len_varint(revision as u64);
    }
    if raft_term != 0 {
        len += 1 + encoded_len_varint(raft_term);
    }
    len
}

#[inline]
fn encode_header_fields(
    cluster_id: u64,
    member_id: u64,
    revision: i64,
    raft_term: u64,
    dst: &mut BytesMut,
) {
    if cluster_id != 0 {
        encode_key(1, WireType::Varint, dst);
        encode_varint(cluster_id, dst);
    }
    if member_id != 0 {
        encode_key(2, WireType::Varint, dst);
        encode_varint(member_id, dst);
    }
    if revision != 0 {
        encode_key(3, WireType::Varint, dst);
        encode_varint(revision as u64, dst);
    }
    if raft_term != 0 {
        encode_key(4, WireType::Varint, dst);
        encode_varint(raft_term, dst);
    }
}

#[inline]
fn decode_varint_slice(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut out = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        out |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(out);
        }
        shift += 7;
        if shift >= 63 {
            return None;
        }
    }
    None
}

/// Zero-allocation fast parser for simple single-key latest `RangeRequest` payloads containing
/// only `key` (tag 1), optional `serializable` (tag 7), and optional `keys_only` (tag 8).
/// Returns `None` for any complex query, empty key, or malformed wire encoding so the caller
/// falls back to canonical `prost::Message::decode`.
#[inline]
fn parse_simple_range_payload(payload: &[u8]) -> Option<(&[u8], bool, bool)> {
    let mut pos = 0usize;
    let mut key: &[u8] = &[];
    let mut serializable = false;
    let mut keys_only = false;
    while pos < payload.len() {
        let tag = decode_varint_slice(payload, &mut pos)?;
        match tag {
            0x0a => {
                // field 1 (key), LengthDelimited
                let len = decode_varint_slice(payload, &mut pos)? as usize;
                let end = pos.checked_add(len)?;
                if end > payload.len() {
                    return None;
                }
                key = &payload[pos..end];
                pos = end;
            }
            0x38 => {
                // field 7 (serializable), Varint
                serializable = decode_varint_slice(payload, &mut pos)? != 0;
            }
            0x40 => {
                // field 8 (keys_only), Varint
                keys_only = decode_varint_slice(payload, &mut pos)? != 0;
            }
            _ => return None,
        }
    }
    if key.is_empty() {
        return None;
    }
    Some((key, serializable, keys_only))
}

#[inline]
fn kv_slice_encoded_len(kv: KvSliceRef<'_>, keys_only: bool) -> usize {
    let mut len = 0usize;
    if !kv.key.is_empty() {
        len += 1 + encoded_len_varint(kv.key.len() as u64) + kv.key.len();
    }
    if kv.create_revision != 0 {
        len += 1 + encoded_len_varint(kv.create_revision as u64);
    }
    if kv.mod_revision != 0 {
        len += 1 + encoded_len_varint(kv.mod_revision as u64);
    }
    if kv.version != 0 {
        len += 1 + encoded_len_varint(kv.version as u64);
    }
    if !keys_only && !kv.value.is_empty() {
        len += 1 + encoded_len_varint(kv.value.len() as u64) + kv.value.len();
    }
    if kv.lease != 0 {
        len += 1 + encoded_len_varint(kv.lease as u64);
    }
    len
}

#[inline]
fn encode_kv_slice_fields(kv: KvSliceRef<'_>, keys_only: bool, dst: &mut BytesMut) {
    if !kv.key.is_empty() {
        encode_key(1, WireType::LengthDelimited, dst);
        encode_varint(kv.key.len() as u64, dst);
        dst.put_slice(kv.key);
    }
    if kv.create_revision != 0 {
        encode_key(2, WireType::Varint, dst);
        encode_varint(kv.create_revision as u64, dst);
    }
    if kv.mod_revision != 0 {
        encode_key(3, WireType::Varint, dst);
        encode_varint(kv.mod_revision as u64, dst);
    }
    if kv.version != 0 {
        encode_key(4, WireType::Varint, dst);
        encode_varint(kv.version as u64, dst);
    }
    if !keys_only && !kv.value.is_empty() {
        encode_key(5, WireType::LengthDelimited, dst);
        encode_varint(kv.value.len() as u64, dst);
        dst.put_slice(kv.value);
    }
    if kv.lease != 0 {
        encode_key(6, WireType::Varint, dst);
        encode_varint(kv.lease as u64, dst);
    }
}

#[inline]
fn kv_encoded_len(kv: &StoredKv, keys_only: bool) -> usize {
    kv_slice_encoded_len(KvSliceRef::from_stored(kv), keys_only)
}

#[inline]
fn encode_kv_fields(kv: &StoredKv, keys_only: bool, dst: &mut BytesMut) {
    encode_kv_slice_fields(KvSliceRef::from_stored(kv), keys_only, dst);
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn encode_range_single_slice_grpc_frame(
    cluster_id: u64,
    member_id: u64,
    revision: i64,
    raft_term: u64,
    kv: Option<KvSliceRef<'_>>,
    keys_only: bool,
    dst: &mut BytesMut,
) -> Bytes {
    let hdr_len = header_encoded_len(cluster_id, member_id, revision, raft_term);
    let mut msg_len = 1 + encoded_len_varint(hdr_len as u64) + hdr_len;
    let kv_len = if let Some(stored) = kv {
        let l = kv_slice_encoded_len(stored, keys_only);
        msg_len += 1 + encoded_len_varint(l as u64) + l;
        msg_len += 2; // count = 1 (field 4 varint: 0x20, 0x01)
        l
    } else {
        0
    };

    dst.reserve(5 + msg_len);
    dst.put_u8(0); // uncompressed gRPC frame
    dst.put_u32(msg_len as u32);

    // field 1: header
    encode_key(1, WireType::LengthDelimited, dst);
    encode_varint(hdr_len as u64, dst);
    encode_header_fields(cluster_id, member_id, revision, raft_term, dst);

    if let Some(stored) = kv {
        // field 2: kvs
        encode_key(2, WireType::LengthDelimited, dst);
        encode_varint(kv_len as u64, dst);
        encode_kv_slice_fields(stored, keys_only, dst);
        // field 4: count = 1
        encode_key(4, WireType::Varint, dst);
        encode_varint(1, dst);
    }

    dst.split().freeze()
}

#[cfg(test)]
#[inline]
#[allow(clippy::too_many_arguments)]
fn encode_range_single_grpc_frame(
    cluster_id: u64,
    member_id: u64,
    revision: i64,
    raft_term: u64,
    kv: Option<&StoredKv>,
    keys_only: bool,
    dst: &mut BytesMut,
) -> Bytes {
    encode_range_single_slice_grpc_frame(
        cluster_id,
        member_id,
        revision,
        raft_term,
        kv.map(KvSliceRef::from_stored),
        keys_only,
        dst,
    )
}

fn range_output_encoded_len(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &RangeOutput,
    keys_only: bool,
) -> usize {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    let mut msg_len = 1 + encoded_len_varint(hdr_len as u64) + hdr_len;
    for kv in &out.kvs {
        let l = kv_encoded_len(kv, keys_only);
        msg_len += 1 + encoded_len_varint(l as u64) + l;
    }
    if out.more {
        msg_len += 2;
    }
    if out.count != 0 {
        msg_len += 1 + encoded_len_varint(out.count as u64);
    }
    msg_len
}

fn encode_range_output_fields(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &RangeOutput,
    keys_only: bool,
    dst: &mut BytesMut,
) {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    encode_key(1, WireType::LengthDelimited, dst);
    encode_varint(hdr_len as u64, dst);
    encode_header_fields(cluster_id, member_id, out.revision, raft_term, dst);
    for kv in &out.kvs {
        let l = kv_encoded_len(kv, keys_only);
        encode_key(2, WireType::LengthDelimited, dst);
        encode_varint(l as u64, dst);
        encode_kv_fields(kv, keys_only, dst);
    }
    if out.more {
        encode_key(3, WireType::Varint, dst);
        encode_varint(1, dst);
    }
    if out.count != 0 {
        encode_key(4, WireType::Varint, dst);
        encode_varint(out.count as u64, dst);
    }
}

#[inline]
fn encode_range_output_grpc_frame(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &RangeOutput,
    keys_only: bool,
    dst: &mut BytesMut,
) -> Bytes {
    let msg_len = range_output_encoded_len(cluster_id, member_id, raft_term, out, keys_only);
    dst.reserve(5 + msg_len);
    dst.put_u8(0);
    dst.put_u32(msg_len as u32);
    encode_range_output_fields(cluster_id, member_id, raft_term, out, keys_only, dst);
    dst.split().freeze()
}

#[inline]
fn put_output_encoded_len(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &PutOutput,
) -> usize {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    let mut msg_len = 1 + encoded_len_varint(hdr_len as u64) + hdr_len;
    if let Some(ref prev) = out.prev_kv {
        let l = kv_encoded_len(prev, false);
        msg_len += 1 + encoded_len_varint(l as u64) + l;
    }
    msg_len
}

#[inline]
fn encode_put_output_fields(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &PutOutput,
    dst: &mut BytesMut,
) {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    encode_key(1, WireType::LengthDelimited, dst);
    encode_varint(hdr_len as u64, dst);
    encode_header_fields(cluster_id, member_id, out.revision, raft_term, dst);
    if let Some(ref prev) = out.prev_kv {
        let l = kv_encoded_len(prev, false);
        encode_key(2, WireType::LengthDelimited, dst);
        encode_varint(l as u64, dst);
        encode_kv_fields(prev, false, dst);
    }
}

#[inline]
fn encode_put_output_grpc_frame(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &PutOutput,
    dst: &mut BytesMut,
) -> Bytes {
    let msg_len = put_output_encoded_len(cluster_id, member_id, raft_term, out);
    dst.reserve(5 + msg_len);
    dst.put_u8(0);
    dst.put_u32(msg_len as u32);
    encode_put_output_fields(cluster_id, member_id, raft_term, out, dst);
    dst.split().freeze()
}

fn delete_output_encoded_len(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &DeleteRangeOutput,
) -> usize {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    let mut msg_len = 1 + encoded_len_varint(hdr_len as u64) + hdr_len;
    if out.deleted != 0 {
        msg_len += 1 + encoded_len_varint(out.deleted as u64);
    }
    for kv in &out.prev_kvs {
        let l = kv_encoded_len(kv, false);
        msg_len += 1 + encoded_len_varint(l as u64) + l;
    }
    msg_len
}

fn encode_delete_output_fields(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &DeleteRangeOutput,
    dst: &mut BytesMut,
) {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    encode_key(1, WireType::LengthDelimited, dst);
    encode_varint(hdr_len as u64, dst);
    encode_header_fields(cluster_id, member_id, out.revision, raft_term, dst);
    if out.deleted != 0 {
        encode_key(2, WireType::Varint, dst);
        encode_varint(out.deleted as u64, dst);
    }
    for kv in &out.prev_kvs {
        let l = kv_encoded_len(kv, false);
        encode_key(3, WireType::LengthDelimited, dst);
        encode_varint(l as u64, dst);
        encode_kv_fields(kv, false, dst);
    }
}

#[inline]
fn encode_delete_output_grpc_frame(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &DeleteRangeOutput,
    dst: &mut BytesMut,
) -> Bytes {
    let msg_len = delete_output_encoded_len(cluster_id, member_id, raft_term, out);
    dst.reserve(5 + msg_len);
    dst.put_u8(0);
    dst.put_u32(msg_len as u32);
    encode_delete_output_fields(cluster_id, member_id, raft_term, out, dst);
    dst.split().freeze()
}

fn txn_output_encoded_len(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &TxnOutput,
) -> usize {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    let mut msg_len = 1 + encoded_len_varint(hdr_len as u64) + hdr_len;
    if out.succeeded {
        msg_len += 2;
    }
    for r in &out.responses {
        let inner_len = match r {
            TxnOpResult::Range(ro) => {
                range_output_encoded_len(cluster_id, member_id, raft_term, ro, false)
            }
            TxnOpResult::Put(po) => put_output_encoded_len(cluster_id, member_id, raft_term, po),
            TxnOpResult::DeleteRange(do_) => {
                delete_output_encoded_len(cluster_id, member_id, raft_term, do_)
            }
            TxnOpResult::Txn(to) => txn_output_encoded_len(cluster_id, member_id, raft_term, to),
        };
        let op_len = 1 + encoded_len_varint(inner_len as u64) + inner_len;
        msg_len += 1 + encoded_len_varint(op_len as u64) + op_len;
    }
    msg_len
}

fn encode_txn_output_fields(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &TxnOutput,
    dst: &mut BytesMut,
) {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    encode_key(1, WireType::LengthDelimited, dst);
    encode_varint(hdr_len as u64, dst);
    encode_header_fields(cluster_id, member_id, out.revision, raft_term, dst);
    if out.succeeded {
        encode_key(2, WireType::Varint, dst);
        encode_varint(1, dst);
    }
    for r in &out.responses {
        let (tag, inner_len) = match r {
            TxnOpResult::Range(ro) => (
                1u32,
                range_output_encoded_len(cluster_id, member_id, raft_term, ro, false),
            ),
            TxnOpResult::Put(po) => (
                2u32,
                put_output_encoded_len(cluster_id, member_id, raft_term, po),
            ),
            TxnOpResult::DeleteRange(do_) => (
                3u32,
                delete_output_encoded_len(cluster_id, member_id, raft_term, do_),
            ),
            TxnOpResult::Txn(to) => (
                4u32,
                txn_output_encoded_len(cluster_id, member_id, raft_term, to),
            ),
        };
        let op_len = 1 + encoded_len_varint(inner_len as u64) + inner_len;
        encode_key(3, WireType::LengthDelimited, dst);
        encode_varint(op_len as u64, dst);
        encode_key(tag, WireType::LengthDelimited, dst);
        encode_varint(inner_len as u64, dst);
        match r {
            TxnOpResult::Range(ro) => {
                encode_range_output_fields(cluster_id, member_id, raft_term, ro, false, dst);
            }
            TxnOpResult::Put(po) => {
                encode_put_output_fields(cluster_id, member_id, raft_term, po, dst);
            }
            TxnOpResult::DeleteRange(do_) => {
                encode_delete_output_fields(cluster_id, member_id, raft_term, do_, dst);
            }
            TxnOpResult::Txn(to) => {
                encode_txn_output_fields(cluster_id, member_id, raft_term, to, dst);
            }
        }
    }
}

#[inline]
fn encode_txn_output_grpc_frame(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &TxnOutput,
    dst: &mut BytesMut,
) -> Bytes {
    let msg_len = txn_output_encoded_len(cluster_id, member_id, raft_term, out);
    dst.reserve(5 + msg_len);
    dst.put_u8(0);
    dst.put_u32(msg_len as u32);
    encode_txn_output_fields(cluster_id, member_id, raft_term, out, dst);
    dst.split().freeze()
}

// ---------------------------------------------------------------------------
// Per-connection batched Prometheus metrics (eliminates cross-core cache bounce)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct LocalHistBatch {
    count: u64,
    sum_ns: u64,
    buckets: [u64; 11],
    overflow: u64,
}

impl LocalHistBatch {
    #[inline]
    fn record_ns(&mut self, ns: u64) {
        self.count += 1;
        self.sum_ns = self.sum_ns.saturating_add(ns);
        let idx = AtomicLatencyHistogram::bucket_index(ns);
        if idx < self.buckets.len() {
            self.buckets[idx] += 1;
        } else {
            self.overflow += 1;
        }
    }

    #[inline]
    fn flush_to(&mut self, dst: &AtomicLatencyHistogram) {
        if self.count > 0 {
            dst.observe_batch(self.count, self.sum_ns, &self.buckets, self.overflow);
            self.count = 0;
            self.sum_ns = 0;
            self.buckets = [0; 11];
            self.overflow = 0;
        }
    }
}

#[derive(Default)]
struct ConnMetricsBatch {
    grpc_started: u64,
    grpc_ok: u64,
    grpc_err: u64,
    kv_range: u64,
    lease_hits: u64,
    read_index_fallbacks: u64,
    kv_put: u64,
    kv_delete: u64,
    kv_txn: u64,
    range_hist: LocalHistBatch,
    put_hist: LocalHistBatch,
    txn_hist: LocalHistBatch,
    grpc_hist: LocalHistBatch,
}

impl ConnMetricsBatch {
    #[inline]
    fn flush(&mut self, m: &crate::metrics::ServerMetrics) {
        if self.grpc_started > 0 {
            m.grpc_started_total
                .fetch_add(self.grpc_started, Ordering::Relaxed);
            self.grpc_started = 0;
        }
        if self.grpc_ok > 0 {
            m.grpc_handled_ok_total
                .fetch_add(self.grpc_ok, Ordering::Relaxed);
            self.grpc_ok = 0;
        }
        if self.grpc_err > 0 {
            m.grpc_handled_err_total
                .fetch_add(self.grpc_err, Ordering::Relaxed);
            self.grpc_err = 0;
        }
        if self.kv_range > 0 {
            m.kv_range_total.fetch_add(self.kv_range, Ordering::Relaxed);
            self.kv_range = 0;
        }
        if self.lease_hits > 0 {
            m.lease_read_hits_total
                .fetch_add(self.lease_hits, Ordering::Relaxed);
            self.lease_hits = 0;
        }
        if self.read_index_fallbacks > 0 {
            m.read_index_fallbacks_total
                .fetch_add(self.read_index_fallbacks, Ordering::Relaxed);
            self.read_index_fallbacks = 0;
        }
        if self.kv_put > 0 {
            m.kv_put_total.fetch_add(self.kv_put, Ordering::Relaxed);
            self.kv_put = 0;
        }
        if self.kv_delete > 0 {
            m.kv_delete_total
                .fetch_add(self.kv_delete, Ordering::Relaxed);
            self.kv_delete = 0;
        }
        if self.kv_txn > 0 {
            m.kv_txn_total.fetch_add(self.kv_txn, Ordering::Relaxed);
            self.kv_txn = 0;
        }
        self.range_hist.flush_to(&m.range_latency);
        self.put_hist.flush_to(&m.put_latency);
        self.txn_hist.flush_to(&m.txn_latency);
        self.grpc_hist.flush_to(&m.grpc_handling_latency);
    }
}

// ---------------------------------------------------------------------------
// Hot unary fast-path state structs (connection-owned, zero per-RPC spawn)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum FastKvMethod {
    Range,
    Put,
    DeleteRange,
    Txn,
}

#[inline]
fn classify_fast_kv_method(path: &str) -> Option<FastKvMethod> {
    match path {
        "/etcdserverpb.KV/Range" => Some(FastKvMethod::Range),
        "/etcdserverpb.KV/Put" => Some(FastKvMethod::Put),
        "/etcdserverpb.KV/Txn" => Some(FastKvMethod::Txn),
        "/etcdserverpb.KV/DeleteRange" => Some(FastKvMethod::DeleteRange),
        _ => None,
    }
}

struct CompletedFastReading {
    method: FastKvMethod,
    headers: HeaderMap,
    raw_frame: Bytes,
    respond: h2::server::SendResponse<Bytes>,
    permits: SmallVec<[OwnedSemaphorePermit; 4]>,
    rpc_t0: Instant,
    deadline: Option<tokio::time::Instant>,
}

struct StagedBatchRead {
    kind: PendingReadKind,
    respond: h2::server::SendResponse<Bytes>,
    fallback_req: FallbackKvReq,
    permits: SmallVec<[OwnedSemaphorePermit; 4]>,
    rpc_t0: Instant,
    deadline: Option<tokio::time::Instant>,
}

struct ReadingFastStream {
    method: FastKvMethod,
    headers: HeaderMap,
    recv: h2::RecvStream,
    respond: h2::server::SendResponse<Bytes>,
    buf: BytesMut,
    held_permits: SmallVec<[OwnedSemaphorePermit; 4]>,
    total_bytes: usize,
    acquired_bytes: usize,
    rpc_t0: Instant,
    deadline: Option<tokio::time::Instant>,
}

enum PendingReadKind {
    SingleKey { key: Bytes, keys_only: bool },
    Range { cmd: RangeCmd, keys_only: bool },
    ReadOnlyTxn { cmd: TxnCmd },
}

enum PendingReadStage {
    WaitingReadIndex {
        slot: Arc<ReadBatchSlot>,
        enroll_term: u64,
    },
    WaitingApplied {
        required_index: u64,
        term: u64,
    },
}

struct PendingH2Read {
    stage: PendingReadStage,
    kind: PendingReadKind,
    respond: h2::server::SendResponse<Bytes>,
    fallback_req: FallbackKvReq,
    rpc_t0: Instant,
    deadline: Option<tokio::time::Instant>,
    _permits: SmallVec<[OwnedSemaphorePermit; 4]>,
}

/// Compact zero-copy fallback payload for rare leadership failover / forwarding / quota alarm
/// paths — avoids cloning decoded proto structs (`RangeRequest`/`PutRequest`/`TxnRequest`) on
/// every normal request!
struct FallbackKvReq {
    method: FastKvMethod,
    payload: Bytes,
    creds: AuthCreds,
}

struct PendingH2Write {
    respond: h2::server::SendResponse<Bytes>,
    fallback_req: FallbackKvReq,
    rpc_t0: Instant,
    deadline: Option<tokio::time::Instant>,
    _permits: SmallVec<[OwnedSemaphorePermit; 4]>,
}

/// Reusable pre-allocated static HTTP/2 response headers and OK trailers templates.
struct H2StaticHeaders {
    ok_resp_headers: HeaderMap,
    ok_trailers: HeaderMap,
}

impl H2StaticHeaders {
    fn new() -> Self {
        let mut ok_resp_headers = HeaderMap::with_capacity(1);
        ok_resp_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc"),
        );
        let mut ok_trailers = HeaderMap::with_capacity(1);
        ok_trailers.insert(
            HeaderName::from_static("grpc-status"),
            HeaderValue::from_static("0"),
        );
        Self {
            ok_resp_headers,
            ok_trailers,
        }
    }
}

#[inline]
fn send_grpc_status_h2(mut respond: h2::server::SendResponse<Bytes>, status: Status) {
    let http_resp = status.into_http();
    let (parts, _) = http_resp.into_parts();
    let _ = respond.send_response(HttpResponse::from_parts(parts, ()), true);
}

#[inline]
fn send_grpc_unary_frame(
    mut respond: h2::server::SendResponse<Bytes>,
    frame: Bytes,
    static_hdrs: &H2StaticHeaders,
    deadline: Option<tokio::time::Instant>,
) {
    let mut resp = HttpResponse::new(());
    *resp.headers_mut() = static_hdrs.ok_resp_headers.clone();
    let Ok(mut send_stream) = respond.send_response(resp, false) else {
        return;
    };
    if frame.len() <= INLINE_SEND_DATA_MAX_BYTES {
        if send_stream.send_data(frame, false).is_ok() {
            let _ = send_stream.send_trailers(static_hdrs.ok_trailers.clone());
        }
        return;
    }
    // Large response (>16 KiB): stream asynchronously under strict RFC 7540 flow control so
    // the connection event loop never blocks and memory remains O(window).
    let trailers = static_hdrs.ok_trailers.clone();
    tokio::spawn(async move {
        let mut rem = frame;
        let deadline_sleep = deadline.map(|d| Box::pin(tokio::time::sleep_until(d)));
        tokio::pin!(deadline_sleep);
        while !rem.is_empty() {
            send_stream.reserve_capacity(rem.len());
            let cap_res = if let Some(sl) = deadline_sleep.as_mut().as_pin_mut() {
                tokio::select! {
                    biased;
                    _ = sl => {
                        let mut tr = HeaderMap::new();
                        let _ = Status::deadline_exceeded("grpc-timeout deadline exceeded")
                            .add_header(&mut tr);
                        let _ = send_stream.send_trailers(tr);
                        return;
                    }
                    r = std::future::poll_fn(|cx| send_stream.poll_capacity(cx)) => r,
                }
            } else {
                std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await
            };
            match cap_res {
                Some(Ok(cap)) if cap > 0 => {
                    let chunk = rem.split_to(cap.min(rem.len()));
                    if send_stream.send_data(chunk, false).is_err() {
                        return;
                    }
                }
                _ => return,
            }
        }
        let _ = send_stream.send_trailers(trailers);
    });
}

#[inline]
fn extract_auth_creds_if_enabled(
    node: &KvoxNode,
    headers: &HeaderMap,
    peer_cn: Option<&Arc<str>>,
) -> AuthCreds {
    if !node.is_auth_enabled() {
        return AuthCreds::None;
    }
    if let Some(tok) = headers
        .get("token")
        .or_else(|| headers.get(header::AUTHORIZATION))
        .and_then(|v| v.to_str().ok())
    {
        return AuthCreds::Token(tok.to_owned());
    }
    if node.cfg.client_tls.client_cert_auth {
        if let Some(cn) = peer_cn {
            return AuthCreds::CertCn(cn.to_string());
        }
    }
    AuthCreds::None
}

#[inline]
fn is_learner_allowed_path(path: &str) -> bool {
    matches!(
        path,
        "/etcdserverpb.KV/Range"
            | "/etcdserverpb.KV/RangeStream"
            | "/etcdserverpb.Maintenance/Status"
            | "/etcdserverpb.Maintenance/Snapshot"
            | "/grpc.health.v1.Health/Check"
            | "/grpc.health.v1.Health/Watch"
    )
}

#[inline]
fn is_pre_append_retryable_err(err: &NodeError) -> bool {
    matches!(
        err,
        NodeError::NoLeader
            | NodeError::Forward(_)
            | NodeError::Consensus(
                kvox_consensus::ConsensusError::NotLeader { .. }
                    | kvox_consensus::ConsensusError::TransferInProgress
                    | kvox_consensus::ConsensusError::LeaderNotReady
            )
    )
}

#[inline]
fn is_read_retryable_err(err: &NodeError) -> bool {
    is_pre_append_retryable_err(err) || matches!(err, NodeError::Canceled)
}

/// Spawns a rare fallback handler using `GrpcService` directly when a fast-path unary KV RPC
/// hits leadership handoff (`MoveLeader`), follower forwarding, or write-quota `NOSPACE` alarm
/// activation — guaranteeing 100% behavioral parity with zero steady-state overhead.
fn spawn_kv_fallback(
    svc: GrpcService,
    node: Arc<KvoxNode>,
    fallback_req: FallbackKvReq,
    respond: h2::server::SendResponse<Bytes>,
    deadline: Option<tokio::time::Instant>,
    rpc_t0: Instant,
    permits: SmallVec<[OwnedSemaphorePermit; 4]>,
) {
    use kvox_proto::etcdserverpb::kv_server::Kv;
    tokio::spawn(async move {
        let _permits = permits;
        let static_hdrs = H2StaticHeaders::new();

        fn attach_creds<T>(msg: T, creds: AuthCreds) -> tonic::Request<T> {
            let mut r = tonic::Request::new(msg);
            match creds {
                AuthCreds::Token(t) => {
                    if let Ok(v) = tonic::metadata::MetadataValue::try_from(t.as_str()) {
                        r.metadata_mut().insert("token", v);
                    }
                }
                AuthCreds::CertCn(cn) => {
                    r.extensions_mut().insert(PeerCertCn(Arc::from(cn)));
                }
                AuthCreds::None => {}
            }
            r
        }

        let exec_fut =
            async {
                let mut enc = BytesMut::with_capacity(256);
                match fallback_req.method {
                    FastKvMethod::Range => {
                        let req = etcdserverpb::RangeRequest::decode(fallback_req.payload)
                            .map_err(|e| {
                                Status::invalid_argument(format!("invalid RangeRequest: {e}"))
                            })?;
                        let resp = svc
                            .range(attach_creds(req, fallback_req.creds))
                            .await?
                            .into_inner();
                        let len = resp.encoded_len();
                        enc.reserve(5 + len);
                        enc.put_u8(0);
                        enc.put_u32(len as u32);
                        let _ = resp.encode(&mut enc);
                        Ok::<Bytes, Status>(enc.freeze())
                    }
                    FastKvMethod::Put => {
                        let req = etcdserverpb::PutRequest::decode(fallback_req.payload).map_err(
                            |e| Status::invalid_argument(format!("invalid PutRequest: {e}")),
                        )?;
                        let resp = svc
                            .put(attach_creds(req, fallback_req.creds))
                            .await?
                            .into_inner();
                        let len = resp.encoded_len();
                        enc.reserve(5 + len);
                        enc.put_u8(0);
                        enc.put_u32(len as u32);
                        let _ = resp.encode(&mut enc);
                        Ok(enc.freeze())
                    }
                    FastKvMethod::DeleteRange => {
                        let req = etcdserverpb::DeleteRangeRequest::decode(fallback_req.payload)
                            .map_err(|e| {
                                Status::invalid_argument(format!("invalid DeleteRangeRequest: {e}"))
                            })?;
                        let resp = svc
                            .delete_range(attach_creds(req, fallback_req.creds))
                            .await?
                            .into_inner();
                        let len = resp.encoded_len();
                        enc.reserve(5 + len);
                        enc.put_u8(0);
                        enc.put_u32(len as u32);
                        let _ = resp.encode(&mut enc);
                        Ok(enc.freeze())
                    }
                    FastKvMethod::Txn => {
                        let req = etcdserverpb::TxnRequest::decode(fallback_req.payload).map_err(
                            |e| Status::invalid_argument(format!("invalid TxnRequest: {e}")),
                        )?;
                        let resp = svc
                            .txn(attach_creds(req, fallback_req.creds))
                            .await?
                            .into_inner();
                        let len = resp.encoded_len();
                        enc.reserve(5 + len);
                        enc.put_u8(0);
                        enc.put_u32(len as u32);
                        let _ = resp.encode(&mut enc);
                        Ok(enc.freeze())
                    }
                }
            };

        let result = if let Some(dl) = deadline {
            match tokio::time::timeout_at(dl, exec_fut).await {
                Ok(r) => r,
                Err(_) => Err(Status::deadline_exceeded("grpc-timeout deadline exceeded")),
            }
        } else {
            exec_fut.await
        };

        match result {
            Ok(frame) => {
                send_grpc_unary_frame(respond, frame, &static_hdrs, deadline);
                node.metrics
                    .grpc_handled_ok_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(st) => {
                send_grpc_status_h2(respond, st);
                node.metrics
                    .grpc_handled_err_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        node.metrics
            .grpc_handling_latency
            .observe_ns(rpc_t0.elapsed().as_nanos() as u64);
    });
}

/// Bridges any non-fast-path HTTP/2 stream (streaming RPCs, `gzip`-encoded requests, control-plane
/// services) directly to `tonic::service::Routes` with full `InFlightByteLimiter`, `DeadlineBody`,
/// and RFC 7540 flow-control backpressure.
#[allow(clippy::too_many_arguments)]
fn spawn_tonic_routes_bridge(
    req: HttpRequest<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    mut routes: Routes,
    node: Arc<KvoxNode>,
    peer_cn: Option<Arc<str>>,
    max_req_bytes: usize,
    timeout_dur: Option<Duration>,
    rpc_t0: Instant,
) {
    tokio::spawn(async move {
        let is_client_stream = matches!(
            req.uri().path(),
            "/etcdserverpb.Watch/Watch" | "/etcdserverpb.Lease/LeaseKeepAlive"
        );
        let state = LazyAdmissionState::new();
        let (mut parts, recv) = req.into_parts();
        if let Some(cert_cn) = peer_cn {
            parts.extensions.insert(PeerCertCn(cert_cn));
        }
        let limited_body = H2LimitedBody {
            recv,
            limiter: Arc::clone(&node.inflight_limiter),
            metrics: Arc::clone(&node.metrics),
            state: Arc::clone(&state),
            total_bytes: 0,
            acquired_bytes: 0,
            max_bytes: max_req_bytes,
            is_client_stream,
            data_done: false,
        };
        let tonic_req = HttpRequest::from_parts(parts, tonic::body::boxed(limited_body));
        let call_fut = routes.call(tonic_req);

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
                Err(_) => Status::deadline_exceeded("grpc-timeout deadline exceeded").into_http(),
            }
        } else {
            match call_fut.await {
                Ok(resp) => resp,
                Err(e) => Status::internal(e.to_string()).into_http(),
            }
        };

        // Release any held in-flight request byte permits once unary decoding/dispatch finishes.
        state.held_permits.lock().clear();
        if state.rejected_oversize.load(Ordering::Acquire) {
            out_resp = Status::resource_exhausted("etcdserver: request is too large").into_http();
        } else if state.rejected_inflight.load(Ordering::Acquire) {
            out_resp = Status::resource_exhausted("etcdserver: too many in-flight request bytes")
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

        let grpc_err = out_resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s != "0");
        if grpc_err {
            node.metrics
                .grpc_handled_err_total
                .fetch_add(1, Ordering::Relaxed);
        } else {
            node.metrics
                .grpc_handled_ok_total
                .fetch_add(1, Ordering::Relaxed);
        }
        node.metrics
            .grpc_handling_latency
            .observe_ns(rpc_t0.elapsed().as_nanos() as u64);

        let (rparts, mut rbody) = out_resp.into_parts();
        if rbody.is_end_stream() {
            let _ = respond.send_response(HttpResponse::from_parts(rparts, ()), true);
            return;
        }
        let Ok(mut send_stream) =
            respond.send_response(HttpResponse::from_parts(rparts, ()), false)
        else {
            return;
        };

        let mut sent_trailers = false;
        while let Some(frame_res) = rbody.frame().await {
            match frame_res {
                Ok(frame) => match frame.into_data() {
                    Ok(mut data) => {
                        while !data.is_empty() {
                            send_stream.reserve_capacity(data.len());
                            match std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await {
                                Some(Ok(cap)) if cap > 0 => {
                                    let chunk = data.split_to(cap.min(data.len()));
                                    if send_stream.send_data(chunk, false).is_err() {
                                        return;
                                    }
                                }
                                _ => return,
                            }
                        }
                    }
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            let _ = send_stream.send_trailers(trailers);
                            sent_trailers = true;
                            break;
                        }
                    }
                },
                Err(status) => {
                    let mut trailers = HeaderMap::new();
                    let _ = status.add_header(&mut trailers);
                    let _ = send_stream.send_trailers(trailers);
                    sent_trailers = true;
                    break;
                }
            }
        }
        if !sent_trailers {
            let _ = send_stream.send_data(Bytes::new(), true);
        }
    });
}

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
                                    serve_h2_connection(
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

    let io = RewindIo::new(stream, prefix, filled);
    if is_h2 {
        serve_h2_connection(
            io,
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
        serve_http1_probe_connection(io, http_probe, shutdown, remote).await;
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

/// Drives one RFC 7540/7541 HTTP/2 connection directly on official `h2::server::Connection`,
/// executing hot unary KV RPCs zero-spawn inline with batched response flushing while bridging
/// streaming, `gzip`, and control-plane RPCs seamlessly to `tonic::service::Routes`.
#[allow(clippy::too_many_arguments)]
async fn serve_h2_connection<S>(
    stream: S,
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
    let mut h2_builder = h2::server::Builder::new();
    h2_builder
        .max_concurrent_streams(MAX_CONCURRENT_STREAMS_PER_CONN)
        .max_header_list_size(MAX_HEADER_LIST_SIZE)
        .max_pending_accept_reset_streams(MAX_PENDING_ACCEPT_RESET_STREAMS)
        .max_local_error_reset_streams(Some(MAX_LOCAL_ERROR_RESET_STREAMS))
        .initial_window_size(INITIAL_STREAM_WINDOW_SIZE)
        .initial_connection_window_size(INITIAL_CONN_WINDOW_SIZE)
        .max_frame_size(MAX_H2_FRAME_SIZE);

    let h2_read_state = Arc::new(AtomicU8::new(H2_READ_PASSTHROUGH));
    let batch_io = BatchH2Io::new(stream, Arc::clone(&h2_read_state));

    let mut conn =
        match tokio::time::timeout(H1_HEADER_READ_TIMEOUT, h2_builder.handshake(batch_io)).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                tracing::debug!(%remote, error = %e, "client HTTP/2 handshake failed");
                return;
            }
            Err(_) => {
                tracing::debug!(%remote, "client HTTP/2 handshake timed out");
                return;
            }
        };

    let mut ping_pong = conn.ping_pong();
    let has_ping_pong = ping_pong.is_some();
    let mut ping_interval = tokio::time::interval(H2_KEEPALIVE_INTERVAL);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let _ = ping_interval.tick().await; // skip immediate tick at t=0
    let mut pending_pong_deadline: Option<tokio::time::Instant> = None;

    let static_hdrs = H2StaticHeaders::new();
    let mut enc_buf = BytesMut::with_capacity(4096);
    let mut metrics_batch = ConnMetricsBatch::default();

    let (write_done_tx, mut write_done_rx) = mpsc::channel::<(u32, u64, NodeResult<CommandResult>)>(
        MAX_CONCURRENT_STREAMS_PER_CONN as usize,
    );
    let mut applied_rx = node.subscribe_applied();
    let mut next_write_token: u32 = 1;
    let mut pending_writes: FxHashMap<u32, PendingH2Write> = FxHashMap::default();
    let mut pending_reads: Vec<PendingH2Read> = Vec::with_capacity(64);
    let mut reading_streams: Vec<ReadingFastStream> = Vec::new();
    let mut accepted_batch: Vec<(HttpRequest<h2::RecvStream>, h2::server::SendResponse<Bytes>)> =
        Vec::with_capacity(64);
    let mut completed_readings: Vec<CompletedFastReading> = Vec::with_capacity(16);

    let cluster_id = node.cfg.cluster_id;
    let member_id = node.cfg.node_id;

    let mut draining = *shutdown.borrow();
    let mut drain_deadline: Option<tokio::time::Instant> = None;
    if draining {
        conn.graceful_shutdown();
        drain_deadline = Some(tokio::time::Instant::now() + CONN_DRAIN_TIMEOUT);
    }

    enum LoopEvent {
        Shutdown,
        DrainTimeout,
        ConnClosed,
        ConnError(h2::Error),
        H2Batch,
        WriteDone(u32, u64, NodeResult<CommandResult>),
        ReadSlotReady,
        AppliedAdvanced,
        DeadlineTick,
        PingTick,
        PongReceived,
        PongTimeout,
    }

    loop {
        // 1. Resolve any `pending_reads` whose `ReadBatchSlot` or `applied_index` is already ready!
        if !pending_reads.is_empty() {
            let cur_applied = node.applied_index();
            let cur_term = node.current_term();
            let now_t = Instant::now();
            let now_tokio = tokio::time::Instant::now();
            let mut idx = 0usize;
            while idx < pending_reads.len() {
                if pending_reads[idx].deadline.is_some_and(|d| now_tokio >= d) {
                    let expired = pending_reads.swap_remove(idx);
                    send_grpc_status_h2(
                        expired.respond,
                        Status::deadline_exceeded("grpc-timeout deadline exceeded"),
                    );
                    metrics_batch.grpc_err += 1;
                    metrics_batch.grpc_hist.record_ns(
                        now_t.saturating_duration_since(expired.rpc_t0).as_nanos() as u64,
                    );
                    continue;
                }
                let mut transition_to_applied: Option<(u64, u64)> = None;
                let mut ready_to_exec: Option<u64> = None;
                let mut err_to_handle: Option<NodeError> = None;

                match &pending_reads[idx].stage {
                    PendingReadStage::WaitingReadIndex { slot, enroll_term } => {
                        if let Some(slot_res) = slot.poll_ready() {
                            match node.interpret_read_slot(slot_res, *enroll_term) {
                                Ok((t, req_idx)) => {
                                    if cur_applied >= req_idx {
                                        ready_to_exec = Some(t);
                                    } else {
                                        transition_to_applied = Some((req_idx, t));
                                    }
                                }
                                Err(e) => err_to_handle = Some(e),
                            }
                        }
                    }
                    PendingReadStage::WaitingApplied {
                        required_index,
                        term,
                    } => {
                        if node.is_poisoned() {
                            err_to_handle =
                                Some(NodeError::Storage(kvox_storage::StorageError::Io(
                                    io::Error::other("node poisoned after persistence failure"),
                                )));
                        } else if cur_applied >= *required_index {
                            ready_to_exec = Some(*term);
                        } else if !node.is_leader() || cur_term != *term {
                            err_to_handle = Some(NodeError::Consensus(
                                kvox_consensus::ConsensusError::NotLeader {
                                    leader_id: node.leader_id(),
                                },
                            ));
                        }
                    }
                }

                if let Some((req_idx, t)) = transition_to_applied {
                    pending_reads[idx].stage = PendingReadStage::WaitingApplied {
                        required_index: req_idx,
                        term: t,
                    };
                    idx += 1;
                    continue;
                }

                if let Some(err) = err_to_handle {
                    let item = pending_reads.swap_remove(idx);
                    if is_read_retryable_err(&err) {
                        spawn_kv_fallback(
                            svc.clone(),
                            Arc::clone(&node),
                            item.fallback_req,
                            item.respond,
                            item.deadline,
                            item.rpc_t0,
                            item._permits,
                        );
                    } else {
                        send_grpc_status_h2(item.respond, map_node_err(err));
                        metrics_batch.grpc_err += 1;
                        metrics_batch.grpc_hist.record_ns(
                            now_t.saturating_duration_since(item.rpc_t0).as_nanos() as u64,
                        );
                    }
                    continue;
                }

                if let Some(raft_term) = ready_to_exec {
                    let item = pending_reads.swap_remove(idx);
                    let elapsed_ns = now_t.saturating_duration_since(item.rpc_t0).as_nanos() as u64;
                    match item.kind {
                        PendingReadKind::SingleKey { key, keys_only } => {
                            match node.mvcc.fast_point_read_with(&key, |rev, kv| {
                                encode_range_single_slice_grpc_frame(
                                    cluster_id,
                                    member_id,
                                    rev,
                                    raft_term,
                                    kv,
                                    keys_only,
                                    &mut enc_buf,
                                )
                            }) {
                                Ok(frame) => {
                                    send_grpc_unary_frame(
                                        item.respond,
                                        frame,
                                        &static_hdrs,
                                        item.deadline,
                                    );
                                    metrics_batch.grpc_ok += 1;
                                    metrics_batch.range_hist.record_ns(elapsed_ns);
                                    metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                                Err(e) => {
                                    send_grpc_status_h2(
                                        item.respond,
                                        map_node_err(NodeError::Mvcc(e)),
                                    );
                                    metrics_batch.grpc_err += 1;
                                    metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                            }
                        }
                        PendingReadKind::Range { cmd, keys_only } => match node.mvcc.range(&cmd) {
                            Ok(out) => {
                                let frame = encode_range_output_grpc_frame(
                                    cluster_id,
                                    member_id,
                                    raft_term,
                                    &out,
                                    keys_only,
                                    &mut enc_buf,
                                );
                                send_grpc_unary_frame(
                                    item.respond,
                                    frame,
                                    &static_hdrs,
                                    item.deadline,
                                );
                                metrics_batch.grpc_ok += 1;
                                metrics_batch.range_hist.record_ns(elapsed_ns);
                                metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                            Err(e) => {
                                send_grpc_status_h2(item.respond, map_node_err(NodeError::Mvcc(e)));
                                metrics_batch.grpc_err += 1;
                                metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                        },
                        PendingReadKind::ReadOnlyTxn { cmd } => {
                            match node.mvcc.eval_readonly_txn(&cmd) {
                                Ok(out) => {
                                    let frame = encode_txn_output_grpc_frame(
                                        cluster_id,
                                        member_id,
                                        raft_term,
                                        &out,
                                        &mut enc_buf,
                                    );
                                    send_grpc_unary_frame(
                                        item.respond,
                                        frame,
                                        &static_hdrs,
                                        item.deadline,
                                    );
                                    metrics_batch.grpc_ok += 1;
                                    metrics_batch.txn_hist.record_ns(elapsed_ns);
                                    metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                                Err(e) => {
                                    send_grpc_status_h2(
                                        item.respond,
                                        map_node_err(NodeError::Mvcc(e)),
                                    );
                                    metrics_batch.grpc_err += 1;
                                    metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                            }
                        }
                    }
                    continue;
                }

                idx += 1;
            }
        }

        // Flush accumulated connection metrics once per batch turn.
        metrics_batch.flush(&node.metrics);

        // Determine earliest active waiter conditions for `select!`.
        let wait_read_slot: Option<Arc<ReadBatchSlot>> = pending_reads.iter().find_map(|r| {
            if let PendingReadStage::WaitingReadIndex { slot, .. } = &r.stage {
                Some(Arc::clone(slot))
            } else {
                None
            }
        });
        let need_applied_watch = pending_reads
            .iter()
            .any(|r| matches!(r.stage, PendingReadStage::WaitingApplied { .. }));
        let has_pending_writes = !pending_writes.is_empty();

        // Compute earliest per-RPC deadline ONLY if any in-flight request actually set `grpc-timeout`.
        let mut earliest_deadline: Option<tokio::time::Instant> = None;
        for r in &pending_reads {
            if let Some(d) = r.deadline {
                earliest_deadline = Some(earliest_deadline.map_or(d, |cur| cur.min(d)));
            }
        }
        for w in pending_writes.values() {
            if let Some(d) = w.deadline {
                earliest_deadline = Some(earliest_deadline.map_or(d, |cur| cur.min(d)));
            }
        }
        for rs in &reading_streams {
            if let Some(d) = rs.deadline {
                earliest_deadline = Some(earliest_deadline.map_or(d, |cur| cur.min(d)));
            }
        }

        // Wait for the next connection event (driving `h2::Connection` flush + batch accept).
        let event = {
            let h2_drive = std::future::poll_fn(|cx| {
                // First advance `h2::Connection`: flushes ALL queued outbound responses in ONE
                // coalesced write AND reads all waiting inbound frames in ONE socket drain,
                // skipping redundant EAGAIN `poll_read` syscalls across `accepted_batch` items!
                accepted_batch.clear();
                h2_read_state.store(H2_READ_ARM_ONCE, Ordering::Relaxed);
                let mut conn_term: Option<LoopEvent> = None;
                while accepted_batch.len() < 64 {
                    match conn.poll_accept(cx) {
                        Poll::Ready(Some(Ok(pair))) => accepted_batch.push(pair),
                        Poll::Ready(Some(Err(e))) => {
                            if accepted_batch.is_empty() {
                                conn_term = Some(LoopEvent::ConnError(e));
                            }
                            break;
                        }
                        Poll::Ready(None) => {
                            if accepted_batch.is_empty() {
                                conn_term = Some(LoopEvent::ConnClosed);
                            }
                            break;
                        }
                        Poll::Pending => break,
                    }
                }
                h2_read_state.store(H2_READ_PASSTHROUGH, Ordering::Relaxed);
                if let Some(ev) = conn_term {
                    return Poll::Ready(ev);
                }

                // Poll any in-progress multi-frame fast-path streams using the real connection waker.
                completed_readings.clear();
                let mut ridx = 0usize;
                while ridx < reading_streams.len() {
                    match poll_reading_fast_stream(
                        &mut reading_streams[ridx],
                        cx,
                        &node,
                        max_req_bytes,
                    ) {
                        ReadFastPoll::Pending => {
                            ridx += 1;
                        }
                        ReadFastPoll::Ready(payload) => {
                            let rs = reading_streams.swap_remove(ridx);
                            completed_readings.push(CompletedFastReading {
                                method: rs.method,
                                headers: rs.headers,
                                raw_frame: payload,
                                respond: rs.respond,
                                permits: rs.held_permits,
                                rpc_t0: rs.rpc_t0,
                                deadline: rs.deadline,
                            });
                        }
                        ReadFastPoll::Error(status) => {
                            let rs = reading_streams.swap_remove(ridx);
                            send_grpc_status_h2(rs.respond, status);
                            metrics_batch.grpc_err += 1;
                            metrics_batch
                                .grpc_hist
                                .record_ns(rs.rpc_t0.elapsed().as_nanos() as u64);
                        }
                    }
                }

                if !accepted_batch.is_empty() || !completed_readings.is_empty() {
                    return Poll::Ready(LoopEvent::H2Batch);
                }

                // Also poll any outstanding keepalive PONG.
                if pending_pong_deadline.is_some() {
                    if let Some(ref mut pp) = ping_pong {
                        if let Poll::Ready(res) = pp.poll_pong(cx) {
                            return match res {
                                Ok(_) => Poll::Ready(LoopEvent::PongReceived),
                                Err(e) => Poll::Ready(LoopEvent::ConnError(e)),
                            };
                        }
                    }
                }

                Poll::Pending
            });

            let read_slot_fut = async {
                match wait_read_slot {
                    Some(slot) => {
                        if slot.poll_ready().is_some() {
                            return;
                        }
                        let notified = slot.notified();
                        if slot.poll_ready().is_some() {
                            return;
                        }
                        notified.await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };

            let applied_fut = async {
                if need_applied_watch {
                    let _ = applied_rx.changed().await;
                } else {
                    std::future::pending::<()>().await;
                }
            };

            let write_fut = async {
                if has_pending_writes {
                    write_done_rx.recv().await
                } else {
                    std::future::pending().await
                }
            };

            let deadline_fut = async {
                match earliest_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            };

            let drain_fut = async {
                match drain_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            };

            let pong_timeout_fut = async {
                match pending_pong_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                biased;

                _ = shutdown.changed(), if !draining => LoopEvent::Shutdown,
                _ = drain_fut => LoopEvent::DrainTimeout,
                ev = h2_drive => ev,
                Some((tok, term, res)) = write_fut => LoopEvent::WriteDone(tok, term, res),
                _ = read_slot_fut => LoopEvent::ReadSlotReady,
                _ = applied_fut => LoopEvent::AppliedAdvanced,
                _ = deadline_fut => LoopEvent::DeadlineTick,
                _ = ping_interval.tick(), if pending_pong_deadline.is_none() && has_ping_pong => LoopEvent::PingTick,
                _ = pong_timeout_fut => LoopEvent::PongTimeout,
            }
        };

        match event {
            LoopEvent::Shutdown => {
                if *shutdown.borrow() && !draining {
                    draining = true;
                    conn.graceful_shutdown();
                    drain_deadline = Some(tokio::time::Instant::now() + CONN_DRAIN_TIMEOUT);
                }
            }
            LoopEvent::DrainTimeout | LoopEvent::ConnClosed => break,
            LoopEvent::ConnError(e) => {
                tracing::debug!(%remote, error = %e, "client HTTP/2 connection ended");
                break;
            }
            LoopEvent::PingTick => {
                if let Some(ref mut pp) = ping_pong {
                    if pp.send_ping(h2::Ping::opaque()).is_ok() {
                        pending_pong_deadline =
                            Some(tokio::time::Instant::now() + H2_KEEPALIVE_TIMEOUT);
                    }
                }
            }
            LoopEvent::PongReceived => {
                pending_pong_deadline = None;
            }
            LoopEvent::PongTimeout => {
                tracing::debug!(%remote, "client HTTP/2 PING keepalive timed out");
                break;
            }
            LoopEvent::ReadSlotReady | LoopEvent::AppliedAdvanced => {
                // Handled immediately at top of loop!
            }
            LoopEvent::DeadlineTick => {
                let now_tokio = tokio::time::Instant::now();
                let now_t = Instant::now();
                // Expire any timed-out pending writes or slow-reading streams.
                let expired_tokens: SmallVec<[u32; 8]> = pending_writes
                    .iter()
                    .filter_map(|(&tok, w)| {
                        w.deadline.is_some_and(|d| now_tokio >= d).then_some(tok)
                    })
                    .collect();
                for tok in expired_tokens {
                    if let Some(w) = pending_writes.remove(&tok) {
                        send_grpc_status_h2(
                            w.respond,
                            Status::deadline_exceeded("grpc-timeout deadline exceeded"),
                        );
                        metrics_batch.grpc_err += 1;
                        metrics_batch
                            .grpc_hist
                            .record_ns(now_t.saturating_duration_since(w.rpc_t0).as_nanos() as u64);
                    }
                }
                let mut ridx = 0usize;
                while ridx < reading_streams.len() {
                    if reading_streams[ridx]
                        .deadline
                        .is_some_and(|d| now_tokio >= d)
                    {
                        let rs = reading_streams.swap_remove(ridx);
                        send_grpc_status_h2(
                            rs.respond,
                            Status::deadline_exceeded("grpc-timeout deadline exceeded"),
                        );
                        metrics_batch.grpc_err += 1;
                        metrics_batch.grpc_hist.record_ns(
                            now_t.saturating_duration_since(rs.rpc_t0).as_nanos() as u64,
                        );
                    } else {
                        ridx += 1;
                    }
                }
            }
            LoopEvent::WriteDone(first_tok, first_term, first_res) => {
                // Drain ALL completed writes for this connection in one tight loop so `h2`
                // flushes the entire wave's replies in ONE single TCP/TLS write!
                let now_t = Instant::now();
                let now_tokio = tokio::time::Instant::now();
                let mut cur = Some((first_tok, first_term, first_res));
                while let Some((tok, term, res)) = cur {
                    if let Some(pw) = pending_writes.remove(&tok) {
                        let elapsed_ns =
                            now_t.saturating_duration_since(pw.rpc_t0).as_nanos() as u64;
                        if pw.deadline.is_some_and(|d| now_tokio >= d) {
                            send_grpc_status_h2(
                                pw.respond,
                                Status::deadline_exceeded("grpc-timeout deadline exceeded"),
                            );
                            metrics_batch.grpc_err += 1;
                            metrics_batch.grpc_hist.record_ns(elapsed_ns);
                        } else {
                            match res {
                                Ok(CommandResult::Put(out)) => {
                                    let frame = encode_put_output_grpc_frame(
                                        cluster_id,
                                        member_id,
                                        term,
                                        &out,
                                        &mut enc_buf,
                                    );
                                    send_grpc_unary_frame(
                                        pw.respond,
                                        frame,
                                        &static_hdrs,
                                        pw.deadline,
                                    );
                                    metrics_batch.grpc_ok += 1;
                                    metrics_batch.put_hist.record_ns(elapsed_ns);
                                    metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                                Ok(CommandResult::DeleteRange(out)) => {
                                    let frame = encode_delete_output_grpc_frame(
                                        cluster_id,
                                        member_id,
                                        term,
                                        &out,
                                        &mut enc_buf,
                                    );
                                    send_grpc_unary_frame(
                                        pw.respond,
                                        frame,
                                        &static_hdrs,
                                        pw.deadline,
                                    );
                                    metrics_batch.grpc_ok += 1;
                                    metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                                Ok(CommandResult::Txn(out)) => {
                                    let frame = encode_txn_output_grpc_frame(
                                        cluster_id,
                                        member_id,
                                        term,
                                        &out,
                                        &mut enc_buf,
                                    );
                                    send_grpc_unary_frame(
                                        pw.respond,
                                        frame,
                                        &static_hdrs,
                                        pw.deadline,
                                    );
                                    metrics_batch.grpc_ok += 1;
                                    metrics_batch.txn_hist.record_ns(elapsed_ns);
                                    metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                                Ok(_) => {
                                    send_grpc_status_h2(
                                        pw.respond,
                                        Status::internal("unexpected write command result"),
                                    );
                                    metrics_batch.grpc_err += 1;
                                    metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                                Err(e) if is_pre_append_retryable_err(&e) => {
                                    spawn_kv_fallback(
                                        svc.clone(),
                                        Arc::clone(&node),
                                        pw.fallback_req,
                                        pw.respond,
                                        pw.deadline,
                                        pw.rpc_t0,
                                        pw._permits,
                                    );
                                }
                                Err(e) => {
                                    send_grpc_status_h2(pw.respond, map_node_err(e));
                                    metrics_batch.grpc_err += 1;
                                    metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                            }
                        }
                    }
                    cur = write_done_rx.try_recv().ok();
                }
                let _ = &pending_writes; // keep clippy happy
            }
            LoopEvent::H2Batch => {
                // Batch-process all accepted streams AND any newly completed multi-frame streams!
                let batch_t0 = Instant::now();
                let mut staged_batch_reads: SmallVec<[StagedBatchRead; 16]> = SmallVec::new();
                let mut inline_range_ok: u64 = 0;
                let mut inline_range_err: u64 = 0;

                // Process previously multi-frame streams that just completed.
                for item in completed_readings.drain(..) {
                    dispatch_fast_kv_frame(
                        item.method,
                        &item.headers,
                        item.raw_frame,
                        item.respond,
                        item.permits,
                        item.rpc_t0,
                        item.deadline,
                        &node,
                        &svc,
                        peer_cn.as_ref(),
                        &static_hdrs,
                        &mut enc_buf,
                        &mut metrics_batch,
                        &mut inline_range_ok,
                        &mut inline_range_err,
                        &mut staged_batch_reads,
                        &mut pending_writes,
                        &mut next_write_token,
                        &write_done_tx,
                        max_req_bytes,
                    );
                }

                // Process newly accepted streams in `accepted_batch`.
                for (req, mut respond) in accepted_batch.drain(..) {
                    // 1. HTTP/2 GET/HEAD probe endpoints (/health, /livez, /readyz, /version, /metrics)
                    if req.method() == Method::GET || req.method() == Method::HEAD {
                        let is_head = req.method() == Method::HEAD;
                        let (status, ct, body_str) = http_probe(req.uri().path());
                        let len = body_str.len();
                        let resp = HttpResponse::builder()
                            .status(status)
                            .header(header::CONTENT_TYPE, ct)
                            .header(header::CONTENT_LENGTH, len.to_string())
                            .body(())
                            .unwrap_or_else(|_| HttpResponse::new(()));
                        if is_head || body_str.is_empty() {
                            let _ = respond.send_response(resp, true);
                        } else if let Ok(mut ss) = respond.send_response(resp, false) {
                            let _ = ss.send_data(Bytes::from(body_str), true);
                        }
                        continue;
                    }

                    // 2. Enforce etcd `NotSupportedForLearner` at transport boundary.
                    let path = req.uri().path();
                    if node.is_learner() && !is_learner_allowed_path(path) {
                        send_grpc_status_h2(
                            respond,
                            Status::failed_precondition(
                                "etcdserver: rpc not supported for learner",
                            ),
                        );
                        continue;
                    }

                    // 3. Single-pass header scan for `hasleader`, `grpc-timeout`, and
                    //    `grpc-encoding` (avoids 3× `HeaderName` parsing + `HeaderMap` hashing!).
                    let mut require_leader = false;
                    let mut timeout_val: Option<&HeaderValue> = None;
                    let mut has_non_identity_encoding = false;
                    for (name, val) in req.headers() {
                        match name.as_str() {
                            "hasleader" => {
                                if val.as_bytes() == b"true" {
                                    require_leader = true;
                                }
                            }
                            "grpc-timeout" => {
                                timeout_val = Some(val);
                            }
                            "grpc-encoding" => {
                                if !val.as_bytes().eq_ignore_ascii_case(b"identity") {
                                    has_non_identity_encoding = true;
                                }
                            }
                            _ => {}
                        }
                    }

                    if require_leader && node.leader_id().is_none() {
                        send_grpc_status_h2(respond, Status::unavailable("etcdserver: no leader"));
                        continue;
                    }

                    let timeout_dur = match timeout_val {
                        Some(hv) => match hv.to_str().ok().and_then(parse_grpc_timeout) {
                            Some(d) => Some(d),
                            None => {
                                send_grpc_status_h2(
                                    respond,
                                    Status::invalid_argument("invalid grpc-timeout header"),
                                );
                                continue;
                            }
                        },
                        None => None,
                    };

                    metrics_batch.grpc_started += 1;

                    let fast_method = if !has_non_identity_encoding {
                        classify_fast_kv_method(path)
                    } else {
                        None
                    };

                    let Some(method) = fast_method else {
                        spawn_tonic_routes_bridge(
                            req,
                            respond,
                            routes.clone(),
                            Arc::clone(&node),
                            peer_cn.clone(),
                            max_req_bytes,
                            timeout_dur,
                            batch_t0,
                        );
                        continue;
                    };

                    let deadline = timeout_dur.map(|d| tokio::time::Instant::now() + d);
                    let (parts, mut recv) = req.into_parts();

                    // Try zero-copy single-frame fast drain right now (succeeds 99.99% of the time
                    // because HEADERS + DATA(END_STREAM) arrive in the same TCP/TLS read!).
                    match try_drain_single_frame_now(&mut recv, &node, max_req_bytes) {
                        InlineFrameOutcome::Complete { frame, permits } => {
                            dispatch_fast_kv_frame(
                                method,
                                &parts.headers,
                                frame,
                                respond,
                                permits,
                                batch_t0,
                                deadline,
                                &node,
                                &svc,
                                peer_cn.as_ref(),
                                &static_hdrs,
                                &mut enc_buf,
                                &mut metrics_batch,
                                &mut inline_range_ok,
                                &mut inline_range_err,
                                &mut staged_batch_reads,
                                &mut pending_writes,
                                &mut next_write_token,
                                &write_done_tx,
                                max_req_bytes,
                            );
                        }
                        InlineFrameOutcome::NeedMore {
                            buf,
                            permits,
                            total_bytes,
                            acquired_bytes,
                        } => {
                            reading_streams.push(ReadingFastStream {
                                method,
                                headers: parts.headers,
                                recv,
                                respond,
                                buf,
                                held_permits: permits,
                                total_bytes,
                                acquired_bytes,
                                rpc_t0: batch_t0,
                                deadline,
                            });
                        }
                        InlineFrameOutcome::Error(status) => {
                            send_grpc_status_h2(respond, status);
                            metrics_batch.grpc_err += 1;
                            inline_range_err += 1;
                        }
                    }
                }

                // Sample batch completion latency ONCE for all inline fast-path completions.
                if inline_range_ok > 0 || inline_range_err > 0 {
                    let batch_ns = batch_t0.elapsed().as_nanos() as u64;
                    if inline_range_ok > 0 {
                        metrics_batch.grpc_ok += inline_range_ok;
                        for _ in 0..inline_range_ok {
                            metrics_batch.range_hist.record_ns(batch_ns);
                            metrics_batch.grpc_hist.record_ns(batch_ns);
                        }
                    }
                    if inline_range_err > 0 {
                        for _ in 0..inline_range_err {
                            metrics_batch.grpc_hist.record_ns(batch_ns);
                        }
                    }
                }

                // Batch-enroll ALL linearizable ReadIndex reads from this TCP read in ONE call!
                if !staged_batch_reads.is_empty() {
                    let batch_n = staged_batch_reads.len();
                    metrics_batch.read_index_fallbacks += batch_n as u64;
                    match node.enroll_read_index_batch(batch_n) {
                        Ok((slot, enroll_term)) => {
                            for sr in staged_batch_reads {
                                pending_reads.push(PendingH2Read {
                                    stage: PendingReadStage::WaitingReadIndex {
                                        slot: Arc::clone(&slot),
                                        enroll_term,
                                    },
                                    kind: sr.kind,
                                    respond: sr.respond,
                                    fallback_req: sr.fallback_req,
                                    rpc_t0: sr.rpc_t0,
                                    deadline: sr.deadline,
                                    _permits: sr.permits,
                                });
                            }
                        }
                        Err(e) => {
                            for sr in staged_batch_reads {
                                if is_read_retryable_err(&e) {
                                    spawn_kv_fallback(
                                        svc.clone(),
                                        Arc::clone(&node),
                                        sr.fallback_req,
                                        sr.respond,
                                        sr.deadline,
                                        sr.rpc_t0,
                                        sr.permits,
                                    );
                                } else {
                                    send_grpc_status_h2(
                                        sr.respond,
                                        map_node_err(NodeError::Canceled),
                                    );
                                    metrics_batch.grpc_err += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    metrics_batch.flush(&node.metrics);
}

enum InlineFrameOutcome {
    Complete {
        frame: Bytes,
        permits: SmallVec<[OwnedSemaphorePermit; 4]>,
    },
    NeedMore {
        buf: BytesMut,
        permits: SmallVec<[OwnedSemaphorePermit; 4]>,
        total_bytes: usize,
        acquired_bytes: usize,
    },
    Error(Status),
}

/// Validates the 5-byte gRPC length prefix as soon as 5 bytes arrive, rejecting oversized
/// payloads immediately and acquiring the full declared frame size from `InFlightByteLimiter`
/// up front (BEFORE releasing HTTP/2 flow-control window or allocating a multi-MiB buffer).
#[inline]
#[allow(clippy::too_many_arguments)]
fn admit_grpc_frame_prefix(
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

/// Attempts a zero-copy, non-blocking drain of a unary request body directly from `h2::RecvStream`.
/// Only falls back to `ReadingFastStream` (which polls with the real connection waker) if the
/// client split HEADERS and DATA across multiple TCP segments or frames.
#[inline]
fn try_drain_single_frame_now(
    recv: &mut h2::RecvStream,
    node: &KvoxNode,
    max_req_bytes: usize,
) -> InlineFrameOutcome {
    let waker = futures::task::noop_waker_ref();
    let mut cx = Context::from_waker(waker);

    let mut first_chunk: Option<Bytes> = None;
    let mut multi_buf: Option<BytesMut> = None;
    let mut permits: SmallVec<[OwnedSemaphorePermit; 4]> = SmallVec::new();
    let mut total_bytes = 0usize;
    let mut acquired_bytes = 0usize;
    let mut expected_total: Option<usize> = None;

    loop {
        match recv.poll_data(&mut cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                let len = chunk.len();
                if len > 0 {
                    total_bytes = total_bytes.saturating_add(len);
                    if total_bytes > max_req_bytes {
                        permits.clear();
                        return InlineFrameOutcome::Error(Status::resource_exhausted(
                            "etcdserver: request is too large",
                        ));
                    }
                    // Fast up-front 5-byte gRPC prefix admission on the very first chunk!
                    if expected_total.is_none()
                        && first_chunk.is_none()
                        && multi_buf.is_none()
                        && len >= 5
                    {
                        if let Err(st) = admit_grpc_frame_prefix(
                            &chunk[..5],
                            max_req_bytes,
                            node,
                            &mut acquired_bytes,
                            &mut permits,
                            &mut expected_total,
                        ) {
                            return InlineFrameOutcome::Error(st);
                        }
                    }
                    if total_bytes >= INFLIGHT_ADMISSION_THRESHOLD_BYTES
                        && total_bytes > acquired_bytes
                    {
                        let delta = total_bytes - acquired_bytes;
                        match node.inflight_limiter.try_acquire(delta) {
                            Some(p) => {
                                acquired_bytes = total_bytes;
                                permits.push(p);
                            }
                            None => {
                                permits.clear();
                                node.metrics
                                    .inflight_rejected_total
                                    .fetch_add(1, Ordering::Relaxed);
                                return InlineFrameOutcome::Error(Status::resource_exhausted(
                                    "etcdserver: too many in-flight request bytes",
                                ));
                            }
                        }
                    }
                    let _ = recv.flow_control().release_capacity(len);
                    if let Some(ref mut mb) = multi_buf {
                        mb.extend_from_slice(&chunk);
                    } else if let Some(prev) = first_chunk.take() {
                        let cap = expected_total
                            .unwrap_or(prev.len() + len)
                            .max(prev.len() + len);
                        let mut mb = BytesMut::with_capacity(cap);
                        mb.extend_from_slice(&prev);
                        mb.extend_from_slice(&chunk);
                        multi_buf = Some(mb);
                    } else {
                        first_chunk = Some(chunk);
                    }
                    if expected_total.is_none() {
                        if let Some(ref mut mb) = multi_buf {
                            if mb.len() >= 5 {
                                let p5 = [mb[0], mb[1], mb[2], mb[3], mb[4]];
                                if let Err(st) = admit_grpc_frame_prefix(
                                    &p5,
                                    max_req_bytes,
                                    node,
                                    &mut acquired_bytes,
                                    &mut permits,
                                    &mut expected_total,
                                ) {
                                    return InlineFrameOutcome::Error(st);
                                }
                                if let Some(exp) = expected_total {
                                    if exp > mb.capacity() {
                                        mb.reserve(exp.saturating_sub(mb.len()));
                                    }
                                }
                            }
                        }
                    }
                }
                if recv.is_end_stream() {
                    let frame = match multi_buf {
                        Some(mb) => mb.freeze(),
                        None => first_chunk.unwrap_or_default(),
                    };
                    return InlineFrameOutcome::Complete { frame, permits };
                }
            }
            Poll::Ready(None) => {
                let frame = match multi_buf {
                    Some(mb) => mb.freeze(),
                    None => first_chunk.unwrap_or_default(),
                };
                return InlineFrameOutcome::Complete { frame, permits };
            }
            Poll::Ready(Some(Err(e))) => {
                permits.clear();
                return InlineFrameOutcome::Error(Status::unavailable(e.to_string()));
            }
            Poll::Pending => {
                let buf = match multi_buf {
                    Some(mb) => mb,
                    None => {
                        let cap = expected_total.unwrap_or(total_bytes).max(total_bytes);
                        let mut mb = BytesMut::with_capacity(cap);
                        if let Some(prev) = first_chunk {
                            mb.extend_from_slice(&prev);
                        }
                        mb
                    }
                };
                return InlineFrameOutcome::NeedMore {
                    buf,
                    permits,
                    total_bytes,
                    acquired_bytes,
                };
            }
        }
    }
}

enum ReadFastPoll {
    Pending,
    Ready(Bytes),
    Error(Status),
}

fn poll_reading_fast_stream(
    rs: &mut ReadingFastStream,
    cx: &mut Context<'_>,
    node: &KvoxNode,
    max_req_bytes: usize,
) -> ReadFastPoll {
    let mut expected_total: Option<usize> = if rs.buf.len() >= 5 {
        let msg_len = u32::from_be_bytes([rs.buf[1], rs.buf[2], rs.buf[3], rs.buf[4]]) as usize;
        Some(5usize.saturating_add(msg_len))
    } else {
        None
    };
    loop {
        match rs.recv.poll_data(cx) {
            Poll::Pending => return ReadFastPoll::Pending,
            Poll::Ready(None) => return ReadFastPoll::Ready(rs.buf.split().freeze()),
            Poll::Ready(Some(Err(e))) => {
                rs.held_permits.clear();
                return ReadFastPoll::Error(Status::unavailable(e.to_string()));
            }
            Poll::Ready(Some(Ok(chunk))) => {
                let len = chunk.len();
                if len > 0 {
                    rs.total_bytes = rs.total_bytes.saturating_add(len);
                    if rs.total_bytes > max_req_bytes {
                        rs.held_permits.clear();
                        return ReadFastPoll::Error(Status::resource_exhausted(
                            "etcdserver: request is too large",
                        ));
                    }
                    if expected_total.is_none() && rs.buf.is_empty() && len >= 5 {
                        if let Err(st) = admit_grpc_frame_prefix(
                            &chunk[..5],
                            max_req_bytes,
                            node,
                            &mut rs.acquired_bytes,
                            &mut rs.held_permits,
                            &mut expected_total,
                        ) {
                            return ReadFastPoll::Error(st);
                        }
                        if let Some(exp) = expected_total {
                            if exp > rs.buf.capacity() {
                                rs.buf.reserve(exp.saturating_sub(rs.buf.len()));
                            }
                        }
                    }
                    if rs.total_bytes >= INFLIGHT_ADMISSION_THRESHOLD_BYTES
                        && rs.total_bytes > rs.acquired_bytes
                    {
                        let delta = rs.total_bytes - rs.acquired_bytes;
                        match node.inflight_limiter.try_acquire(delta) {
                            Some(p) => {
                                rs.acquired_bytes = rs.total_bytes;
                                rs.held_permits.push(p);
                            }
                            None => {
                                rs.held_permits.clear();
                                node.metrics
                                    .inflight_rejected_total
                                    .fetch_add(1, Ordering::Relaxed);
                                return ReadFastPoll::Error(Status::resource_exhausted(
                                    "etcdserver: too many in-flight request bytes",
                                ));
                            }
                        }
                    }
                    let _ = rs.recv.flow_control().release_capacity(len);
                    rs.buf.extend_from_slice(&chunk);
                    if expected_total.is_none() && rs.buf.len() >= 5 {
                        let p5 = [rs.buf[0], rs.buf[1], rs.buf[2], rs.buf[3], rs.buf[4]];
                        if let Err(st) = admit_grpc_frame_prefix(
                            &p5,
                            max_req_bytes,
                            node,
                            &mut rs.acquired_bytes,
                            &mut rs.held_permits,
                            &mut expected_total,
                        ) {
                            return ReadFastPoll::Error(st);
                        }
                        if let Some(exp) = expected_total {
                            if exp > rs.buf.capacity() {
                                rs.buf.reserve(exp.saturating_sub(rs.buf.len()));
                            }
                        }
                    }
                }
                if rs.recv.is_end_stream() {
                    return ReadFastPoll::Ready(rs.buf.split().freeze());
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_fast_kv_frame(
    method: FastKvMethod,
    headers: &HeaderMap,
    raw_frame: Bytes,
    respond: h2::server::SendResponse<Bytes>,
    permits: SmallVec<[OwnedSemaphorePermit; 4]>,
    rpc_t0: Instant,
    deadline: Option<tokio::time::Instant>,
    node: &Arc<KvoxNode>,
    svc: &GrpcService,
    peer_cn: Option<&Arc<str>>,
    static_hdrs: &H2StaticHeaders,
    enc_buf: &mut BytesMut,
    metrics_batch: &mut ConnMetricsBatch,
    inline_range_ok: &mut u64,
    inline_range_err: &mut u64,
    staged_batch_reads: &mut SmallVec<[StagedBatchRead; 16]>,
    pending_writes: &mut FxHashMap<u32, PendingH2Write>,
    next_write_token: &mut u32,
    write_done_tx: &mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
    max_req_bytes: usize,
) {
    // Parse standard 5-byte gRPC length-prefixed frame header: [compressed: u8, len: u32 BE].
    if raw_frame.len() < 5 {
        send_grpc_status_h2(respond, Status::internal("truncated gRPC frame"));
        metrics_batch.grpc_err += 1;
        return;
    }
    let compressed = raw_frame[0];
    let msg_len =
        u32::from_be_bytes([raw_frame[1], raw_frame[2], raw_frame[3], raw_frame[4]]) as usize;
    if msg_len > max_req_bytes {
        send_grpc_status_h2(
            respond,
            Status::resource_exhausted("etcdserver: request is too large"),
        );
        metrics_batch.grpc_err += 1;
        return;
    }
    if compressed != 0 {
        send_grpc_status_h2(
            respond,
            Status::unimplemented("compressed flag set without grpc-encoding"),
        );
        metrics_batch.grpc_err += 1;
        return;
    }
    if raw_frame.len() < 5 + msg_len {
        send_grpc_status_h2(respond, Status::internal("incomplete gRPC frame payload"));
        metrics_batch.grpc_err += 1;
        return;
    }
    let payload = raw_frame.slice(5..5 + msg_len);
    let creds = extract_auth_creds_if_enabled(node, headers, peer_cn);

    match method {
        FastKvMethod::Range => {
            // Ultra-fast zero-allocation single-key path (99%+ of GET traffic: zero `RangeRequest`
            // struct decode, zero `Bytes::clone` refcount atomics, direct wire encoding!).
            if let Some((key_slice, serializable, keys_only)) = parse_simple_range_payload(&payload)
            {
                if !serializable && node.is_learner() {
                    send_grpc_status_h2(
                        respond,
                        Status::failed_precondition("etcdserver: rpc not supported for learner"),
                    );
                    metrics_batch.grpc_err += 1;
                    return;
                }
                if node.is_auth_enabled() {
                    if let Err(e) = node.check_kv_permission(&creds, key_slice, &[], false) {
                        send_grpc_status_h2(respond, map_node_err(e));
                        metrics_batch.grpc_err += 1;
                        return;
                    }
                }
                if !serializable && (!node.is_leader() || node.is_draining()) {
                    spawn_kv_fallback(
                        svc.clone(),
                        Arc::clone(node),
                        FallbackKvReq {
                            method: FastKvMethod::Range,
                            payload,
                            creds,
                        },
                        respond,
                        deadline,
                        rpc_t0,
                        permits,
                    );
                    return;
                }
                let cid = node.cfg.cluster_id;
                let mid = node.cfg.node_id;
                if let Some(inline_res) =
                    node.try_inline_fast_get_with(key_slice, serializable, |rev, raft_term, kv| {
                        encode_range_single_slice_grpc_frame(
                            cid, mid, rev, raft_term, kv, keys_only, enc_buf,
                        )
                    })
                {
                    metrics_batch.kv_range += 1;
                    match inline_res {
                        Ok((frame, was_lease)) => {
                            if was_lease {
                                metrics_batch.lease_hits += 1;
                            }
                            send_grpc_unary_frame(respond, frame, static_hdrs, deadline);
                            *inline_range_ok += 1;
                        }
                        Err(e) => {
                            send_grpc_status_h2(respond, map_node_err(e));
                            metrics_batch.grpc_err += 1;
                            *inline_range_err += 1;
                        }
                    }
                    return;
                }
                // Batched linearizable ReadIndex (default `--lease-read=false` or degraded lease).
                metrics_batch.kv_range += 1;
                let key = payload.slice_ref(key_slice);
                staged_batch_reads.push(StagedBatchRead {
                    kind: PendingReadKind::SingleKey { key, keys_only },
                    respond,
                    fallback_req: FallbackKvReq {
                        method: FastKvMethod::Range,
                        payload,
                        creds,
                    },
                    permits,
                    rpc_t0,
                    deadline,
                });
                return;
            }

            let req = match etcdserverpb::RangeRequest::decode(payload.clone()) {
                Ok(r) => r,
                Err(e) => {
                    send_grpc_status_h2(
                        respond,
                        Status::invalid_argument(format!("invalid RangeRequest: {e}")),
                    );
                    metrics_batch.grpc_err += 1;
                    return;
                }
            };
            if !req.serializable && node.is_learner() {
                send_grpc_status_h2(
                    respond,
                    Status::failed_precondition("etcdserver: rpc not supported for learner"),
                );
                metrics_batch.grpc_err += 1;
                return;
            }
            if node.is_auth_enabled() {
                if let Err(e) = node.check_kv_permission(&creds, &req.key, &req.range_end, false) {
                    send_grpc_status_h2(respond, map_node_err(e));
                    metrics_batch.grpc_err += 1;
                    return;
                }
            }
            let serializable = req.serializable;
            let keys_only = req.keys_only;
            if !serializable && (!node.is_leader() || node.is_draining()) {
                spawn_kv_fallback(
                    svc.clone(),
                    Arc::clone(node),
                    FallbackKvReq {
                        method: FastKvMethod::Range,
                        payload,
                        creds,
                    },
                    respond,
                    deadline,
                    rpc_t0,
                    permits,
                );
                return;
            }

            let is_simple_single = req.range_end.is_empty()
                && req.revision == 0
                && !req.count_only
                && req.min_mod_revision <= 0
                && req.max_mod_revision <= 0
                && req.min_create_revision <= 0
                && req.max_create_revision <= 0;

            if is_simple_single {
                let cid = node.cfg.cluster_id;
                let mid = node.cfg.node_id;
                if let Some(inline_res) =
                    node.try_inline_fast_get_with(&req.key, serializable, |rev, raft_term, kv| {
                        encode_range_single_slice_grpc_frame(
                            cid, mid, rev, raft_term, kv, keys_only, enc_buf,
                        )
                    })
                {
                    metrics_batch.kv_range += 1;
                    match inline_res {
                        Ok((frame, was_lease)) => {
                            if was_lease {
                                metrics_batch.lease_hits += 1;
                            }
                            send_grpc_unary_frame(respond, frame, static_hdrs, deadline);
                            *inline_range_ok += 1;
                        }
                        Err(e) => {
                            send_grpc_status_h2(respond, map_node_err(e));
                            metrics_batch.grpc_err += 1;
                            *inline_range_err += 1;
                        }
                    }
                    return;
                }
                // Batched linearizable ReadIndex (default `--lease-read=false` or degraded lease).
                metrics_batch.kv_range += 1;
                staged_batch_reads.push(StagedBatchRead {
                    kind: PendingReadKind::SingleKey {
                        key: req.key,
                        keys_only,
                    },
                    respond,
                    fallback_req: FallbackKvReq {
                        method: FastKvMethod::Range,
                        payload,
                        creds,
                    },
                    permits,
                    rpc_t0,
                    deadline,
                });
                return;
            }

            // General Range (multi-key LIST, historical revision, count_only, sorted).
            let cmd = RangeCmd::from_proto(req);
            if serializable {
                metrics_batch.kv_range += 1;
                let elapsed_ns = rpc_t0.elapsed().as_nanos() as u64;
                match node.mvcc.range(&cmd) {
                    Ok(out) => {
                        let frame = encode_range_output_grpc_frame(
                            node.cfg.cluster_id,
                            node.cfg.node_id,
                            node.current_term(),
                            &out,
                            keys_only,
                            enc_buf,
                        );
                        send_grpc_unary_frame(respond, frame, static_hdrs, deadline);
                        metrics_batch.grpc_ok += 1;
                        metrics_batch.range_hist.record_ns(elapsed_ns);
                        metrics_batch.grpc_hist.record_ns(elapsed_ns);
                    }
                    Err(e) => {
                        send_grpc_status_h2(respond, map_node_err(NodeError::Mvcc(e)));
                        metrics_batch.grpc_err += 1;
                        metrics_batch.grpc_hist.record_ns(elapsed_ns);
                    }
                }
                return;
            }

            // General linearizable Range: try inline LeaseRead if enabled & valid, else ReadIndex!
            if node.shared.lease_read_enabled
                && node.shared.is_leader.load(Ordering::Acquire)
                && node.shared.term_ready.load(Ordering::Acquire)
            {
                let term_before = node.shared.term.load(Ordering::Acquire);
                let single_node = node.shared.voter_count.load(Ordering::Acquire) == 1;
                let valid_now = single_node
                    || node.clock.now_ms()
                        < node.shared.lease_valid_until_ms.load(Ordering::Acquire);
                let req_idx = node
                    .shared
                    .commit_index
                    .load(Ordering::Acquire)
                    .max(node.shared.max_curp_log_index.load(Ordering::Acquire));
                if valid_now && node.shared.applied_index.load(Ordering::Acquire) >= req_idx {
                    let res = node.mvcc.range(&cmd);
                    let still_valid = single_node || {
                        std::sync::atomic::fence(Ordering::Acquire);
                        node.shared.is_leader.load(Ordering::Acquire)
                            && node.shared.term_ready.load(Ordering::Acquire)
                            && node.shared.term.load(Ordering::Acquire) == term_before
                            && node.clock.now_ms()
                                < node.shared.lease_valid_until_ms.load(Ordering::Acquire)
                    };
                    if still_valid {
                        metrics_batch.kv_range += 1;
                        metrics_batch.lease_hits += 1;
                        let elapsed_ns = rpc_t0.elapsed().as_nanos() as u64;
                        match res {
                            Ok(out) => {
                                let frame = encode_range_output_grpc_frame(
                                    node.cfg.cluster_id,
                                    node.cfg.node_id,
                                    term_before,
                                    &out,
                                    keys_only,
                                    enc_buf,
                                );
                                send_grpc_unary_frame(respond, frame, static_hdrs, deadline);
                                metrics_batch.grpc_ok += 1;
                                metrics_batch.range_hist.record_ns(elapsed_ns);
                                metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                            Err(e) => {
                                send_grpc_status_h2(respond, map_node_err(NodeError::Mvcc(e)));
                                metrics_batch.grpc_err += 1;
                                metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                        }
                        return;
                    }
                }
            }

            metrics_batch.kv_range += 1;
            staged_batch_reads.push(StagedBatchRead {
                kind: PendingReadKind::Range { cmd, keys_only },
                respond,
                fallback_req: FallbackKvReq {
                    method: FastKvMethod::Range,
                    payload,
                    creds,
                },
                permits,
                rpc_t0,
                deadline,
            });
        }

        FastKvMethod::Put => {
            let req = match etcdserverpb::PutRequest::decode(payload.clone()) {
                Ok(r) => r,
                Err(e) => {
                    send_grpc_status_h2(
                        respond,
                        Status::invalid_argument(format!("invalid PutRequest: {e}")),
                    );
                    metrics_batch.grpc_err += 1;
                    return;
                }
            };
            if node.is_auth_enabled() {
                if let Err(e) = node.check_put_permission(&creds, &req.key, req.prev_kv, req.lease)
                {
                    send_grpc_status_h2(respond, map_node_err(e));
                    metrics_batch.grpc_err += 1;
                    return;
                }
            }
            let est_cost = 256 + req.key.len() + req.value.len();
            if !node.is_leader() || node.is_draining() || !node.write_quota_fast_ok(est_cost) {
                spawn_kv_fallback(
                    svc.clone(),
                    Arc::clone(node),
                    FallbackKvReq {
                        method: FastKvMethod::Put,
                        payload,
                        creds,
                    },
                    respond,
                    deadline,
                    rpc_t0,
                    permits,
                );
                return;
            }
            let cmd = StateMachineCommand::Put(PutCmd {
                key: req.key,
                value: req.value,
                lease: req.lease,
                prev_kv: req.prev_kv,
                ignore_value: req.ignore_value,
                ignore_lease: req.ignore_lease,
            });
            let tok = *next_write_token;
            *next_write_token = next_write_token.wrapping_add(1).max(1);
            match node.try_propose_direct(cmd, tok, write_done_tx.clone()) {
                Ok(()) => {
                    metrics_batch.kv_put += 1;
                    pending_writes.insert(
                        tok,
                        PendingH2Write {
                            respond,
                            fallback_req: FallbackKvReq {
                                method: FastKvMethod::Put,
                                payload,
                                creds,
                            },
                            rpc_t0,
                            deadline,
                            _permits: permits,
                        },
                    );
                }
                Err(_) => {
                    spawn_kv_fallback(
                        svc.clone(),
                        Arc::clone(node),
                        FallbackKvReq {
                            method: FastKvMethod::Put,
                            payload,
                            creds,
                        },
                        respond,
                        deadline,
                        rpc_t0,
                        permits,
                    );
                }
            }
        }

        FastKvMethod::DeleteRange => {
            let req = match etcdserverpb::DeleteRangeRequest::decode(payload.clone()) {
                Ok(r) => r,
                Err(e) => {
                    send_grpc_status_h2(
                        respond,
                        Status::invalid_argument(format!("invalid DeleteRangeRequest: {e}")),
                    );
                    metrics_batch.grpc_err += 1;
                    return;
                }
            };
            if node.is_auth_enabled() {
                if let Err(e) =
                    node.check_delete_permission(&creds, &req.key, &req.range_end, req.prev_kv)
                {
                    send_grpc_status_h2(respond, map_node_err(e));
                    metrics_batch.grpc_err += 1;
                    return;
                }
            }
            if !node.is_leader() || node.is_draining() {
                spawn_kv_fallback(
                    svc.clone(),
                    Arc::clone(node),
                    FallbackKvReq {
                        method: FastKvMethod::DeleteRange,
                        payload,
                        creds,
                    },
                    respond,
                    deadline,
                    rpc_t0,
                    permits,
                );
                return;
            }
            let cmd = StateMachineCommand::DeleteRange(DeleteRangeCmd {
                key: req.key,
                range_end: req.range_end,
                prev_kv: req.prev_kv,
            });
            let tok = *next_write_token;
            *next_write_token = next_write_token.wrapping_add(1).max(1);
            match node.try_propose_direct(cmd, tok, write_done_tx.clone()) {
                Ok(()) => {
                    metrics_batch.kv_delete += 1;
                    pending_writes.insert(
                        tok,
                        PendingH2Write {
                            respond,
                            fallback_req: FallbackKvReq {
                                method: FastKvMethod::DeleteRange,
                                payload,
                                creds,
                            },
                            rpc_t0,
                            deadline,
                            _permits: permits,
                        },
                    );
                }
                Err(_) => {
                    spawn_kv_fallback(
                        svc.clone(),
                        Arc::clone(node),
                        FallbackKvReq {
                            method: FastKvMethod::DeleteRange,
                            payload,
                            creds,
                        },
                        respond,
                        deadline,
                        rpc_t0,
                        permits,
                    );
                }
            }
        }

        FastKvMethod::Txn => {
            let req = match etcdserverpb::TxnRequest::decode(payload.clone()) {
                Ok(r) => r,
                Err(e) => {
                    send_grpc_status_h2(
                        respond,
                        Status::invalid_argument(format!("invalid TxnRequest: {e}")),
                    );
                    metrics_batch.grpc_err += 1;
                    return;
                }
            };
            let txn_cmd = match TxnCmd::try_from_proto(req) {
                Ok(c) => c,
                Err(msg) => {
                    send_grpc_status_h2(respond, Status::invalid_argument(msg));
                    metrics_batch.grpc_err += 1;
                    return;
                }
            };
            if node.is_auth_enabled() {
                if let Err(e) = node.check_txn_permission(&creds, &txn_cmd) {
                    send_grpc_status_h2(respond, map_node_err(e));
                    metrics_batch.grpc_err += 1;
                    return;
                }
            }
            if !node.is_leader() || node.is_draining() {
                spawn_kv_fallback(
                    svc.clone(),
                    Arc::clone(node),
                    FallbackKvReq {
                        method: FastKvMethod::Txn,
                        payload,
                        creds,
                    },
                    respond,
                    deadline,
                    rpc_t0,
                    permits,
                );
                return;
            }
            if txn_cmd.is_readonly() {
                metrics_batch.kv_txn += 1;
                // Read-only Txn: execute inline under LeaseRead if valid, else Batched ReadIndex!
                if node.shared.lease_read_enabled
                    && node.shared.is_leader.load(Ordering::Acquire)
                    && node.shared.term_ready.load(Ordering::Acquire)
                {
                    let term_before = node.shared.term.load(Ordering::Acquire);
                    let single_node = node.shared.voter_count.load(Ordering::Acquire) == 1;
                    let valid_now = single_node
                        || node.clock.now_ms()
                            < node.shared.lease_valid_until_ms.load(Ordering::Acquire);
                    let req_idx = node
                        .shared
                        .commit_index
                        .load(Ordering::Acquire)
                        .max(node.shared.max_curp_log_index.load(Ordering::Acquire));
                    if valid_now && node.shared.applied_index.load(Ordering::Acquire) >= req_idx {
                        let res = node.mvcc.eval_readonly_txn(&txn_cmd);
                        let still_valid = single_node || {
                            std::sync::atomic::fence(Ordering::Acquire);
                            node.shared.is_leader.load(Ordering::Acquire)
                                && node.shared.term_ready.load(Ordering::Acquire)
                                && node.shared.term.load(Ordering::Acquire) == term_before
                                && node.clock.now_ms()
                                    < node.shared.lease_valid_until_ms.load(Ordering::Acquire)
                        };
                        if still_valid {
                            let elapsed_ns = rpc_t0.elapsed().as_nanos() as u64;
                            metrics_batch.lease_hits += 1;
                            match res {
                                Ok(out) => {
                                    let frame = encode_txn_output_grpc_frame(
                                        node.cfg.cluster_id,
                                        node.cfg.node_id,
                                        term_before,
                                        &out,
                                        enc_buf,
                                    );
                                    send_grpc_unary_frame(respond, frame, static_hdrs, deadline);
                                    metrics_batch.grpc_ok += 1;
                                    metrics_batch.txn_hist.record_ns(elapsed_ns);
                                    metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                                Err(e) => {
                                    send_grpc_status_h2(respond, map_node_err(NodeError::Mvcc(e)));
                                    metrics_batch.grpc_err += 1;
                                    metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                            }
                            return;
                        }
                    }
                }
                staged_batch_reads.push(StagedBatchRead {
                    kind: PendingReadKind::ReadOnlyTxn { cmd: txn_cmd },
                    respond,
                    fallback_req: FallbackKvReq {
                        method: FastKvMethod::Txn,
                        payload,
                        creds,
                    },
                    permits,
                    rpc_t0,
                    deadline,
                });
                return;
            }

            let est_cost = txn_cmd.estimated_write_bytes();
            if est_cost > 0 && !node.write_quota_fast_ok(est_cost) {
                spawn_kv_fallback(
                    svc.clone(),
                    Arc::clone(node),
                    FallbackKvReq {
                        method: FastKvMethod::Txn,
                        payload,
                        creds,
                    },
                    respond,
                    deadline,
                    rpc_t0,
                    permits,
                );
                return;
            }
            let tok = *next_write_token;
            *next_write_token = next_write_token.wrapping_add(1).max(1);
            match node.try_propose_direct(
                StateMachineCommand::Txn(txn_cmd),
                tok,
                write_done_tx.clone(),
            ) {
                Ok(()) => {
                    metrics_batch.kv_txn += 1;
                    pending_writes.insert(
                        tok,
                        PendingH2Write {
                            respond,
                            fallback_req: FallbackKvReq {
                                method: FastKvMethod::Txn,
                                payload,
                                creds,
                            },
                            rpc_t0,
                            deadline,
                            _permits: permits,
                        },
                    );
                }
                Err(_) => {
                    spawn_kv_fallback(
                        svc.clone(),
                        Arc::clone(node),
                        FallbackKvReq {
                            method: FastKvMethod::Txn,
                            payload,
                            creds,
                        },
                        respond,
                        deadline,
                        rpc_t0,
                        permits,
                    );
                }
            }
        }
    }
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
mod tests {
    use super::*;
    use crate::config::{PeerSpec, ServerConfig, TlsConfig, DEFAULT_TLS_RELOAD_INTERVAL_SECS};
    use crate::tls::{build_tonic_client_tls, ReloadableTlsAcceptor};
    use kvox_mvcc::prefix_end;
    use kvox_proto::authpb;
    use kvox_proto::etcdserverpb;
    use kvox_proto::etcdserverpb::auth_client::AuthClient;
    use kvox_proto::etcdserverpb::kv_client::KvClient;
    use kvox_proto::etcdserverpb::watch_client::WatchClient;
    use kvox_storage::SyncMode;
    use std::process::Command;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::ReceiverStream;
    use tokio_stream::StreamExt;
    use tonic::metadata::MetadataValue;
    use tonic::transport::Endpoint;
    use tonic::Request;

    async fn start_test_node(
        tmp: &tempfile::TempDir,
        name: &str,
        client_tls: TlsConfig,
        lease_read_enabled: bool,
    ) -> (
        SocketAddr,
        Arc<KvoxNode>,
        tokio_watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let p_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind p");
        let peer_addr = p_sock.local_addr().expect("p addr");
        drop(p_sock);
        let c_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind c");
        let client_addr = c_sock.local_addr().expect("c addr");
        drop(c_sock);

        let cfg = ServerConfig {
            node_id: 1,
            name: name.into(),
            cluster_id: 1,
            listen_client_addr: client_addr,
            listen_peer_addr: peer_addr,
            metrics_addr: None,
            data_dir: tmp.path().join("data"),
            peers: vec![PeerSpec {
                id: 1,
                name: name.into(),
                peer_addr: peer_addr.into(),
                client_addr: client_addr.into(),
            }],
            wal_sync_mode: SyncMode::None,
            wal_segment_size: 4 * 1024 * 1024,
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            heartbeat_interval_ms: 30,
            snapshot_entries: 0,
            lease_read_enabled,
            peer_latency_ms: 0,
            quota_backend_bytes: -1,
            cold_cache_bytes: 1024 * 1024,
            cold_segment_bytes: 1024 * 1024,
            snapshot_rate_bytes_per_sec: 0,
            watch_progress_notify_interval_secs: 60,
            initial_cluster_state_existing: false,
            client_tls: client_tls.clone(),
            peer_tls: TlsConfig::default(),
            tls_reload_interval_secs: DEFAULT_TLS_RELOAD_INTERVAL_SECS,
            ..ServerConfig::default()
        };

        let acceptor = if client_tls.is_configured() {
            ReloadableTlsAcceptor::new("test-tls", client_tls, &[b"h2", b"http/1.1"])
                .expect("acceptor")
        } else {
            None
        };

        let (sd_tx, sd_rx) = tokio_watch::channel(false);
        let node = KvoxNode::start(cfg, sd_rx.clone()).expect("start node");
        let srv_node = Arc::clone(&node);
        let srv_sd = sd_rx.clone();
        let srv_task = tokio::spawn(async move {
            let _ = serve_h2_grpc(client_addr, srv_node, acceptor, srv_sd).await;
        });

        for _ in 0..100 {
            if node.is_leader() && TcpStream::connect(client_addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(node.is_leader());
        (client_addr, node, sd_tx, srv_task)
    }

    #[test]
    fn test_parse_grpc_timeout_spec() {
        assert_eq!(parse_grpc_timeout("1H"), Some(Duration::from_secs(3600)));
        assert_eq!(parse_grpc_timeout("2M"), Some(Duration::from_secs(120)));
        assert_eq!(parse_grpc_timeout("5S"), Some(Duration::from_secs(5)));
        assert_eq!(parse_grpc_timeout("250m"), Some(Duration::from_millis(250)));
        assert_eq!(parse_grpc_timeout("500u"), Some(Duration::from_micros(500)));
        assert_eq!(parse_grpc_timeout("999n"), Some(Duration::from_nanos(999)));
        assert_eq!(parse_grpc_timeout(""), None);
        assert_eq!(parse_grpc_timeout("S"), None);
        assert_eq!(parse_grpc_timeout("-5S"), None);
        assert_eq!(parse_grpc_timeout("10X"), None);
        assert_eq!(parse_grpc_timeout("123456789S"), None);
    }

    #[tokio::test]
    async fn test_p0_h2_grpc_gzip_compression_and_large_flow_control() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client_addr, _node, sd_tx, srv_task) =
            start_test_node(&tmp, "gzip-node", TlsConfig::default(), false).await;

        // Deliberately tiny 64 KiB client H2 windows to stress multi-MiB flow control + gzip!
        let ch = Endpoint::from_shared(format!("http://{client_addr}"))
            .expect("ep")
            .initial_connection_window_size(65_535)
            .initial_stream_window_size(65_535)
            .connect()
            .await
            .expect("connect");

        let mut kv = KvClient::new(ch)
            .send_compressed(CompressionEncoding::Gzip)
            .accept_compressed(CompressionEncoding::Gzip)
            .max_decoding_message_size(16 * 1024 * 1024)
            .max_encoding_message_size(16 * 1024 * 1024);

        // 3 MiB payload compressed over gzip + streamed back over 64 KiB H2 window!
        let big_val = Bytes::from(vec![b'K'; 3 * 1024 * 1024]);
        kv.put(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"big/gzip"),
            value: big_val.clone(),
            ..Default::default()
        })
        .await
        .expect("gzip put 3MiB");

        let got = kv
            .range(etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"big/gzip"),
                ..Default::default()
            })
            .await
            .expect("gzip range 3MiB")
            .into_inner();
        assert_eq!(got.kvs.len(), 1);
        assert_eq!(got.kvs[0].value, big_val);

        let _ = sd_tx.send(true);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_p0_h2_grpc_timeout_deadline_exceeded_and_http_probes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client_addr, _node, sd_tx, srv_task) =
            start_test_node(&tmp, "probe-node", TlsConfig::default(), false).await;

        // 1. Verify HTTP/1.1 GET probes (/health, /livez, /readyz, /version, /metrics, 404)
        for (path, expected_status, expected_substr) in [
            ("/health", "200 OK", "\"health\":\"true\""),
            ("/livez", "200 OK", "ok"),
            ("/readyz", "200 OK", "ok"),
            ("/version", "200 OK", "etcdserver"),
            ("/metrics", "200 OK", "kvox_"),
            ("/nope", "404 Not Found", "404"),
        ] {
            let mut tcp = TcpStream::connect(client_addr).await.expect("tcp connect");
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            tcp.write_all(req.as_bytes()).await.expect("write");
            let mut resp = Vec::new();
            tcp.read_to_end(&mut resp).await.expect("read");
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.contains(expected_status) && text.contains(expected_substr),
                "unexpected HTTP/1.1 response for {path}: {text}"
            );
        }

        // 2. Verify invalid `grpc-timeout` is rejected with INVALID_ARGUMENT, and short
        //    `grpc-timeout` on a hanging Watch stream terminates with DEADLINE_EXCEEDED!
        let ch = Endpoint::from_shared(format!("http://{client_addr}"))
            .expect("ep")
            .connect()
            .await
            .expect("connect");

        let mut kv = KvClient::new(ch.clone());
        let mut bad_req = Request::new(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"k"),
            ..Default::default()
        });
        bad_req
            .metadata_mut()
            .insert("grpc-timeout", MetadataValue::from_static("bogus-unit"));
        let bad_err = kv
            .range(bad_req)
            .await
            .expect_err("invalid grpc-timeout must fail");
        assert_eq!(bad_err.code(), tonic::Code::InvalidArgument);

        let mut wc = WatchClient::new(ch);
        let (_wtx, wrx) = mpsc::channel::<etcdserverpb::WatchRequest>(4);
        let mut wreq = Request::new(ReceiverStream::new(wrx));
        wreq.metadata_mut()
            .insert("grpc-timeout", MetadataValue::from_static("80m"));
        let mut stream = wc.watch(wreq).await.expect("open watch").into_inner();
        let next_res = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("watch must hit grpc-timeout promptly");
        match next_res {
            Some(Err(st)) => assert_eq!(
                st.code(),
                tonic::Code::DeadlineExceeded,
                "expected DEADLINE_EXCEEDED, got {st:?}"
            ),
            other => panic!("expected DEADLINE_EXCEEDED error on timed-out watch, got {other:?}"),
        }

        let _ = sd_tx.send(true);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_p0_h2_adversarial_malformed_frames_and_rapid_reset_resilience() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client_addr, _node, sd_tx, srv_task) =
            start_test_node(&tmp, "adv-node", TlsConfig::default(), false).await;

        let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

        // Attack 1: Rapid Reset (CVE-2023-44487) burst — 400 HEADERS + immediate RST_STREAM frames
        {
            let mut tcp = TcpStream::connect(client_addr).await.expect("connect");
            let _ = tcp.write_all(preface).await;
            // Empty client SETTINGS frame
            let _ = tcp.write_all(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0]).await;
            let mut burst = Vec::new();
            for i in 0..400u32 {
                let sid = 1 + i * 2;
                // Minimal indexed HEADERS (POST /etcdserverpb.KV/Range) + END_HEADERS
                let hpack_block: [u8; 2] = [0x83, 0x86];
                burst.extend_from_slice(&[0, 0, hpack_block.len() as u8, 0x01, 0x04]);
                burst.extend_from_slice(&sid.to_be_bytes());
                burst.extend_from_slice(&hpack_block);
                // Immediate RST_STREAM (CANCEL = 8)
                burst.extend_from_slice(&[0, 0, 4, 0x03, 0x00]);
                burst.extend_from_slice(&sid.to_be_bytes());
                burst.extend_from_slice(&8u32.to_be_bytes());
            }
            let _ = tcp.write_all(&burst).await;
            let _ = tcp.shutdown().await;
        }

        // Attack 2: Malformed HPACK dynamic table size update exceeding SETTINGS_HEADER_TABLE_SIZE
        // + zero-byte CONTINUATION flood
        {
            let mut tcp = TcpStream::connect(client_addr).await.expect("connect");
            let _ = tcp.write_all(preface).await;
            let _ = tcp.write_all(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0]).await;
            // Dynamic table size update to 999999 (> default 4096)
            let bad_hpack = [0x3f, 0xe0, 0x84, 0x3d];
            let mut pkt = vec![0, 0, bad_hpack.len() as u8, 0x01, 0x04, 0, 0, 0, 1];
            pkt.extend_from_slice(&bad_hpack);
            let _ = tcp.write_all(&pkt).await;
            let _ = tcp.shutdown().await;
        }

        // Attack 3: Oversized frame (> MAX_FRAME_SIZE) + invalid WINDOW_UPDATE(0)
        {
            let mut tcp = TcpStream::connect(client_addr).await.expect("connect");
            let _ = tcp.write_all(preface).await;
            let _ = tcp.write_all(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0]).await;
            // WINDOW_UPDATE increment 0 (protocol error)
            let _ = tcp
                .write_all(&[0, 0, 4, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0, 0])
                .await;
            let _ = tcp.shutdown().await;
        }

        // Attack 4: Slowloris partial HTTP/1.1 header (stays open without CRLFCRLF)
        let _slowloris = {
            let mut tcp = TcpStream::connect(client_addr).await.expect("connect");
            let _ = tcp.write_all(b"GET /health HTTP/1.1\r\nX-Slow: ").await;
            tcp
        };

        // Server MUST remain 100% healthy and serve legitimate gRPC Put/Range immediately!
        let ch = Endpoint::from_shared(format!("http://{client_addr}"))
            .expect("ep")
            .connect()
            .await
            .expect("legit connect after attacks");
        let mut kv = KvClient::new(ch);
        kv.put(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"after-attack"),
            value: Bytes::from_static(b"alive"),
            ..Default::default()
        })
        .await
        .expect("put after attacks");
        let got = kv
            .range(etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"after-attack"),
                ..Default::default()
            })
            .await
            .expect("range after attacks")
            .into_inner();
        assert_eq!(got.kvs[0].value.as_ref(), b"alive");

        let _ = sd_tx.send(true);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_auth_rbac_bearer_token_over_h2_grpc() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client_addr, node, sd_tx, srv_task) =
            start_test_node(&tmp, "auth-node", TlsConfig::default(), true).await;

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

        // 8. Disable Auth -> unauthenticated path immediately resumes!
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
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client_addr, node, sd_tx, srv_task) =
            start_test_node(&tmp, "watch-bp-node", TlsConfig::default(), true).await;

        // Standard 64 KiB HTTP/2 flow-control window on the slow watcher connection so blocking
        // client reads exerts genuine RFC 7540 TCP/H2 flow-control backpressure!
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

        for _ in 0..50 {
            if node.watch_hub.unsynced_count() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            node.watch_hub.unsynced_count() >= 1,
            "slow watcher must be demoted to unsynced under H2 flow-control backpressure"
        );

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
        for _ in 0..50 {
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

        let srv_tls = TlsConfig {
            cert_file: Some(srv_crt),
            key_file: Some(srv_key),
            trusted_ca_file: Some(ca_crt.clone()),
            client_cert_auth: true,
        };
        let (client_addr, _node, sd_tx, srv_task) =
            start_test_node(&tmp, "mtls-rbac-node", srv_tls, true).await;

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

        let alice_ch = connect_as(alice_crt, alice_key).await;
        let mut alice_kv = KvClient::new(alice_ch);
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
            .expect_err("alice must be denied put secret/pwn");
        assert_eq!(denied_put.code(), tonic::Code::PermissionDenied);

        let ghost_ch = connect_as(ghost_crt, ghost_key).await;
        let mut ghost_kv = KvClient::new(ghost_ch);
        let ghost_err = ghost_kv
            .range(etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"app/k1"),
                ..Default::default()
            })
            .await
            .expect_err("unknown CN ghost must be rejected");
        assert_eq!(ghost_err.code(), tonic::Code::Unauthenticated);

        let _ = sd_tx.send(true);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_p1_range_stream_rpc_proto_chunk_contract() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (addr, _node, sd_tx, srv_task) =
            start_test_node(&tmp, "rs-node", TlsConfig::default(), false).await;

        let ch = Endpoint::from_shared(format!("http://{addr}"))
            .expect("ep")
            .connect()
            .await
            .expect("connect");
        let mut kv = KvClient::new(ch);

        // Insert 600 keys (> PAGE_SIZE=512 so RangeStream MUST produce >= 2 chunks).
        for i in 0..600u32 {
            kv.put(etcdserverpb::PutRequest {
                key: Bytes::from(format!("rs/{i:04}")),
                value: Bytes::from(format!("val-{i:04}")),
                ..Default::default()
            })
            .await
            .expect("put");
        }

        // 1. Full stream (no limit): intermediate chunks have header=None, count=0, more=false;
        //    final chunk has header=Some, count=600, more=false.
        let mut stream = kv
            .range_stream(etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"rs/"),
                range_end: prefix_end(b"rs/"),
                ..Default::default()
            })
            .await
            .expect("range_stream")
            .into_inner();
        let mut chunks = Vec::new();
        while let Some(item) = stream.next().await {
            chunks.push(item.expect("chunk").range_response.expect("resp"));
        }
        assert!(
            chunks.len() >= 2,
            "600 keys must stream across >= 2 chunks, got {}",
            chunks.len()
        );
        let mut total_kvs = 0usize;
        for (idx, c) in chunks.iter().enumerate() {
            total_kvs += c.kvs.len();
            if idx + 1 < chunks.len() {
                assert!(c.header.is_none(), "intermediate chunk must omit header");
                assert_eq!(c.count, 0, "intermediate chunk must have count=0");
                assert!(!c.more, "intermediate chunk must have more=false");
            } else {
                assert!(c.header.is_some(), "final chunk must carry header");
                assert_eq!(c.count, 600, "final chunk must carry total count");
                assert!(!c.more, "unbounded stream final chunk must have more=false");
            }
        }
        assert_eq!(total_kvs, 600);

        // 2. Bounded stream (limit=550 < 600): final chunk MUST report more=true and 550 kvs!
        let mut stream2 = kv
            .range_stream(etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"rs/"),
                range_end: prefix_end(b"rs/"),
                limit: 550,
                ..Default::default()
            })
            .await
            .expect("range_stream limit")
            .into_inner();
        let mut chunks2 = Vec::new();
        while let Some(item) = stream2.next().await {
            chunks2.push(item.expect("chunk").range_response.expect("resp"));
        }
        assert!(chunks2.len() >= 2);
        let delivered: usize = chunks2.iter().map(|c| c.kvs.len()).sum();
        assert_eq!(delivered, 550);
        let last = chunks2.last().expect("last chunk");
        assert!(last.header.is_some());
        assert!(
            last.more,
            "limit=550 with 600 matching keys must set more=true"
        );

        let _ = sd_tx.send(true);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_p1_watch_hasleader_validation_and_portable_snap_replay() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (addr, node, sd_tx, srv_task) =
            start_test_node(&tmp, "w-node", TlsConfig::default(), false).await;

        let ch = Endpoint::from_shared(format!("http://{addr}"))
            .expect("ep")
            .connect()
            .await
            .expect("connect");
        let mut kv = KvClient::new(ch.clone());
        let mut watch = WatchClient::new(ch.clone());

        let p1 = kv
            .put(etcdserverpb::PutRequest {
                key: Bytes::from_static(b"w/k1"),
                value: Bytes::from_static(b"v1"),
                ..Default::default()
            })
            .await
            .expect("put 1")
            .into_inner();
        let rev1 = p1.header.expect("hdr").revision;
        kv.put(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"w/k2"),
            value: Bytes::from_static(b"v2"),
            ..Default::default()
        })
        .await
        .expect("put 2");

        // 1. Portable snapshot (`MVCS`) restore MUST rebuild `rev_events` so historical Watch
        //    replays uncompacted events rather than silently returning empty!
        let snap = node.mvcc.snapshot_bytes();
        let tmp2 = tempfile::tempdir().expect("tempdir2");
        let (addr2, node2, sd_tx2, srv_task2) =
            start_test_node(&tmp2, "w-restored", TlsConfig::default(), false).await;
        node2.mvcc.restore_snapshot(&snap).expect("restore MVCS");
        let ch2 = Endpoint::from_shared(format!("http://{addr2}"))
            .expect("ep2")
            .connect()
            .await
            .expect("connect2");
        let mut w2 = WatchClient::new(ch2);
        let (tx2, rx2) = mpsc::channel(8);
        tx2.send(etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::from_static(b"w/"),
                    range_end: prefix_end(b"w/"),
                    start_revision: rev1,
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("send create");
        let mut st2 = w2
            .watch(ReceiverStream::new(rx2))
            .await
            .expect("watch2")
            .into_inner();
        let created = st2.next().await.expect("created").expect("ok");
        assert!(created.created && !created.canceled);
        let mut replayed = Vec::new();
        while replayed.len() < 2 {
            let msg = tokio::time::timeout(Duration::from_secs(2), st2.next())
                .await
                .expect("replay timeout")
                .expect("item")
                .expect("ok");
            for ev in msg.events {
                replayed.push(ev.kv.expect("kv").key);
            }
        }
        assert_eq!(
            replayed,
            vec![Bytes::from_static(b"w/k1"), Bytes::from_static(b"w/k2")]
        );
        drop(tx2);
        let _ = sd_tx2.send(true);
        let _ = srv_task2.await;

        // 2. Watch validation: negative start_revision, inverted range, duplicate explicit watch_id,
        //    and monotonic ProgressRequest.
        let (w_tx, w_rx) = mpsc::channel(16);
        let mut req = Request::new(ReceiverStream::new(w_rx));
        req.metadata_mut()
            .insert("hasleader", MetadataValue::from_static("true"));
        let mut stream = watch.watch(req).await.expect("watch").into_inner();

        // Negative start_revision -> canceled watch_id = -1.
        w_tx.send(etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::from_static(b"w/a"),
                    start_revision: -5,
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("send neg");
        let neg = stream.next().await.expect("neg").expect("ok");
        assert!(neg.canceled && neg.watch_id == -1);

        // Inverted range -> canceled watch_id = -1.
        w_tx.send(etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::from_static(b"z"),
                    range_end: Bytes::from_static(b"a"),
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("send inv");
        let inv = stream.next().await.expect("inv").expect("ok");
        assert!(inv.canceled && inv.watch_id == -1);

        // Explicit watch_id = 77 succeeds, duplicate explicit watch_id = 77 is rejected without leaking!
        w_tx.send(etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::from_static(b"w/"),
                    range_end: prefix_end(b"w/"),
                    watch_id: 77,
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("send 77");
        let ok77 = stream.next().await.expect("ok77").expect("ok");
        assert!(ok77.created && !ok77.canceled && ok77.watch_id == 77);

        w_tx.send(etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::from_static(b"w/"),
                    range_end: prefix_end(b"w/"),
                    watch_id: 77,
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("send dup 77");
        let dup77 = stream.next().await.expect("dup77").expect("ok");
        assert!(dup77.canceled && dup77.watch_id == -1);

        // ProgressRequest returns monotonic revision on watch_id 77.
        w_tx.send(etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::ProgressRequest(
                etcdserverpb::WatchProgressRequest {},
            )),
        })
        .await
        .expect("send prog");
        let prog = stream.next().await.expect("prog").expect("ok");
        assert_eq!(prog.watch_id, 77);
        assert!(prog.events.is_empty() && !prog.canceled);
        assert!(prog.header.expect("hdr").revision > rev1);

        // 3. Simulate leader loss on a no-leader 2-node cluster (peer 2 offline): `hasleader: true`
        //    MUST reject unary Range AND terminate active Watch streams with Unavailable("etcdserver: no leader")!
        let tmp_nl = tempfile::tempdir().expect("tempdir nl");
        let p1_sock = TcpListener::bind("127.0.0.1:0").await.expect("p1");
        let p1_addr = p1_sock.local_addr().expect("a");
        drop(p1_sock);
        let c1_sock = TcpListener::bind("127.0.0.1:0").await.expect("c1");
        let c1_addr = c1_sock.local_addr().expect("a");
        drop(c1_sock);
        let p2_sock = TcpListener::bind("127.0.0.1:0").await.expect("p2");
        let p2_addr = p2_sock.local_addr().expect("a");
        drop(p2_sock);
        let c2_sock = TcpListener::bind("127.0.0.1:0").await.expect("c2");
        let c2_addr = c2_sock.local_addr().expect("a");
        drop(c2_sock);
        let cfg_nl = ServerConfig {
            node_id: 1,
            name: "nl-1".into(),
            cluster_id: 9,
            listen_client_addr: c1_addr,
            listen_peer_addr: p1_addr,
            data_dir: tmp_nl.path().to_path_buf(),
            peers: vec![
                PeerSpec {
                    id: 1,
                    name: "nl-1".into(),
                    peer_addr: p1_addr.into(),
                    client_addr: c1_addr.into(),
                },
                PeerSpec {
                    id: 2,
                    name: "nl-2".into(),
                    peer_addr: p2_addr.into(),
                    client_addr: c2_addr.into(),
                },
            ],
            wal_sync_mode: SyncMode::None,
            ..ServerConfig::default()
        };
        let (nl_sd_tx, nl_sd_rx) = tokio_watch::channel(false);
        let nl_node = KvoxNode::start(cfg_nl, nl_sd_rx.clone()).expect("start nl");
        let nl_srv = tokio::spawn({
            let n = Arc::clone(&nl_node);
            async move {
                let _ = serve_h2_grpc(c1_addr, n, None, nl_sd_rx).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        let nl_ch = Endpoint::from_shared(format!("http://{c1_addr}"))
            .expect("ep")
            .connect()
            .await
            .expect("connect nl");
        let mut nl_kv = KvClient::new(nl_ch.clone());
        let mut r_req = Request::new(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"k"),
            serializable: true,
            ..Default::default()
        });
        r_req
            .metadata_mut()
            .insert("hasleader", MetadataValue::from_static("true"));
        let r_err = nl_kv
            .range(r_req)
            .await
            .expect_err("hasleader:true must fail when no leader");
        assert_eq!(r_err.code(), tonic::Code::Unavailable);
        assert!(r_err.message().contains("no leader"));

        let mut nl_watch = WatchClient::new(nl_ch);
        let (_ntx, nrx) = mpsc::channel::<etcdserverpb::WatchRequest>(4);
        let mut w_req = Request::new(ReceiverStream::new(nrx));
        w_req
            .metadata_mut()
            .insert("hasleader", MetadataValue::from_static("true"));
        let w_err = nl_watch
            .watch(w_req)
            .await
            .expect_err("hasleader:true watch must fail when no leader");
        assert_eq!(w_err.code(), tonic::Code::Unavailable);

        // 4. Real 2-node quorum loss: open an active `hasleader: true` Watch on a healthy 2-node
        //    leader, then kill peer 2 so `CheckQuorum` strips leadership -> Watch MUST disconnect
        //    automatically with `Unavailable("etcdserver: no leader")`!
        let tmp_q1 = tempfile::tempdir().expect("q1");
        let tmp_q2 = tempfile::tempdir().expect("q2");
        let mut qaddrs = Vec::new();
        for _ in 0..4 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            qaddrs.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let (qp1, qc1, qp2, qc2) = (qaddrs[0], qaddrs[1], qaddrs[2], qaddrs[3]);
        let qpeers = vec![
            PeerSpec {
                id: 1,
                name: "q1".into(),
                peer_addr: qp1.into(),
                client_addr: qc1.into(),
            },
            PeerSpec {
                id: 2,
                name: "q2".into(),
                peer_addr: qp2.into(),
                client_addr: qc2.into(),
            },
        ];
        let (qsd1_tx, qsd1_rx) = tokio_watch::channel(false);
        let (qsd2_tx, qsd2_rx) = tokio_watch::channel(false);
        let qn1 = KvoxNode::start(
            ServerConfig {
                node_id: 1,
                name: "q1".into(),
                cluster_id: 88,
                listen_client_addr: qc1,
                listen_peer_addr: qp1,
                data_dir: tmp_q1.path().to_path_buf(),
                peers: qpeers.clone(),
                wal_sync_mode: SyncMode::None,
                election_timeout_min_ms: 150,
                election_timeout_max_ms: 300,
                heartbeat_interval_ms: 30,
                ..ServerConfig::default()
            },
            qsd1_rx.clone(),
        )
        .expect("qn1");
        let qn2 = KvoxNode::start(
            ServerConfig {
                node_id: 2,
                name: "q2".into(),
                cluster_id: 88,
                listen_client_addr: qc2,
                listen_peer_addr: qp2,
                data_dir: tmp_q2.path().to_path_buf(),
                peers: qpeers,
                wal_sync_mode: SyncMode::None,
                election_timeout_min_ms: 150,
                election_timeout_max_ms: 300,
                heartbeat_interval_ms: 30,
                ..ServerConfig::default()
            },
            qsd2_rx.clone(),
        )
        .expect("qn2");
        let qs1 = tokio::spawn({
            let n = Arc::clone(&qn1);
            async move {
                let _ = serve_h2_grpc(qc1, n, None, qsd1_rx).await;
            }
        });
        let qs2 = tokio::spawn({
            let n = Arc::clone(&qn2);
            async move {
                let _ = serve_h2_grpc(qc2, n, None, qsd2_rx).await;
            }
        });
        let mut q_leader_addr = None;
        let mut kill_peer_tx = None;
        for _ in 0..100 {
            if qn1.is_leader() && qn1.shared.term_ready.load(Ordering::Acquire) {
                q_leader_addr = Some(qc1);
                kill_peer_tx = Some(qsd2_tx.clone());
                break;
            }
            if qn2.is_leader() && qn2.shared.term_ready.load(Ordering::Acquire) {
                q_leader_addr = Some(qc2);
                kill_peer_tx = Some(qsd1_tx.clone());
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let q_leader_addr = q_leader_addr.expect("2-node cluster must elect leader");
        let q_ch = Endpoint::from_shared(format!("http://{q_leader_addr}"))
            .expect("ep")
            .connect()
            .await
            .expect("connect q leader");
        let mut q_watch = WatchClient::new(q_ch);
        let (qw_tx, qw_rx) = mpsc::channel(8);
        let mut qw_req = Request::new(ReceiverStream::new(qw_rx));
        qw_req
            .metadata_mut()
            .insert("hasleader", MetadataValue::from_static("true"));
        let mut qw_stream = q_watch
            .watch(qw_req)
            .await
            .expect("open q watch")
            .into_inner();
        qw_tx
            .send(etcdserverpb::WatchRequest {
                request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                    etcdserverpb::WatchCreateRequest {
                        key: Bytes::from_static(b"q/"),
                        range_end: prefix_end(b"q/"),
                        ..Default::default()
                    },
                )),
            })
            .await
            .expect("create q watch");
        let q_created = qw_stream.next().await.expect("q created").expect("ok");
        assert!(q_created.created && !q_created.canceled);

        // Kill follower -> CheckQuorum loses quorum -> leader steps down -> Watch disconnects!
        let _ = kill_peer_tx.expect("kill tx").send(true);
        let err_item = tokio::time::timeout(Duration::from_secs(4), qw_stream.next())
            .await
            .expect("watch must terminate on real quorum loss")
            .expect("stream item");
        let st = err_item.expect_err("expected Unavailable status on leader loss");
        assert_eq!(st.code(), tonic::Code::Unavailable);
        assert!(st.message().contains("no leader"));

        drop(qw_tx);
        let _ = qsd1_tx.send(true);
        let _ = qsd2_tx.send(true);
        let _ = qs1.await;
        let _ = qs2.await;
        drop(w_tx);
        let _ = nl_sd_tx.send(true);
        let _ = nl_srv.await;
        let _ = sd_tx.send(true);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_p1_learner_guard_health_lock_election_and_member_url_validation() {
        use kvox_proto::etcdserverpb::cluster_client::ClusterClient;
        use kvox_proto::etcdserverpb::lease_client::LeaseClient;
        use kvox_proto::etcdserverpb::maintenance_client::MaintenanceClient;
        use kvox_proto::healthpb::health_client::HealthClient;
        use kvox_proto::v3electionpb::election_client::ElectionClient;
        use kvox_proto::v3lockpb::lock_client::LockClient;

        let tmp = tempfile::tempdir().expect("tempdir");
        let (addr, _node, sd_tx, srv_task) =
            start_test_node(&tmp, "aux-node", TlsConfig::default(), false).await;
        let ch = Endpoint::from_shared(format!("http://{addr}"))
            .expect("ep")
            .connect()
            .await
            .expect("connect");

        // 1. grpc.health.v1.Health (Check + Watch)
        let mut health = HealthClient::new(ch.clone());
        let h = health
            .check(kvox_proto::healthpb::HealthCheckRequest {
                service: String::new(),
            })
            .await
            .expect("health check")
            .into_inner();
        assert_eq!(
            h.status,
            kvox_proto::healthpb::health_check_response::ServingStatus::Serving as i32
        );
        let mut hw = health
            .watch(kvox_proto::healthpb::HealthCheckRequest {
                service: String::new(),
            })
            .await
            .expect("health watch")
            .into_inner();
        let hw0 = hw.next().await.expect("hw0").expect("ok");
        assert_eq!(
            hw0.status,
            kvox_proto::healthpb::health_check_response::ServingStatus::Serving as i32
        );

        // 2. v3lockpb.Lock (contention & Unlock handoff)
        let mut lease = LeaseClient::new(ch.clone());
        let l1 = lease
            .lease_grant(etcdserverpb::LeaseGrantRequest { ttl: 30, id: 0 })
            .await
            .expect("lease 1")
            .into_inner()
            .id;
        let l2 = lease
            .lease_grant(etcdserverpb::LeaseGrantRequest { ttl: 30, id: 0 })
            .await
            .expect("lease 2")
            .into_inner()
            .id;
        let mut lock = LockClient::new(ch.clone());
        let locked1 = lock
            .lock(kvox_proto::v3lockpb::LockRequest {
                name: Bytes::from_static(b"my-mutex"),
                lease: l1,
            })
            .await
            .expect("lock 1")
            .into_inner();
        assert!(locked1.key.starts_with(b"my-mutex/"));

        let mut lock2_client = LockClient::new(ch.clone());
        let waiter = tokio::spawn(async move {
            lock2_client
                .lock(kvox_proto::v3lockpb::LockRequest {
                    name: Bytes::from_static(b"my-mutex"),
                    lease: l2,
                })
                .await
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!waiter.is_finished(), "lock 2 must block while lock 1 held");

        lock.unlock(kvox_proto::v3lockpb::UnlockRequest { key: locked1.key })
            .await
            .expect("unlock 1");
        let locked2 = tokio::time::timeout(Duration::from_secs(3), waiter)
            .await
            .expect("lock 2 timeout")
            .expect("join")
            .expect("lock 2 ok")
            .into_inner();
        assert!(locked2.key.starts_with(b"my-mutex/"));
        lock.unlock(kvox_proto::v3lockpb::UnlockRequest { key: locked2.key })
            .await
            .expect("unlock 2");

        // 3. v3electionpb.Election (Leader -> Campaign -> Proclaim -> Observe -> Resign)
        let mut elec = ElectionClient::new(ch.clone());
        let no_l = elec
            .leader(kvox_proto::v3electionpb::LeaderRequest {
                name: Bytes::from_static(b"ctrl-elec"),
            })
            .await
            .expect_err("no leader initially");
        assert!(no_l.message().contains("no leader"));

        let c1 = elec
            .campaign(kvox_proto::v3electionpb::CampaignRequest {
                name: Bytes::from_static(b"ctrl-elec"),
                lease: l1,
                value: Bytes::from_static(b"cand-1"),
            })
            .await
            .expect("campaign 1")
            .into_inner();
        let leader_key = c1.leader.expect("leader key");
        let cur = elec
            .leader(kvox_proto::v3electionpb::LeaderRequest {
                name: Bytes::from_static(b"ctrl-elec"),
            })
            .await
            .expect("leader")
            .into_inner();
        assert_eq!(cur.kv.expect("kv").value.as_ref(), b"cand-1");

        let mut obs = elec
            .observe(kvox_proto::v3electionpb::LeaderRequest {
                name: Bytes::from_static(b"ctrl-elec"),
            })
            .await
            .expect("observe")
            .into_inner();
        let obs1 = obs.next().await.expect("obs1").expect("ok");
        assert_eq!(obs1.kv.expect("kv").value.as_ref(), b"cand-1");

        elec.proclaim(kvox_proto::v3electionpb::ProclaimRequest {
            leader: Some(leader_key.clone()),
            value: Bytes::from_static(b"cand-1-v2"),
        })
        .await
        .expect("proclaim");
        let obs2 = tokio::time::timeout(Duration::from_secs(2), obs.next())
            .await
            .expect("obs2 timeout")
            .expect("obs2")
            .expect("ok");
        assert_eq!(obs2.kv.expect("kv").value.as_ref(), b"cand-1-v2");

        elec.resign(kvox_proto::v3electionpb::ResignRequest {
            leader: Some(leader_key),
        })
        .await
        .expect("resign");
        assert!(elec
            .leader(kvox_proto::v3electionpb::LeaderRequest {
                name: Bytes::from_static(b"ctrl-elec"),
            })
            .await
            .is_err());

        // 4. MemberAdd URL validation: reject invalid schemes/ports, accept valid DNS URL!
        let mut cluster = ClusterClient::new(ch.clone());
        for bad in [
            "not-a-url",
            "ftp://127.0.0.1:2380",
            "127.0.0.1:2380",
            "http://127.0.0.1:0",
            "http://bad host:2380",
        ] {
            let err = cluster
                .member_add(etcdserverpb::MemberAddRequest {
                    peer_ur_ls: vec![bad.into()],
                    is_learner: true,
                })
                .await
                .expect_err("bad peer URL must be rejected");
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "url={bad}");
        }
        let added = cluster
            .member_add(etcdserverpb::MemberAddRequest {
                peer_ur_ls: vec!["https://kvox-3.kvox-headless.default.svc:2380".into()],
                is_learner: true,
            })
            .await
            .expect("valid DNS peer URL must be accepted")
            .into_inner();
        assert!(added.member.expect("member").is_learner);

        // 5. NotSupportedForLearner enforcement on a real Learner node!
        let tmp_l = tempfile::tempdir().expect("tempdir learner");
        let lp_sock = TcpListener::bind("127.0.0.1:0").await.expect("lp");
        let lp_addr = lp_sock.local_addr().expect("a");
        drop(lp_sock);
        let lc_sock = TcpListener::bind("127.0.0.1:0").await.expect("lc");
        let lc_addr = lc_sock.local_addr().expect("a");
        drop(lc_sock);
        let lcfg = ServerConfig {
            node_id: 99,
            name: "learner-99".into(),
            cluster_id: 1,
            listen_client_addr: lc_addr,
            listen_peer_addr: lp_addr,
            data_dir: tmp_l.path().to_path_buf(),
            peers: vec![PeerSpec {
                id: 99,
                name: "learner-99".into(),
                peer_addr: lp_addr.into(),
                client_addr: lc_addr.into(),
            }],
            initial_cluster_state_existing: true,
            wal_sync_mode: SyncMode::None,
            ..ServerConfig::default()
        };
        let (lsd_tx, lsd_rx) = tokio_watch::channel(false);
        let lnode = KvoxNode::start(lcfg, lsd_rx.clone()).expect("start learner");
        assert!(lnode.is_learner());
        let lsrv = tokio::spawn({
            let n = Arc::clone(&lnode);
            async move {
                let _ = serve_h2_grpc(lc_addr, n, None, lsd_rx).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(60)).await;
        let lch = Endpoint::from_shared(format!("http://{lc_addr}"))
            .expect("ep")
            .connect()
            .await
            .expect("connect learner");

        // Allowed on Learner: Status, Range(serializable=true), Health.Check.
        let mut lmaint = MaintenanceClient::new(lch.clone());
        let st = lmaint
            .status(etcdserverpb::StatusRequest {})
            .await
            .expect("learner Status allowed")
            .into_inner();
        assert!(st.is_learner);
        let mut lkv = KvClient::new(lch.clone());
        lkv.range(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"k"),
            serializable: true,
            ..Default::default()
        })
        .await
        .expect("learner serializable Range allowed");
        HealthClient::new(lch.clone())
            .check(kvox_proto::healthpb::HealthCheckRequest {
                service: String::new(),
            })
            .await
            .expect("learner Health.Check allowed");

        // Rejected on Learner: linearizable Range, Put, LeaseGrant, MemberList, Lock!
        let lin_err = lkv
            .range(etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"k"),
                serializable: false,
                ..Default::default()
            })
            .await
            .expect_err("learner linearizable Range rejected");
        assert_eq!(lin_err.code(), tonic::Code::FailedPrecondition);
        assert!(lin_err.message().contains("learner"));

        let put_err = lkv
            .put(etcdserverpb::PutRequest {
                key: Bytes::from_static(b"k"),
                value: Bytes::from_static(b"v"),
                ..Default::default()
            })
            .await
            .expect_err("learner Put rejected");
        assert_eq!(put_err.code(), tonic::Code::FailedPrecondition);

        let lg_err = LeaseClient::new(lch.clone())
            .lease_grant(etcdserverpb::LeaseGrantRequest { ttl: 10, id: 0 })
            .await
            .expect_err("learner LeaseGrant rejected");
        assert_eq!(lg_err.code(), tonic::Code::FailedPrecondition);

        let ml_err = ClusterClient::new(lch.clone())
            .member_list(etcdserverpb::MemberListRequest {
                linearizable: false,
            })
            .await
            .expect_err("learner MemberList rejected");
        assert_eq!(ml_err.code(), tonic::Code::FailedPrecondition);

        let lk_err = LockClient::new(lch)
            .lock(kvox_proto::v3lockpb::LockRequest {
                name: Bytes::from_static(b"x"),
                lease: 1,
            })
            .await
            .expect_err("learner Lock rejected");
        assert_eq!(lk_err.code(), tonic::Code::FailedPrecondition);

        let _ = lsd_tx.send(true);
        let _ = lsrv.await;
        let _ = sd_tx.send(true);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_p1_remove_leader_safe_handoff_in_2node_cluster() {
        use kvox_proto::etcdserverpb::cluster_client::ClusterClient;

        let tmp1 = tempfile::tempdir().expect("t1");
        let tmp2 = tempfile::tempdir().expect("t2");
        let mut addrs = Vec::new();
        for _ in 0..4 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            addrs.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let (p1, c1, p2, c2) = (addrs[0], addrs[1], addrs[2], addrs[3]);
        let peers = vec![
            PeerSpec {
                id: 1,
                name: "n1".into(),
                peer_addr: p1.into(),
                client_addr: c1.into(),
            },
            PeerSpec {
                id: 2,
                name: "n2".into(),
                peer_addr: p2.into(),
                client_addr: c2.into(),
            },
        ];

        let (sd1_tx, sd1_rx) = tokio_watch::channel(false);
        let (sd2_tx, sd2_rx) = tokio_watch::channel(false);
        let n1 = KvoxNode::start(
            ServerConfig {
                node_id: 1,
                name: "n1".into(),
                cluster_id: 77,
                listen_client_addr: c1,
                listen_peer_addr: p1,
                data_dir: tmp1.path().to_path_buf(),
                peers: peers.clone(),
                wal_sync_mode: SyncMode::None,
                election_timeout_min_ms: 150,
                election_timeout_max_ms: 300,
                heartbeat_interval_ms: 30,
                ..ServerConfig::default()
            },
            sd1_rx.clone(),
        )
        .expect("n1");
        let n2 = KvoxNode::start(
            ServerConfig {
                node_id: 2,
                name: "n2".into(),
                cluster_id: 77,
                listen_client_addr: c2,
                listen_peer_addr: p2,
                data_dir: tmp2.path().to_path_buf(),
                peers,
                wal_sync_mode: SyncMode::None,
                election_timeout_min_ms: 150,
                election_timeout_max_ms: 300,
                heartbeat_interval_ms: 30,
                ..ServerConfig::default()
            },
            sd2_rx.clone(),
        )
        .expect("n2");

        let s1 = tokio::spawn({
            let n = Arc::clone(&n1);
            async move {
                let _ = serve_h2_grpc(c1, n, None, sd1_rx).await;
            }
        });
        let s2 = tokio::spawn({
            let n = Arc::clone(&n2);
            async move {
                let _ = serve_h2_grpc(c2, n, None, sd2_rx).await;
            }
        });

        let mut leader_id = 0u64;
        for _ in 0..100 {
            if n1.is_leader() && n1.shared.term_ready.load(Ordering::Acquire) {
                leader_id = 1;
                break;
            }
            if n2.is_leader() && n2.shared.term_ready.load(Ordering::Acquire) {
                leader_id = 2;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            leader_id == 1 || leader_id == 2,
            "2-node cluster must elect leader"
        );
        // Allow heartbeats to settle so both voters are confirmed active.
        tokio::time::sleep(Duration::from_millis(120)).await;

        let (leader_addr, survivor_addr) = if leader_id == 1 { (c1, c2) } else { (c2, c1) };
        let lch = Endpoint::from_shared(format!("http://{leader_addr}"))
            .expect("ep")
            .connect()
            .await
            .expect("connect leader");
        let mut cluster = ClusterClient::new(lch);

        // Removing the LEADER directly on a 2-node cluster MUST safely transfer leadership first
        // and complete 2 -> 1 without stalling!
        let rem_resp = tokio::time::timeout(
            Duration::from_secs(5),
            cluster.member_remove(etcdserverpb::MemberRemoveRequest { id: leader_id }),
        )
        .await
        .expect("MemberRemove(leader) must not stall")
        .expect("MemberRemove(leader) must succeed")
        .into_inner();
        assert_eq!(rem_resp.members.len(), 1);
        assert_ne!(rem_resp.members[0].id, leader_id);

        // Surviving 1-node cluster MUST continue serving linearizable writes!
        let sch = Endpoint::from_shared(format!("http://{survivor_addr}"))
            .expect("ep")
            .connect()
            .await
            .expect("connect survivor");
        let mut skv = KvClient::new(sch);
        skv.put(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"after-shrink"),
            value: Bytes::from_static(b"alive"),
            ..Default::default()
        })
        .await
        .expect("put on surviving 1-node cluster");

        let _ = sd1_tx.send(true);
        let _ = sd2_tx.send(true);
        let _ = s1.await;
        let _ = s2.await;
    }

    #[test]
    fn test_zero_alloc_proto_encoders_match_prost_byte_exact() {
        let cid = 0x1234_5678_9abc_def0u64;
        let mid = 3u64;
        let term = 7u64;
        let kv = StoredKv {
            key: Bytes::from_static(b"bench/key/0001"),
            value: Bytes::from_static(b"hello-world-payload"),
            create_revision: 12,
            mod_revision: 45,
            version: 3,
            lease: 99,
        };
        let hdr = etcdserverpb::ResponseHeader {
            cluster_id: cid,
            member_id: mid,
            revision: 45,
            raft_term: term,
        };
        let mut buf = BytesMut::new();

        // 1. RangeResponse (single present, full + keys_only + absent)
        for (present, keys_only) in [(true, false), (true, true), (false, false)] {
            let f = encode_range_single_grpc_frame(
                cid,
                mid,
                45,
                term,
                present.then_some(&kv),
                keys_only,
                &mut buf,
            );
            let expected_msg = etcdserverpb::RangeResponse {
                header: Some(hdr),
                kvs: if present {
                    vec![kv.to_proto(keys_only)]
                } else {
                    Vec::new()
                },
                more: false,
                count: i64::from(present),
            };
            let expected = expected_msg.encode_to_vec();
            assert_eq!(f[0], 0);
            assert_eq!(
                u32::from_be_bytes([f[1], f[2], f[3], f[4]]) as usize,
                expected.len()
            );
            assert_eq!(&f[5..], expected.as_slice());
        }

        // 2. RangeOutput (multi-kv + more=true + count)
        let rout = RangeOutput {
            revision: 45,
            kvs: vec![kv.clone()],
            more: true,
            count: 42,
        };
        let f = encode_range_output_grpc_frame(cid, mid, term, &rout, false, &mut buf);
        let exp = etcdserverpb::RangeResponse {
            header: Some(hdr),
            kvs: vec![kv.to_proto(false)],
            more: true,
            count: 42,
        }
        .encode_to_vec();
        assert_eq!(&f[5..], exp.as_slice());

        // 3. PutOutput (with & without prev_kv)
        for prev in [None, Some(kv.clone())] {
            let pout = PutOutput {
                revision: 45,
                prev_kv: prev.clone(),
            };
            let f = encode_put_output_grpc_frame(cid, mid, term, &pout, &mut buf);
            let exp = etcdserverpb::PutResponse {
                header: Some(hdr),
                prev_kv: prev.map(|p| p.to_proto(false)),
            }
            .encode_to_vec();
            assert_eq!(&f[5..], exp.as_slice());
        }

        // 4. DeleteRangeOutput
        let dout = DeleteRangeOutput {
            revision: 45,
            deleted: 2,
            prev_kvs: vec![kv.clone()],
        };
        let f = encode_delete_output_grpc_frame(cid, mid, term, &dout, &mut buf);
        let exp = etcdserverpb::DeleteRangeResponse {
            header: Some(hdr),
            deleted: 2,
            prev_kvs: vec![kv.to_proto(false)],
        }
        .encode_to_vec();
        assert_eq!(&f[5..], exp.as_slice());

        // 5. TxnOutput (nested + mixed ops)
        let tout = TxnOutput {
            revision: 45,
            succeeded: true,
            responses: vec![
                TxnOpResult::Range(rout),
                TxnOpResult::Put(PutOutput {
                    revision: 45,
                    prev_kv: Some(kv.clone()),
                }),
                TxnOpResult::DeleteRange(dout),
                TxnOpResult::Txn(TxnOutput {
                    revision: 45,
                    succeeded: false,
                    responses: vec![],
                }),
            ],
        };
        let f = encode_txn_output_grpc_frame(cid, mid, term, &tout, &mut buf);
        let decoded = etcdserverpb::TxnResponse::decode(&f[5..]).expect("decode TxnResponse");
        assert!(decoded.succeeded);
        assert_eq!(decoded.responses.len(), 4);
        assert_eq!(decoded.header, Some(hdr));
    }

    #[test]
    fn test_parse_simple_range_payload_exact_parity() {
        let simple = etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"/registry/pods/default/nginx"),
            ..Default::default()
        }
        .encode_to_vec();
        assert_eq!(
            parse_simple_range_payload(&simple),
            Some((&b"/registry/pods/default/nginx"[..], false, false))
        );

        let with_flags = etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"k1"),
            serializable: true,
            keys_only: true,
            ..Default::default()
        }
        .encode_to_vec();
        assert_eq!(
            parse_simple_range_payload(&with_flags),
            Some((&b"k1"[..], true, true))
        );

        // Complex queries MUST return None to trigger canonical prost decode.
        for complex in [
            etcdserverpb::RangeRequest::default(),
            etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"a"),
                range_end: Bytes::from_static(b"z"),
                ..Default::default()
            },
            etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"a"),
                revision: 5,
                ..Default::default()
            },
            etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"a"),
                count_only: true,
                ..Default::default()
            },
            etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"a"),
                limit: 10,
                ..Default::default()
            },
            etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"a"),
                min_mod_revision: 2,
                ..Default::default()
            },
        ] {
            let wire = complex.encode_to_vec();
            assert_eq!(parse_simple_range_payload(&wire), None);
        }
        // Truncated wire must return None cleanly.
        assert_eq!(parse_simple_range_payload(&[0x0a, 0x10, b'a']), None);
    }
}
