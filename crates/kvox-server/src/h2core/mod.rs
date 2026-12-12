//! `h2spec` 146/146-compliant, zero-mutex, connection-owned HTTP/2 + gRPC server engine.
//!
//! Architecture:
//! - Single-task full-duplex I/O loop owning `read_scratch` (64 KiB, zero-copy fast frame
//!   parsing when `read_buf` is empty), `write_buf` (256 KiB coalesced TCP/TLS flushes),
//!   RFC 7541 `HpackDecoder`, and a strict RFC 7540 stream state machine + flow controller.
//! - Zero mutexes, zero `HeaderMap` allocations, zero HPACK re-encoding on hot unary KV RPCs
//!   (`Range`, `Put`, `DeleteRange`, `Txn`) — pre-encoded static gRPC `200 OK` headers and
//!   `grpc-status: 0` trailers are written directly alongside direct `prost::encoding` wire
//!   frames into `write_buf`.
//! - Native zero-`BoxBody` Watch stream pump with full unified RBAC, `hasleader` quorum-loss
//!   disconnection, `WATCH_FRAGMENT_BYTES` fragmentation, `progress_notify`, and HTTP/2
//!   flow-control backpressure into `WatchHub`'s zero-drop `synced`/`unsynced` state machine.
//! - Seamless `tonic::service::Routes` bridge for `gzip` requests, streaming RPCs
//!   (`RangeStream`, `LeaseKeepAlive`, `Maintenance.Snapshot`), and all control-plane services.
//! - Full CVE-2023-44487 Rapid Reset & CONTINUATION flood protection, up-front 5-byte gRPC
//!   `InFlightByteLimiter` admission, `grpc-timeout`, `NotSupportedForLearner`, HTTP/2 PING
//!   keepalive, and gRFC A9 two-phase graceful `GOAWAY` drain.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures::FutureExt;
use http::{HeaderName, HeaderValue, Method, Request as HttpRequest, Uri};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use kvox_consensus::Clock;
use kvox_mvcc::{
    CommandResult, DeleteRangeCmd, KeyRange, PutCmd, RangeCmd, StateMachineCommand, TxnCmd,
};
use kvox_proto::etcdserverpb;
use prost::Message as ProstMessage;
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, watch as tokio_watch, Notify, OwnedSemaphorePermit};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{StreamExt, StreamMap};
use tonic::service::Routes;
use tonic::Status;
use tower_service::Service;

use crate::grpc::{map_node_err, GrpcService, PeerCertCn};
use crate::h2grpc::{
    admit_grpc_frame_prefix, encode_delete_output_into, encode_put_output_into,
    encode_range_output_into, encode_range_single_slice_into, encode_range_slices_into,
    encode_txn_output_into, is_learner_allowed_path, is_pre_append_retryable_err,
    is_read_retryable_err, ConnMetricsBatch, DeadlineBody, FastKvMethod, HttpProbeFn,
    LazyAdmissionState, INFLIGHT_ADMISSION_THRESHOLD_BYTES,
};
use crate::hpack::{
    encode_grpc_status_block, encode_hpack_table_size_update, encode_http_headers_block,
    encode_literal_header, encode_status_header, DecodedHeaders, HpackDecoder, HpackError,
    MethodKind, DEFAULT_HPACK_TABLE_SIZE, GRPC_OK_HEADERS_BLOCK, GRPC_OK_HEADERS_INDEXED,
    GRPC_OK_HEADERS_PRIME, GRPC_OK_PRIME_TABLE_BYTES, GRPC_OK_TRAILERS_BLOCK,
    GRPC_OK_TRAILERS_INDEXED, GRPC_OK_TRAILERS_PRIME,
};
use crate::node::{AuthCreds, KvoxNode, NodeError, NodeResult, ReadBatchSlot};
use crate::watch::{RegisterOutcome, Watcher, FILTER_NO_DELETE, FILTER_NO_PUT};

const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0x00;
const FRAME_HEADERS: u8 = 0x01;
const FRAME_PRIORITY: u8 = 0x02;
const FRAME_RST_STREAM: u8 = 0x03;
const FRAME_SETTINGS: u8 = 0x04;
const FRAME_PUSH_PROMISE: u8 = 0x05;
const FRAME_PING: u8 = 0x06;
const FRAME_GOAWAY: u8 = 0x07;
const FRAME_WINDOW_UPDATE: u8 = 0x08;
const FRAME_CONTINUATION: u8 = 0x09;

const FLAG_END_STREAM: u8 = 0x01;
const FLAG_ACK: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;

const ERR_NO_ERROR: u32 = 0x00;
const ERR_PROTOCOL_ERROR: u32 = 0x01;
const ERR_FLOW_CONTROL_ERROR: u32 = 0x03;
const ERR_STREAM_CLOSED: u32 = 0x05;
const ERR_FRAME_SIZE_ERROR: u32 = 0x06;
const ERR_REFUSED_STREAM: u32 = 0x07;
const ERR_COMPRESSION_ERROR: u32 = 0x09;
const ERR_ENHANCE_YOUR_CALM: u32 = 0x0b;

const MAX_CONCURRENT_STREAMS_PER_CONN: u32 = 2048;
const MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;
const INITIAL_STREAM_WINDOW_SIZE: u32 = 512 * 1024;
const INITIAL_CONN_WINDOW_SIZE: u32 = 2 * 1024 * 1024;
const MAX_H2_FRAME_SIZE: u32 = 16_384;
const DEFAULT_PEER_WINDOW_SIZE: i64 = 65_535;
const DEFAULT_PEER_MAX_FRAME_SIZE: usize = 16_384;
const MAX_H2_WINDOW: i64 = 0x7fff_ffff;
const MAX_CONTINUATION_FRAMES: u32 = 32;
const MAX_RAPID_RESETS_PER_WINDOW: u32 = 512;
const STREAM_CREDIT_LIMIT_BYTES: usize = 256 * 1024;

const H2_PREFACE_TIMEOUT: Duration = Duration::from_secs(10);
const H2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);
const CONN_DRAIN_TIMEOUT: Duration = Duration::from_millis(1_200);
const DRAIN_PHASE1_FALLBACK: Duration = Duration::from_millis(150);
const DRAIN_PING_OPAQUE: [u8; 8] = *b"KVOXDRN1";
const WATCH_FRAGMENT_BYTES: usize = 1_500_000;

#[inline]
fn write_frame_hdr(dst: &mut BytesMut, len: usize, ftype: u8, flags: u8, sid: u32) {
    dst.reserve(9 + len);
    dst.put_u8(((len >> 16) & 0xff) as u8);
    dst.put_u8(((len >> 8) & 0xff) as u8);
    dst.put_u8((len & 0xff) as u8);
    dst.put_u8(ftype);
    dst.put_u8(flags);
    dst.put_u32(sid & 0x7fff_ffff);
}

#[inline]
fn write_rst_stream(dst: &mut BytesMut, sid: u32, code: u32) {
    write_frame_hdr(dst, 4, FRAME_RST_STREAM, 0, sid);
    dst.put_u32(code);
}

#[inline]
fn write_goaway(dst: &mut BytesMut, last_sid: u32, code: u32) {
    write_frame_hdr(dst, 8, FRAME_GOAWAY, 0, 0);
    dst.put_u32(last_sid & 0x7fff_ffff);
    dst.put_u32(code);
}

#[inline]
fn write_window_update(dst: &mut BytesMut, sid: u32, inc: u32) {
    if inc == 0 {
        return;
    }
    write_frame_hdr(dst, 4, FRAME_WINDOW_UPDATE, 0, sid);
    dst.put_u32(inc & 0x7fff_ffff);
}

#[inline]
fn write_ping(dst: &mut BytesMut, ack: bool, opaque: [u8; 8]) {
    write_frame_hdr(dst, 8, FRAME_PING, if ack { FLAG_ACK } else { 0 }, 0);
    dst.put_slice(&opaque);
}

fn write_server_initial_settings(dst: &mut BytesMut) {
    // 5 settings * 6 bytes = 30 bytes
    write_frame_hdr(dst, 30, FRAME_SETTINGS, 0, 0);
    // 0x01 HEADER_TABLE_SIZE
    dst.put_u16(0x01);
    dst.put_u32(DEFAULT_HPACK_TABLE_SIZE as u32);
    // 0x03 MAX_CONCURRENT_STREAMS
    dst.put_u16(0x03);
    dst.put_u32(MAX_CONCURRENT_STREAMS_PER_CONN);
    // 0x04 INITIAL_WINDOW_SIZE
    dst.put_u16(0x04);
    dst.put_u32(INITIAL_STREAM_WINDOW_SIZE);
    // 0x05 MAX_FRAME_SIZE
    dst.put_u16(0x05);
    dst.put_u32(MAX_H2_FRAME_SIZE);
    // 0x06 MAX_HEADER_LIST_SIZE
    dst.put_u16(0x06);
    dst.put_u32(MAX_HEADER_LIST_SIZE);

    // Raise connection receive window from default 65,535 to 2 MiB.
    let conn_inc = INITIAL_CONN_WINDOW_SIZE.saturating_sub(65_535);
    write_window_update(dst, 0, conn_inc);
}

/// Flow-control backpressure credit shared between a streaming response task (`Watch` or
/// `tonic::Routes`) and the connection loop.
struct StreamSendCredit {
    queued_bytes: AtomicUsize,
    closed: AtomicBool,
    notify: Notify,
}

impl StreamSendCredit {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            queued_bytes: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        })
    }

    async fn wait_for_space(&self) -> bool {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return false;
            }
            if self.queued_bytes.load(Ordering::Acquire) < STREAM_CREDIT_LIMIT_BYTES {
                return true;
            }
            let notified = self.notify.notified();
            if self.closed.load(Ordering::Acquire) {
                return false;
            }
            if self.queued_bytes.load(Ordering::Acquire) < STREAM_CREDIT_LIMIT_BYTES {
                return true;
            }
            notified.await;
        }
    }

    #[inline]
    fn add_queued(&self, n: usize) {
        self.queued_bytes.fetch_add(n, Ordering::Release);
    }

    #[inline]
    fn release(&self, n: usize) {
        let prev = self.queued_bytes.fetch_sub(n, Ordering::AcqRel);
        if prev >= STREAM_CREDIT_LIMIT_BYTES && prev.saturating_sub(n) < STREAM_CREDIT_LIMIT_BYTES {
            self.notify.notify_one();
        }
    }

    #[inline]
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
}

/// Outbound messages pushed from async background tasks (`Watch`, `tonic::Routes`, fallback KV)
/// into the single-owner HTTP/2 connection loop.
enum BridgeOutMsg {
    /// Complete unary gRPC response frame (`[0, len32, protobuf]`) with static 200 OK + status 0.
    GrpcUnaryOk { sid: u32, frame: Bytes },
    /// Complete Trailers-Only gRPC error status.
    GrpcStatusOnly { sid: u32, status: Status },
    /// Explicit response HEADERS block (e.g., streaming start or `tonic` response).
    Headers {
        sid: u32,
        block: Bytes,
        end_stream: bool,
    },
    /// Streaming DATA payload chunk (counted against `StreamSendCredit`).
    Data {
        sid: u32,
        data: Bytes,
        end_stream: bool,
    },
    /// Trailing HEADERS block (always sets `END_STREAM | END_HEADERS`).
    Trailers { sid: u32, block: Bytes },
}

/// Request body adapter feeding streaming HTTP/2 DATA chunks to `tonic::service::Routes`.
struct ChannelRequestBody {
    rx: mpsc::Receiver<Result<Bytes, Status>>,
    done: bool,
}

impl HttpBody for ChannelRequestBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.done = true;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(b))) => Poll::Ready(Some(Ok(Frame::data(b)))),
            Poll::Ready(Some(Err(st))) => {
                self.done = true;
                Poll::Ready(Some(Err(st)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }
}

/// Zero-channel request body for unary bridged RPCs whose complete body already arrived.
struct OnceRequestBody {
    data: Option<Bytes>,
}

impl HttpBody for OnceRequestBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.data.take() {
            Some(b) if !b.is_empty() => Poll::Ready(Some(Ok(Frame::data(b)))),
            _ => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.data.as_ref().is_none_or(Bytes::is_empty)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RecvState {
    Open,
    HalfClosedRemote,
}

enum StreamMode {
    /// Accumulating unary KV fast-path request body.
    FastKv {
        method: FastKvMethod,
        auth_token: Option<Arc<str>>,
        buf: BytesMut,
        permits: SmallVec<[OwnedSemaphorePermit; 4]>,
        acquired_bytes: usize,
        expected_total: Option<usize>,
    },
    /// HTTP/2 GET/HEAD/probe waiting for `END_STREAM` (strict RFC 7540 §5.1/8.1 compliance!).
    HttpProbe { method: MethodKind, path: String },
    /// Native direct Watch bidirectional stream (zero `BoxBody`).
    NativeWatch {
        in_tx: mpsc::Sender<Bytes>,
        credit: Arc<StreamSendCredit>,
    },
    /// Bridged `tonic::service::Routes` stream (gzip, RangeStream, LeaseKeepAlive, admin RPCs).
    TonicBridge {
        in_tx: Option<mpsc::Sender<Result<Bytes, Status>>>,
        is_client_stream: bool,
        permits: SmallVec<[OwnedSemaphorePermit; 4]>,
        acquired_bytes: usize,
        credit: Arc<StreamSendCredit>,
    },
    /// Request fully received; awaiting async ReadIndex / Raft Write / fallback / Watch / bridge response.
    AwaitingResponse {
        credit: Option<Arc<StreamSendCredit>>,
    },
}

struct H2Stream {
    recv_state: RecvState,
    send_window: i64,
    recv_window: i64,
    recv_unacked: u32,
    content_length: Option<u64>,
    body_bytes: u64,
    rpc_t0: Instant,
    deadline: Option<tokio::time::Instant>,
    mode: StreamMode,
}

/// Zero-HashMap stack slot for the 99.9% unary fast-path case where `HEADERS(sid)` is immediately
/// followed by `DATA(sid, END_STREAM)` in the same TCP/TLS read!
struct InlinePendingStream {
    sid: u32,
    method: FastKvMethod,
    auth_token: Option<Arc<str>>,
    content_length: Option<u64>,
    rpc_t0: Instant,
    deadline: Option<tokio::time::Instant>,
}

/// Active `CONTINUATION` header block assembly state.
struct ContinuationState {
    sid: u32,
    end_stream: bool,
    is_trailer: bool,
    buf: BytesMut,
    frames: u32,
}

enum PendingSendEnd {
    None,
    EndStreamEmpty,
    GrpcOkTrailers,
    CustomTrailers(Bytes),
}

struct PendingSendChunk {
    data: Bytes,
    end: PendingSendEnd,
}

struct PendingSendStream {
    chunks: VecDeque<PendingSendChunk>,
    credit: Option<Arc<StreamSendCredit>>,
}

struct FallbackKvReq {
    method: FastKvMethod,
    payload: Bytes,
    creds: AuthCreds,
}

enum PendingReadKind {
    SingleKey {
        key: SmallVec<[u8; 64]>,
        keys_only: bool,
    },
    Range {
        cmd: RangeCmd,
        keys_only: bool,
    },
    ReadOnlyTxn {
        cmd: TxnCmd,
    },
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

struct PendingReadBatch {
    stage: PendingReadStage,
    items: SmallVec<[StagedBatchRead; 16]>,
    has_deadlines: bool,
    is_follower_read: bool,
}

struct StagedBatchRead {
    sid: u32,
    kind: PendingReadKind,
    /// `None` on the zero-alloc `SingleKey` hot path; lazily encoded from `kind` only on the rare
    /// leadership-change fallback path.
    fallback_payload: Option<Bytes>,
    fallback_method: FastKvMethod,
    creds: AuthCreds,
    permits: SmallVec<[OwnedSemaphorePermit; 4]>,
    rpc_t0: Instant,
    deadline: Option<tokio::time::Instant>,
}

impl StagedBatchRead {
    fn into_fallback_parts(self) -> (FallbackKvReq, SmallVec<[OwnedSemaphorePermit; 4]>) {
        let payload = match self.fallback_payload {
            Some(p) => p,
            None => match self.kind {
                PendingReadKind::SingleKey { key, keys_only } => {
                    let req = etcdserverpb::RangeRequest {
                        key: Bytes::copy_from_slice(&key),
                        keys_only,
                        ..Default::default()
                    };
                    Bytes::from(req.encode_to_vec())
                }
                _ => Bytes::new(),
            },
        };
        (
            FallbackKvReq {
                method: self.fallback_method,
                payload,
                creds: self.creds,
            },
            self.permits,
        )
    }
}

struct PendingH2Write {
    fallback_req: FallbackKvReq,
    rpc_t0: Instant,
    deadline: Option<tokio::time::Instant>,
    _permits: SmallVec<[OwnedSemaphorePermit; 4]>,
}

/// Fixed-size zero-alloc ring tracking recently opened-then-closed stream IDs so RFC 7540 §5.1
/// accurately distinguishes `Closed` streams (`STREAM_CLOSED`) from skipped idle stream IDs
/// (`PROTOCOL_ERROR`) without heap growth.
struct ClosedStreamRing {
    ids: [u32; 64],
    idx: usize,
}

impl ClosedStreamRing {
    fn new() -> Self {
        Self {
            ids: [0; 64],
            idx: 0,
        }
    }

    #[inline]
    fn record(&mut self, sid: u32) {
        self.ids[self.idx & 63] = sid;
        self.idx = self.idx.wrapping_add(1);
    }

    #[inline]
    fn contains(&self, sid: u32) -> bool {
        sid != 0 && self.ids.contains(&sid)
    }
}

/// Connection-owned HTTP/2 state manipulated synchronously with zero mutexes.
struct H2ConnState {
    hpack: HpackDecoder,
    decoded: DecodedHeaders,
    write_buf: BytesMut,
    enc_buf: BytesMut,
    hdr_enc_buf: BytesMut,
    last_client_stream_id: u32,
    active_max_recv_frame_size: usize,
    peer_initial_window_size: i64,
    peer_max_frame_size: usize,
    peer_header_table_size: u32,
    hpack_primed: bool,
    pending_enc_table_size_update: Option<u32>,
    conn_send_window: i64,
    conn_recv_window: i64,
    conn_recv_unacked: u32,
    expect_initial_settings: bool,
    continuation: Option<ContinuationState>,
    inline_hdr: Option<InlinePendingStream>,
    streams: FxHashMap<u32, H2Stream>,
    pending_sends: FxHashMap<u32, PendingSendStream>,
    send_order: VecDeque<u32>,
    closed_ring: ClosedStreamRing,
    /// Streams terminated early by the server (Trailers-Only + `RST_STREAM(NO_ERROR)`,
    /// RFC 7540 §8.1): subsequent already-in-flight `DATA` frames are silently drained with
    /// connection flow-control accounting instead of killing the HTTP/2 connection!
    server_reset_ring: ClosedStreamRing,
    pending_reads: VecDeque<PendingReadBatch>,
    pending_writes: FxHashMap<u32, PendingH2Write>,
    staged_batch_reads: SmallVec<[StagedBatchRead; 16]>,
    metrics_batch: ConnMetricsBatch,
    rapid_reset_count: u32,
    rapid_reset_window_start: Instant,
    rapid_reset_rejected: bool,
    reported_active_streams: usize,
    fatal_goaway: Option<u32>,
    draining: bool,
    drain_phase2_sent: bool,
    drain_last_sid: u32,
    pong_received: bool,
    drain_pong_received: bool,
}

impl H2ConnState {
    fn new() -> Self {
        let mut write_buf = BytesMut::with_capacity(64 * 1024);
        write_server_initial_settings(&mut write_buf);
        Self {
            hpack: HpackDecoder::new(DEFAULT_HPACK_TABLE_SIZE),
            decoded: DecodedHeaders::default(),
            write_buf,
            enc_buf: BytesMut::with_capacity(4096),
            hdr_enc_buf: BytesMut::with_capacity(512),
            last_client_stream_id: 0,
            // RFC 7540 §6.5: Peer may only send frames > 16,384 bytes AFTER acknowledging our
            // advertised SETTINGS_MAX_FRAME_SIZE via SETTINGS(ACK)!
            active_max_recv_frame_size: DEFAULT_PEER_MAX_FRAME_SIZE,
            peer_initial_window_size: DEFAULT_PEER_WINDOW_SIZE,
            peer_max_frame_size: DEFAULT_PEER_MAX_FRAME_SIZE,
            peer_header_table_size: DEFAULT_HPACK_TABLE_SIZE as u32,
            hpack_primed: false,
            pending_enc_table_size_update: None,
            conn_send_window: DEFAULT_PEER_WINDOW_SIZE,
            conn_recv_window: INITIAL_CONN_WINDOW_SIZE as i64,
            conn_recv_unacked: 0,
            expect_initial_settings: true,
            continuation: None,
            inline_hdr: None,
            streams: FxHashMap::default(),
            pending_sends: FxHashMap::default(),
            send_order: VecDeque::with_capacity(32),
            closed_ring: ClosedStreamRing::new(),
            server_reset_ring: ClosedStreamRing::new(),
            pending_reads: VecDeque::with_capacity(4),
            pending_writes: FxHashMap::default(),
            staged_batch_reads: SmallVec::new(),
            metrics_batch: ConnMetricsBatch::default(),
            rapid_reset_count: 0,
            rapid_reset_window_start: Instant::now(),
            rapid_reset_rejected: false,
            reported_active_streams: 0,
            fatal_goaway: None,
            draining: false,
            drain_phase2_sent: false,
            drain_last_sid: u32::MAX,
            pong_received: false,
            drain_pong_received: false,
        }
    }

    #[inline]
    fn fail_connection(&mut self, code: u32) {
        if self.fatal_goaway.is_none() {
            self.fatal_goaway = Some(code);
            write_goaway(&mut self.write_buf, self.last_client_stream_id, code);
        }
    }

    #[inline]
    fn close_stream_state(&mut self, sid: u32) {
        if !self.streams.is_empty() {
            if let Some(st) = self.streams.remove(&sid) {
                match st.mode {
                    StreamMode::NativeWatch { credit, .. }
                    | StreamMode::TonicBridge { credit, .. } => credit.close(),
                    StreamMode::AwaitingResponse {
                        credit: Some(credit),
                    } => credit.close(),
                    _ => {}
                }
            }
        }
        if !self.pending_sends.is_empty() {
            if let Some(ps) = self.pending_sends.remove(&sid) {
                if let Some(credit) = ps.credit {
                    credit.close();
                }
            }
        }
        if !self.pending_writes.is_empty() {
            self.pending_writes.remove(&sid);
        }
        if !self.pending_reads.is_empty() {
            for batch in &mut self.pending_reads {
                if let Some(pos) = batch.items.iter().position(|r| r.sid == sid) {
                    batch.items.remove(pos);
                    break;
                }
            }
            while self
                .pending_reads
                .front()
                .is_some_and(|b| b.items.is_empty())
            {
                self.pending_reads.pop_front();
            }
        }
        self.closed_ring.record(sid);
    }

    #[inline]
    fn send_rst_and_close(&mut self, sid: u32, code: u32) {
        write_rst_stream(&mut self.write_buf, sid, code);
        self.close_stream_state(sid);
    }

    #[inline]
    fn open_stream_count(&self) -> usize {
        self.streams.len() + usize::from(self.inline_hdr.is_some())
    }

    #[inline]
    fn promote_inline_hdr(&mut self) {
        if let Some(ih) = self.inline_hdr.take() {
            self.streams.insert(
                ih.sid,
                H2Stream {
                    recv_state: RecvState::Open,
                    send_window: self.peer_initial_window_size,
                    recv_window: INITIAL_STREAM_WINDOW_SIZE as i64,
                    recv_unacked: 0,
                    content_length: ih.content_length,
                    body_bytes: 0,
                    rpc_t0: ih.rpc_t0,
                    deadline: ih.deadline,
                    mode: StreamMode::FastKv {
                        method: ih.method,
                        auth_token: ih.auth_token,
                        buf: BytesMut::new(),
                        permits: SmallVec::new(),
                        acquired_bytes: 0,
                        expected_total: None,
                    },
                },
            );
        }
    }

    #[inline]
    fn ack_conn_recv(&mut self, len: u32) {
        self.conn_recv_unacked = self.conn_recv_unacked.saturating_add(len);
        if self.conn_recv_unacked >= INITIAL_CONN_WINDOW_SIZE / 2 {
            let inc = self.conn_recv_unacked;
            self.conn_recv_unacked = 0;
            self.conn_recv_window += inc as i64;
            write_window_update(&mut self.write_buf, 0, inc);
        }
    }

    /// Writes a Trailers-Only gRPC error response and closes the stream.
    fn send_grpc_status(&mut self, sid: u32, status: &Status) {
        self.hdr_enc_buf.clear();
        encode_grpc_status_block(&mut self.hdr_enc_buf, status, true);
        self.write_header_block_frames(sid, &self.hdr_enc_buf.clone(), true);
        self.close_stream_state(sid);
    }

    /// RFC 7540 §8.1 early stream rejection: writes Trailers-Only gRPC error response +
    /// `RST_STREAM(NO_ERROR)` and records `sid` in `server_reset_ring` so already-in-flight
    /// client `DATA` frames drain cleanly without triggering `ERR_STREAM_CLOSED` GOAWAY!
    fn send_grpc_status_abort_open(&mut self, sid: u32, status: &Status) {
        self.hdr_enc_buf.clear();
        encode_grpc_status_block(&mut self.hdr_enc_buf, status, true);
        self.write_header_block_frames(sid, &self.hdr_enc_buf.clone(), true);
        write_rst_stream(&mut self.write_buf, sid, ERR_NO_ERROR);
        self.close_stream_state(sid);
        self.server_reset_ring.record(sid);
    }

    /// Writes a header block as `HEADERS` (+ `CONTINUATION` if > `peer_max_frame_size`),
    /// prepending any pending RFC 7541 §6.3 Dynamic Table Size Update if required.
    fn write_header_block_frames(&mut self, sid: u32, block: &[u8], end_stream: bool) {
        let mut prefix_buf = BytesMut::new();
        let effective: &[u8] = if let Some(new_sz) = self.pending_enc_table_size_update.take() {
            prefix_buf.reserve(8 + block.len());
            encode_hpack_table_size_update(&mut prefix_buf, new_sz);
            prefix_buf.put_slice(block);
            &prefix_buf
        } else {
            block
        };
        let max_f = self.peer_max_frame_size.max(DEFAULT_PEER_MAX_FRAME_SIZE);
        let es_flag = if end_stream { FLAG_END_STREAM } else { 0 };
        if effective.len() <= max_f {
            write_frame_hdr(
                &mut self.write_buf,
                effective.len(),
                FRAME_HEADERS,
                FLAG_END_HEADERS | es_flag,
                sid,
            );
            self.write_buf.put_slice(effective);
            return;
        }
        write_frame_hdr(&mut self.write_buf, max_f, FRAME_HEADERS, es_flag, sid);
        self.write_buf.put_slice(&effective[..max_f]);
        let mut off = max_f;
        while off < effective.len() {
            let take = (effective.len() - off).min(max_f);
            let flags = if off + take == effective.len() {
                FLAG_END_HEADERS
            } else {
                0
            };
            write_frame_hdr(&mut self.write_buf, take, FRAME_CONTINUATION, flags, sid);
            self.write_buf.put_slice(&effective[off..off + take]);
            off += take;
        }
    }

    #[inline]
    fn grpc_ok_headers_slice(&self) -> &'static [u8] {
        if self.hpack_primed {
            GRPC_OK_HEADERS_INDEXED
        } else {
            GRPC_OK_HEADERS_BLOCK
        }
    }

    #[inline]
    fn grpc_ok_trailers_slice(&self) -> &'static [u8] {
        if self.hpack_primed {
            GRPC_OK_TRAILERS_INDEXED
        } else {
            GRPC_OK_TRAILERS_BLOCK
        }
    }

    /// Zero-allocation fast-path emitter for a unary gRPC OK response already encoded into
    /// `self.enc_buf` (`[0, len32, protobuf]`).
    ///
    /// Streams single-frame OR multi-frame (`> peer_max_frame_size`, e.g. 50 KiB K8s `LIST`)
    /// `HEADERS + DATA* + TRAILERS` straight into `self.write_buf` whenever send window allows
    /// with ZERO `BytesMut::split().freeze()` allocation and 3-byte total indexed HPACK framing!
    #[inline]
    fn send_enc_buf_grpc_unary(&mut self, sid: u32) {
        let frame_len = self.enc_buf.len();
        let stream_win = if self.streams.is_empty() {
            self.peer_initial_window_size
        } else {
            self.streams
                .get(&sid)
                .map_or(self.peer_initial_window_size, |s| s.send_window)
        };
        let avail = self.conn_send_window.min(stream_win).max(0) as usize;
        if frame_len <= avail && self.pending_sends.is_empty() {
            if let Some(new_sz) = self.pending_enc_table_size_update.take() {
                // Flush RFC 7541 §6.3 dynamic table size update prefix before header block.
                let hdr_blk = self.grpc_ok_headers_slice();
                let mut tmp = BytesMut::with_capacity(8 + hdr_blk.len());
                encode_hpack_table_size_update(&mut tmp, new_sz);
                tmp.put_slice(hdr_blk);
                write_frame_hdr(
                    &mut self.write_buf,
                    tmp.len(),
                    FRAME_HEADERS,
                    FLAG_END_HEADERS,
                    sid,
                );
                self.write_buf.put_slice(&tmp);
                write_data_chunks_into(
                    &mut self.write_buf,
                    self.peer_max_frame_size,
                    sid,
                    &self.enc_buf,
                    false,
                );
                let trl_blk = self.grpc_ok_trailers_slice();
                write_frame_hdr(
                    &mut self.write_buf,
                    trl_blk.len(),
                    FRAME_HEADERS,
                    FLAG_END_STREAM | FLAG_END_HEADERS,
                    sid,
                );
                self.write_buf.put_slice(trl_blk);
            } else {
                let (hdr_blk, trl_blk) = if self.hpack_primed {
                    (GRPC_OK_HEADERS_INDEXED, GRPC_OK_TRAILERS_INDEXED)
                } else if self.peer_header_table_size >= GRPC_OK_PRIME_TABLE_BYTES {
                    // Atomically prime peer's dynamic table with `content-type: application/grpc`
                    // (dyn 63) and `grpc-status: 0` (dyn 62) in one indivisible frame sequence!
                    self.hpack_primed = true;
                    (GRPC_OK_HEADERS_PRIME, GRPC_OK_TRAILERS_PRIME)
                } else {
                    (GRPC_OK_HEADERS_BLOCK, GRPC_OK_TRAILERS_BLOCK)
                };
                write_frame_hdr(
                    &mut self.write_buf,
                    hdr_blk.len(),
                    FRAME_HEADERS,
                    FLAG_END_HEADERS,
                    sid,
                );
                self.write_buf.put_slice(hdr_blk);
                if frame_len <= self.peer_max_frame_size {
                    write_frame_hdr(&mut self.write_buf, frame_len, FRAME_DATA, 0, sid);
                    self.write_buf.put_slice(&self.enc_buf);
                } else {
                    write_data_chunks_into(
                        &mut self.write_buf,
                        self.peer_max_frame_size,
                        sid,
                        &self.enc_buf,
                        false,
                    );
                }
                write_frame_hdr(
                    &mut self.write_buf,
                    trl_blk.len(),
                    FRAME_HEADERS,
                    FLAG_END_STREAM | FLAG_END_HEADERS,
                    sid,
                );
                self.write_buf.put_slice(trl_blk);
            }
            self.conn_send_window -= frame_len as i64;
            self.enc_buf.clear();
            if self.enc_buf.capacity() > 128 * 1024 {
                self.enc_buf = BytesMut::with_capacity(4096);
            }
            self.close_stream_state(sid);
            return;
        }
        let frame = self.enc_buf.split().freeze();
        self.send_bytes_grpc_unary(sid, frame);
    }

    /// Flow-controlled emitter for a unary gRPC OK response `Bytes`.
    fn send_bytes_grpc_unary(&mut self, sid: u32, frame: Bytes) {
        // Always emit response HEADERS first (respecting any pending table size update).
        let hdr_blk = self.grpc_ok_headers_slice();
        self.write_header_block_frames(sid, hdr_blk, false);

        // Ensure stream entry exists if we need to queue remainder for flow control.
        let stream_win = if self.streams.is_empty() {
            self.peer_initial_window_size
        } else {
            self.streams
                .get(&sid)
                .map_or(self.peer_initial_window_size, |s| s.send_window)
        };
        let avail = self.conn_send_window.min(stream_win).max(0) as usize;

        if frame.len() <= avail && !self.pending_sends.contains_key(&sid) {
            self.write_data_chunks(sid, &frame, false);
            self.conn_send_window -= frame.len() as i64;
            let trl_blk = self.grpc_ok_trailers_slice();
            self.write_header_block_frames(sid, trl_blk, true);
            self.close_stream_state(sid);
            return;
        }

        // Ensure stream exists in `self.streams` so peer `WINDOW_UPDATE(sid)` updates its window!
        let st = self.streams.entry(sid).or_insert_with(|| H2Stream {
            recv_state: RecvState::HalfClosedRemote,
            send_window: self.peer_initial_window_size,
            recv_window: INITIAL_STREAM_WINDOW_SIZE as i64,
            recv_unacked: 0,
            content_length: None,
            body_bytes: 0,
            rpc_t0: Instant::now(),
            deadline: None,
            mode: StreamMode::AwaitingResponse { credit: None },
        });
        let send_now = frame
            .len()
            .min(self.conn_send_window.min(st.send_window).max(0) as usize);
        if send_now > 0 {
            self.write_data_chunks(sid, &frame[..send_now], false);
            self.conn_send_window -= send_now as i64;
            if let Some(s) = self.streams.get_mut(&sid) {
                s.send_window -= send_now as i64;
            }
        }
        let rem = frame.slice(send_now..);
        if rem.is_empty() {
            let trl_blk = self.grpc_ok_trailers_slice();
            self.write_header_block_frames(sid, trl_blk, true);
            self.close_stream_state(sid);
        } else {
            self.enqueue_pending_send(
                sid,
                PendingSendChunk {
                    data: rem,
                    end: PendingSendEnd::GrpcOkTrailers,
                },
                None,
            );
        }
    }

    #[inline]
    fn write_data_chunks(&mut self, sid: u32, data: &[u8], end_stream: bool) {
        write_data_chunks_into(
            &mut self.write_buf,
            self.peer_max_frame_size,
            sid,
            data,
            end_stream,
        );
    }

    fn enqueue_pending_send(
        &mut self,
        sid: u32,
        chunk: PendingSendChunk,
        credit: Option<Arc<StreamSendCredit>>,
    ) {
        let is_new = !self.pending_sends.contains_key(&sid);
        let entry = self
            .pending_sends
            .entry(sid)
            .or_insert_with(|| PendingSendStream {
                chunks: VecDeque::with_capacity(4),
                credit: credit.clone(),
            });
        if entry.credit.is_none() && credit.is_some() {
            entry.credit = credit;
        }
        entry.chunks.push_back(chunk);
        if is_new {
            self.send_order.push_back(sid);
        }
    }

    /// Sends streaming DATA (from `Watch`, `tonic::Routes`, or HTTP/2 GET probe) honoring strict
    /// RFC 7540 connection & stream send windows, releasing `StreamSendCredit` as bytes hit `write_buf`.
    fn send_stream_data(&mut self, sid: u32, data: Bytes, end_stream: bool) {
        let Some(st) = self.streams.get(&sid) else {
            return;
        };
        let credit = match &st.mode {
            StreamMode::NativeWatch { credit, .. } | StreamMode::TonicBridge { credit, .. } => {
                Some(Arc::clone(credit))
            }
            StreamMode::AwaitingResponse { credit } => credit.clone(),
            _ => None,
        };
        if self.pending_sends.contains_key(&sid) {
            let end = if end_stream {
                PendingSendEnd::EndStreamEmpty
            } else {
                PendingSendEnd::None
            };
            self.enqueue_pending_send(sid, PendingSendChunk { data, end }, credit);
            return;
        }
        let avail = self.conn_send_window.min(st.send_window).max(0) as usize;
        if data.len() <= avail {
            let len = data.len();
            self.write_data_chunks(sid, &data, end_stream);
            self.conn_send_window -= len as i64;
            if let Some(s) = self.streams.get_mut(&sid) {
                s.send_window -= len as i64;
            }
            if let Some(ref c) = credit {
                if len > 0 {
                    c.release(len);
                }
            }
            if end_stream {
                self.close_stream_state(sid);
            }
        } else {
            let send_now = avail;
            if send_now > 0 {
                self.write_data_chunks(sid, &data[..send_now], false);
                self.conn_send_window -= send_now as i64;
                if let Some(s) = self.streams.get_mut(&sid) {
                    s.send_window -= send_now as i64;
                }
                if let Some(ref c) = credit {
                    c.release(send_now);
                }
            }
            let rem = data.slice(send_now..);
            let end = if end_stream {
                PendingSendEnd::EndStreamEmpty
            } else {
                PendingSendEnd::None
            };
            self.enqueue_pending_send(sid, PendingSendChunk { data: rem, end }, credit);
        }
    }

    fn send_stream_trailers(&mut self, sid: u32, block: Bytes) {
        if !self.streams.contains_key(&sid) {
            return;
        }
        if let Some(ps) = self.pending_sends.get_mut(&sid) {
            ps.chunks.push_back(PendingSendChunk {
                data: Bytes::new(),
                end: PendingSendEnd::CustomTrailers(block),
            });
            return;
        }
        self.write_header_block_frames(sid, &block, true);
        self.close_stream_state(sid);
    }

    /// Drains queued flow-controlled sends whenever `WINDOW_UPDATE` or `SETTINGS` adds credit.
    fn drain_pending_sends(&mut self) {
        let mut rounds = self.send_order.len();
        while rounds > 0 && self.conn_send_window > 0 {
            rounds -= 1;
            let Some(sid) = self.send_order.pop_front() else {
                break;
            };
            let Some(mut ps) = self.pending_sends.remove(&sid) else {
                continue;
            };
            let Some(stream_win) = self.streams.get(&sid).map(|s| s.send_window) else {
                if let Some(c) = ps.credit {
                    c.close();
                }
                continue;
            };

            let mut cur_stream_win = stream_win;
            let mut stream_finished = false;
            while let Some(front) = ps.chunks.front_mut() {
                if front.data.is_empty() {
                    let Some(done_chunk) = ps.chunks.pop_front() else {
                        break;
                    };
                    match done_chunk.end {
                        PendingSendEnd::None => {}
                        PendingSendEnd::EndStreamEmpty => {
                            write_frame_hdr(
                                &mut self.write_buf,
                                0,
                                FRAME_DATA,
                                FLAG_END_STREAM,
                                sid,
                            );
                            stream_finished = true;
                            break;
                        }
                        PendingSendEnd::GrpcOkTrailers => {
                            let trl_blk = self.grpc_ok_trailers_slice();
                            self.write_header_block_frames(sid, trl_blk, true);
                            stream_finished = true;
                            break;
                        }
                        PendingSendEnd::CustomTrailers(blk) => {
                            self.write_header_block_frames(sid, &blk, true);
                            stream_finished = true;
                            break;
                        }
                    }
                    continue;
                }
                let avail = self.conn_send_window.min(cur_stream_win).max(0) as usize;
                if avail == 0 {
                    break;
                }
                let take = front.data.len().min(avail);
                let is_chunk_done = take == front.data.len();
                let end_on_data =
                    is_chunk_done && matches!(front.end, PendingSendEnd::EndStreamEmpty);
                let slice = front.data.split_to(take);
                self.write_data_chunks(sid, &slice, end_on_data);
                self.conn_send_window -= take as i64;
                cur_stream_win -= take as i64;
                if let Some(ref c) = ps.credit {
                    c.release(take);
                }
                if is_chunk_done {
                    let Some(done_chunk) = ps.chunks.pop_front() else {
                        break;
                    };
                    match done_chunk.end {
                        PendingSendEnd::None => {}
                        PendingSendEnd::EndStreamEmpty => {
                            stream_finished = true;
                            break;
                        }
                        PendingSendEnd::GrpcOkTrailers => {
                            let trl_blk = self.grpc_ok_trailers_slice();
                            self.write_header_block_frames(sid, trl_blk, true);
                            stream_finished = true;
                            break;
                        }
                        PendingSendEnd::CustomTrailers(blk) => {
                            self.write_header_block_frames(sid, &blk, true);
                            stream_finished = true;
                            break;
                        }
                    }
                }
            }

            if stream_finished {
                self.close_stream_state(sid);
            } else {
                if let Some(s) = self.streams.get_mut(&sid) {
                    s.send_window = cur_stream_win;
                }
                if !ps.chunks.is_empty() {
                    self.pending_sends.insert(sid, ps);
                    self.send_order.push_back(sid);
                }
            }
        }
    }

    fn apply_bridge_out(&mut self, msg: BridgeOutMsg) {
        match msg {
            BridgeOutMsg::GrpcUnaryOk { sid, frame } => {
                if !self.closed_ring.contains(sid) {
                    self.send_bytes_grpc_unary(sid, frame);
                }
            }
            BridgeOutMsg::GrpcStatusOnly { sid, status } => {
                if !self.closed_ring.contains(sid) {
                    self.send_grpc_status(sid, &status);
                }
            }
            BridgeOutMsg::Headers {
                sid,
                block,
                end_stream,
            } => {
                if self.streams.contains_key(&sid) {
                    self.write_header_block_frames(sid, &block, end_stream);
                    if end_stream {
                        self.close_stream_state(sid);
                    }
                }
            }
            BridgeOutMsg::Data {
                sid,
                data,
                end_stream,
            } => {
                self.send_stream_data(sid, data, end_stream);
            }
            BridgeOutMsg::Trailers { sid, block } => {
                self.send_stream_trailers(sid, block);
            }
        }
    }
}

#[inline]
fn write_data_chunks_into(
    write_buf: &mut BytesMut,
    peer_max_frame_size: usize,
    sid: u32,
    mut data: &[u8],
    end_stream: bool,
) {
    if data.is_empty() {
        if end_stream {
            write_frame_hdr(write_buf, 0, FRAME_DATA, FLAG_END_STREAM, sid);
        }
        return;
    }
    let max_f = peer_max_frame_size.max(DEFAULT_PEER_MAX_FRAME_SIZE);
    while !data.is_empty() {
        let take = data.len().min(max_f);
        let is_last = take == data.len();
        let flags = if end_stream && is_last {
            FLAG_END_STREAM
        } else {
            0
        };
        write_frame_hdr(write_buf, take, FRAME_DATA, flags, sid);
        write_buf.put_slice(&data[..take]);
        data = &data[take..];
    }
}

/// Serves one full-duplex RFC 7540/7541 HTTP/2 connection with zero mutexes and batched writes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_h2_connection<S>(
    mut stream: S,
    preface_already_read: bool,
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
    // 1. Validate client connection preface (RFC 7540 §3.5) when not already consumed by demux.
    if !preface_already_read {
        let mut preface = [0u8; 24];
        match tokio::time::timeout(H2_PREFACE_TIMEOUT, stream.read_exact(&mut preface)).await {
            Ok(Ok(_)) if preface == *H2_CLIENT_PREFACE => {}
            _ => {
                tracing::debug!(%remote, "invalid or timed-out HTTP/2 client preface");
                return;
            }
        }
    }

    let mut st = H2ConnState::new();
    struct H2ActiveConnMetricGuard(Arc<crate::metrics::ServerMetrics>);
    impl Drop for H2ActiveConnMetricGuard {
        fn drop(&mut self) {
            self.0.h2_active_connections.fetch_sub(1, Ordering::Relaxed);
        }
    }
    node.metrics
        .h2_active_connections
        .fetch_add(1, Ordering::Relaxed);
    let _h2_conn_guard = H2ActiveConnMetricGuard(Arc::clone(&node.metrics));
    let mut read_buf = BytesMut::with_capacity(32 * 1024);
    let mut read_scratch = vec![0u8; 64 * 1024];
    let mut write_flushing = false;

    let (write_done_tx, mut write_done_rx) = mpsc::channel::<(u32, u64, NodeResult<CommandResult>)>(
        MAX_CONCURRENT_STREAMS_PER_CONN as usize,
    );
    let (bridge_out_tx, mut bridge_out_rx) = mpsc::channel::<BridgeOutMsg>(512);
    let mut applied_rx = node.subscribe_applied();

    let mut ping_interval = tokio::time::interval(H2_KEEPALIVE_INTERVAL);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let _ = ping_interval.tick().await;
    let mut pending_pong_deadline: Option<tokio::time::Instant> = None;

    let mut drain_phase1_deadline: Option<tokio::time::Instant> = None;
    let mut drain_deadline: Option<tokio::time::Instant> = None;

    if *shutdown.borrow() {
        st.draining = true;
        write_goaway(&mut st.write_buf, 0x7fff_ffff, ERR_NO_ERROR);
        write_ping(&mut st.write_buf, false, DRAIN_PING_OPAQUE);
        let now_i = tokio::time::Instant::now();
        drain_phase1_deadline = Some(now_i + DRAIN_PHASE1_FALLBACK);
        drain_deadline = Some(now_i + CONN_DRAIN_TIMEOUT);
    }

    let cluster_id = node.cfg.cluster_id;
    let member_id = node.cfg.node_id;

    enum LoopEvent {
        Shutdown,
        DrainPhase1Timeout,
        DrainTimeout,
        ReadProcessed,
        ConnClosed,
        ConnError(io::Error),
        WriteDone(u32, u64, NodeResult<CommandResult>),
        BridgeOut(BridgeOutMsg),
        ReadSlotReady,
        AppliedAdvanced,
        DeadlineTick,
        PingTick,
        PongTimeout,
    }

    loop {
        // 1. Resolve any `pending_reads` whose `ReadBatchSlot` or `applied_index` is ready!
        if !st.pending_reads.is_empty() {
            resolve_pending_reads(&mut st, &node, &svc, &bridge_out_tx, cluster_id, member_id);
        }

        // 2. Drain any flow-controlled pending sends if connection window allows.
        if !st.pending_sends.is_empty() && st.conn_send_window > 0 {
            st.drain_pending_sends();
        }

        // 3. Flush batched Prometheus metrics every 64 RPCs (or right before I/O sleep) to
        //    eliminate cross-core atomic cache-line bouncing at 900k–1M+ QPS.
        if st.metrics_batch.pending_ops() >= 64 {
            st.metrics_batch.flush(&node.metrics);
        }
        let cur_streams = st.streams.len();
        if cur_streams != st.reported_active_streams {
            if cur_streams > st.reported_active_streams {
                node.metrics.h2_active_streams.fetch_add(
                    (cur_streams - st.reported_active_streams) as u64,
                    Ordering::Relaxed,
                );
            } else {
                node.metrics.h2_active_streams.fetch_sub(
                    (st.reported_active_streams - cur_streams) as u64,
                    Ordering::Relaxed,
                );
            }
            st.reported_active_streams = cur_streams;
        }
        if st.rapid_reset_rejected {
            st.rapid_reset_rejected = false;
            node.metrics
                .h2_rapid_reset_rejected_total
                .fetch_add(1, Ordering::Relaxed);
        }

        // 4. Complete gRFC A9 Phase 2 GOAWAY if ping-ack arrived (or if all streams drained).
        if st.draining && st.drain_pong_received && !st.drain_phase2_sent {
            st.drain_phase2_sent = true;
            st.drain_last_sid = st.last_client_stream_id;
            drain_phase1_deadline = None;
            write_goaway(&mut st.write_buf, st.drain_last_sid, ERR_NO_ERROR);
        }
        if st.draining
            && st.drain_phase2_sent
            && st.streams.is_empty()
            && st.inline_hdr.is_none()
            && st.pending_reads.is_empty()
            && st.pending_writes.is_empty()
            && st.pending_sends.is_empty()
            && st.write_buf.is_empty()
        {
            break;
        }
        if st.fatal_goaway.is_some() {
            break;
        }

        // 5. Compute wake conditions for `select!`.
        let wait_read_slot: Option<Arc<ReadBatchSlot>> = st.pending_reads.iter().find_map(|b| {
            if let PendingReadStage::WaitingReadIndex { slot, .. } = &b.stage {
                Some(Arc::clone(slot))
            } else {
                None
            }
        });
        let need_applied_watch = st
            .pending_reads
            .iter()
            .any(|b| matches!(b.stage, PendingReadStage::WaitingApplied { .. }));
        let has_pending_writes = !st.pending_writes.is_empty();

        let mut earliest_deadline: Option<tokio::time::Instant> = None;
        for b in &st.pending_reads {
            if b.has_deadlines {
                for r in &b.items {
                    if let Some(d) = r.deadline {
                        earliest_deadline = Some(earliest_deadline.map_or(d, |cur| cur.min(d)));
                    }
                }
            }
        }
        for w in st.pending_writes.values() {
            if let Some(d) = w.deadline {
                earliest_deadline = Some(earliest_deadline.map_or(d, |cur| cur.min(d)));
            }
        }
        for s in st.streams.values() {
            if let Some(d) = s.deadline {
                earliest_deadline = Some(earliest_deadline.map_or(d, |cur| cur.min(d)));
            }
        }

        let is_draining = st.draining;
        let event = {
            let io_fut = std::future::poll_fn(|cx| {
                // Up to 4 inline `write -> read -> process -> write` turns without tearing down
                // `tokio::select!` — cuts per-batch select/poll overhead by >50% on 1M+ QPS
                // LeaseRead & high-conn Go/Rust streams while breaking immediately whenever
                // ReadIndex batches, writes, GOAWAY, drain, or PONG require outer loop action!
                let mut did_read = false;
                let mut read_pending = false;
                for _turn in 0..4 {
                    while !st.write_buf.is_empty() {
                        match Pin::new(&mut stream).poll_write(cx, &st.write_buf) {
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(LoopEvent::ConnError(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "h2 write zero",
                                )));
                            }
                            Poll::Ready(Ok(n)) => {
                                st.write_buf.advance(n);
                                write_flushing = true;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(LoopEvent::ConnError(e)),
                            Poll::Pending => break,
                        }
                    }
                    if st.write_buf.is_empty() && write_flushing {
                        match Pin::new(&mut stream).poll_flush(cx) {
                            Poll::Ready(Ok(())) => {
                                write_flushing = false;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(LoopEvent::ConnError(e)),
                            Poll::Pending => {}
                        }
                    }

                    // Shrink oversized idle write buffer after large responses (> 256 KiB).
                    if st.write_buf.is_empty() && st.write_buf.capacity() > 256 * 1024 {
                        st.write_buf = BytesMut::with_capacity(64 * 1024);
                    }

                    if read_buf.len() >= 1024 * 1024 {
                        break;
                    }
                    let mut rb = ReadBuf::new(&mut read_scratch[..]);
                    let n = match Pin::new(&mut stream).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(LoopEvent::ConnClosed);
                            }
                            n
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(LoopEvent::ConnError(e)),
                        Poll::Pending => {
                            read_pending = true;
                            break;
                        }
                    };

                    did_read = true;
                    // Process inbound HTTP/2 frames immediately inline!
                    let batch_t0 = Instant::now();
                    let mut inline_range_ok: u64 = 0;
                    let mut inline_range_err: u64 = 0;

                    if read_buf.is_empty() {
                        let consumed = process_frames_slice(
                            &read_scratch[..n],
                            &mut st,
                            &node,
                            &svc,
                            &routes,
                            &http_probe,
                            peer_cn.as_ref(),
                            &write_done_tx,
                            &bridge_out_tx,
                            max_req_bytes,
                            batch_t0,
                            &mut inline_range_ok,
                            &mut inline_range_err,
                        );
                        if consumed < n {
                            read_buf.extend_from_slice(&read_scratch[consumed..n]);
                        }
                    } else {
                        read_buf.extend_from_slice(&read_scratch[..n]);
                        let consumed = process_frames_slice(
                            &read_buf,
                            &mut st,
                            &node,
                            &svc,
                            &routes,
                            &http_probe,
                            peer_cn.as_ref(),
                            &write_done_tx,
                            &bridge_out_tx,
                            max_req_bytes,
                            batch_t0,
                            &mut inline_range_ok,
                            &mut inline_range_err,
                        );
                        read_buf.advance(consumed);
                        if read_buf.is_empty() && read_buf.capacity() > 256 * 1024 {
                            read_buf = BytesMut::with_capacity(32 * 1024);
                        }
                    }

                    if inline_range_ok > 0 || inline_range_err > 0 {
                        let batch_ns = batch_t0.elapsed().as_nanos() as u64;
                        if inline_range_ok > 0 {
                            st.metrics_batch.grpc_ok += inline_range_ok;
                            for _ in 0..inline_range_ok {
                                st.metrics_batch.range_hist.record_ns(batch_ns);
                                st.metrics_batch.grpc_hist.record_ns(batch_ns);
                            }
                        }
                        if inline_range_err > 0 {
                            for _ in 0..inline_range_err {
                                st.metrics_batch.grpc_hist.record_ns(batch_ns);
                            }
                        }
                    }

                    if st.metrics_batch.pending_ops() >= 64 {
                        st.metrics_batch.flush(&node.metrics);
                    }

                    // Exit inline loop immediately once staged ReadIndex reads, fatal GOAWAY,
                    // drain, or PONG require outer loop action (avoids a redundant `poll_read ->
                    // EAGAIN` syscall before notifying `RaftDriver`!). Any queued `write_buf`
                    // (e.g. `WINDOW_UPDATE`s) is flushed right below before returning.
                    if !st.staged_batch_reads.is_empty()
                        || st.fatal_goaway.is_some()
                        || st.draining
                        || st.pong_received
                    {
                        break;
                    }
                }

                // Flush any responses or WINDOW_UPDATEs produced during inline turns before
                // returning to `select!` or enrolling ReadIndex batches!
                while !st.write_buf.is_empty() {
                    match Pin::new(&mut stream).poll_write(cx, &st.write_buf) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(LoopEvent::ConnError(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "h2 write zero",
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            st.write_buf.advance(n);
                            write_flushing = true;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(LoopEvent::ConnError(e)),
                        Poll::Pending => break,
                    }
                }
                if st.write_buf.is_empty() && write_flushing {
                    match Pin::new(&mut stream).poll_flush(cx) {
                        Poll::Ready(Ok(())) => {
                            write_flushing = false;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(LoopEvent::ConnError(e)),
                        Poll::Pending => {}
                    }
                }

                // CRITICAL edge-triggered reactor invariant: NEVER return `Poll::Pending`
                // unless `poll_read` actually returned `Poll::Pending` (arming the socket waker)!
                // If we exited early after 4 ready turns, staged reads, or `read_buf >= 1 MiB`,
                // yield back to the outer loop via `ReadProcessed`.
                if !read_pending
                    || (did_read
                        && (!st.staged_batch_reads.is_empty()
                            || !st.pending_writes.is_empty()
                            || !st.streams.is_empty()
                            || st.fatal_goaway.is_some()
                            || st.pong_received
                            || st.draining))
                {
                    return Poll::Ready(LoopEvent::ReadProcessed);
                }

                if st.metrics_batch.pending_ops() > 0 {
                    st.metrics_batch.flush(&node.metrics);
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

            let drain_p1_fut = async {
                match drain_phase1_deadline {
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

                _ = shutdown.changed(), if !is_draining => LoopEvent::Shutdown,
                _ = drain_p1_fut => LoopEvent::DrainPhase1Timeout,
                _ = drain_fut => LoopEvent::DrainTimeout,
                // Check completed ReadIndex / WriteDone / Watch completions BEFORE polling
                // `io_fut`: avoids a guaranteed `recvfrom -> EAGAIN` syscall on every wakeup
                // after `ReadBatchSlot::complete_ok()`, and coalesces newly ready responses
                // into `st.write_buf` before the next socket write!
                _ = read_slot_fut => LoopEvent::ReadSlotReady,
                Some((sid, term, res)) = write_fut => LoopEvent::WriteDone(sid, term, res),
                Some(bmsg) = bridge_out_rx.recv() => LoopEvent::BridgeOut(bmsg),
                ev = io_fut => ev,
                _ = applied_fut => LoopEvent::AppliedAdvanced,
                _ = deadline_fut => LoopEvent::DeadlineTick,
                _ = ping_interval.tick(), if pending_pong_deadline.is_none() => LoopEvent::PingTick,
                _ = pong_timeout_fut => LoopEvent::PongTimeout,
            }
        };

        match event {
            LoopEvent::Shutdown => {
                if *shutdown.borrow() && !st.draining {
                    st.draining = true;
                    write_goaway(&mut st.write_buf, 0x7fff_ffff, ERR_NO_ERROR);
                    write_ping(&mut st.write_buf, false, DRAIN_PING_OPAQUE);
                    let now_i = tokio::time::Instant::now();
                    drain_phase1_deadline = Some(now_i + DRAIN_PHASE1_FALLBACK);
                    drain_deadline = Some(now_i + CONN_DRAIN_TIMEOUT);
                }
            }
            LoopEvent::DrainPhase1Timeout => {
                drain_phase1_deadline = None;
                if st.draining && !st.drain_phase2_sent {
                    st.drain_phase2_sent = true;
                    st.drain_last_sid = st.last_client_stream_id;
                    write_goaway(&mut st.write_buf, st.drain_last_sid, ERR_NO_ERROR);
                }
            }
            LoopEvent::DrainTimeout | LoopEvent::ConnClosed => break,
            LoopEvent::ConnError(e) => {
                tracing::debug!(%remote, error = %e, "client HTTP/2 connection ended");
                break;
            }
            LoopEvent::PingTick => {
                write_ping(&mut st.write_buf, false, *b"KVOXKEEP");
                pending_pong_deadline = Some(tokio::time::Instant::now() + H2_KEEPALIVE_TIMEOUT);
            }
            LoopEvent::PongTimeout => {
                tracing::debug!(%remote, "client HTTP/2 PING keepalive timed out");
                break;
            }
            LoopEvent::ReadSlotReady | LoopEvent::AppliedAdvanced => {}
            LoopEvent::DeadlineTick => {
                expire_deadlines(&mut st);
            }
            LoopEvent::BridgeOut(first_msg) => {
                st.apply_bridge_out(first_msg);
                // Coalesce all waiting Watch / bridge responses into ONE write_buf flush!
                for _ in 0..256 {
                    match bridge_out_rx.try_recv() {
                        Ok(m) => st.apply_bridge_out(m),
                        Err(_) => break,
                    }
                }
            }
            LoopEvent::WriteDone(first_sid, first_term, first_res) => {
                let now_t = Instant::now();
                let now_tokio = tokio::time::Instant::now();
                let mut cur = Some((first_sid, first_term, first_res));
                while let Some((sid, term, res)) = cur {
                    if let Some(pw) = st.pending_writes.remove(&sid) {
                        let elapsed_ns =
                            now_t.saturating_duration_since(pw.rpc_t0).as_nanos() as u64;
                        if pw.deadline.is_some_and(|d| now_tokio >= d) {
                            st.send_grpc_status(
                                sid,
                                &Status::deadline_exceeded("grpc-timeout deadline exceeded"),
                            );
                            st.metrics_batch.grpc_err += 1;
                            st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                        } else {
                            match res {
                                Ok(CommandResult::Put(out)) => {
                                    st.enc_buf.clear();
                                    encode_put_output_into(
                                        cluster_id,
                                        member_id,
                                        term,
                                        &out,
                                        &mut st.enc_buf,
                                    );
                                    st.send_enc_buf_grpc_unary(sid);
                                    st.metrics_batch.grpc_ok += 1;
                                    st.metrics_batch.put_hist.record_ns(elapsed_ns);
                                    st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                                Ok(CommandResult::DeleteRange(out)) => {
                                    st.enc_buf.clear();
                                    encode_delete_output_into(
                                        cluster_id,
                                        member_id,
                                        term,
                                        &out,
                                        &mut st.enc_buf,
                                    );
                                    st.send_enc_buf_grpc_unary(sid);
                                    st.metrics_batch.grpc_ok += 1;
                                    st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                                Ok(CommandResult::Txn(out)) => {
                                    st.enc_buf.clear();
                                    encode_txn_output_into(
                                        cluster_id,
                                        member_id,
                                        term,
                                        &out,
                                        &mut st.enc_buf,
                                    );
                                    st.send_enc_buf_grpc_unary(sid);
                                    st.metrics_batch.grpc_ok += 1;
                                    st.metrics_batch.txn_hist.record_ns(elapsed_ns);
                                    st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                                Ok(_) => {
                                    st.send_grpc_status(
                                        sid,
                                        &Status::internal("unexpected write command result"),
                                    );
                                    st.metrics_batch.grpc_err += 1;
                                    st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                                Err(e) if is_pre_append_retryable_err(&e) => {
                                    spawn_kv_fallback_core(
                                        sid,
                                        svc.clone(),
                                        Arc::clone(&node),
                                        pw.fallback_req,
                                        bridge_out_tx.clone(),
                                        pw.deadline,
                                        pw.rpc_t0,
                                        pw._permits,
                                    );
                                }
                                Err(e) => {
                                    st.send_grpc_status(sid, &map_node_err(e));
                                    st.metrics_batch.grpc_err += 1;
                                    st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                            }
                        }
                    }
                    cur = write_done_rx.try_recv().ok();
                }
            }
            LoopEvent::ReadProcessed => {
                if st.pong_received {
                    st.pong_received = false;
                    pending_pong_deadline = None;
                }

                // Batch-enroll ALL linearizable ReadIndex reads from this read into ONE slot!
                if !st.staged_batch_reads.is_empty() {
                    let batch_n = st.staged_batch_reads.len();
                    let is_follower_read = !node.is_leader();
                    st.metrics_batch.read_index_fallbacks += batch_n as u64;
                    if is_follower_read {
                        st.metrics_batch.follower_read_index += batch_n as u64;
                    }
                    match node.enroll_read_index_batch(batch_n) {
                        Ok((slot, enroll_term)) => {
                            let items = std::mem::take(&mut st.staged_batch_reads);
                            let has_deadlines = items.iter().any(|r| r.deadline.is_some());
                            st.pending_reads.push_back(PendingReadBatch {
                                stage: PendingReadStage::WaitingReadIndex { slot, enroll_term },
                                items,
                                has_deadlines,
                                is_follower_read,
                            });
                        }
                        Err(e) => {
                            let drained: SmallVec<[StagedBatchRead; 16]> =
                                st.staged_batch_reads.drain(..).collect();
                            for sr in drained {
                                if is_read_retryable_err(&e) {
                                    let sid = sr.sid;
                                    let deadline = sr.deadline;
                                    let rpc_t0 = sr.rpc_t0;
                                    let (fallback_req, permits) = sr.into_fallback_parts();
                                    spawn_kv_fallback_core(
                                        sid,
                                        svc.clone(),
                                        Arc::clone(&node),
                                        fallback_req,
                                        bridge_out_tx.clone(),
                                        deadline,
                                        rpc_t0,
                                        permits,
                                    );
                                } else {
                                    st.send_grpc_status(sr.sid, &map_node_err(NodeError::Canceled));
                                    st.metrics_batch.grpc_err += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Flush any final GOAWAY / RST_STREAM frame cleanly before closing the socket!
    if !st.write_buf.is_empty() {
        let _ = tokio::time::timeout(Duration::from_millis(500), async {
            let _ = stream.write_all(&st.write_buf).await;
            let _ = stream.flush().await;
        })
        .await;
    }

    // Close all streaming credits so background Watch/tonic tasks terminate immediately.
    for (_, s) in st.streams.drain() {
        match s.mode {
            StreamMode::NativeWatch { credit, .. } | StreamMode::TonicBridge { credit, .. } => {
                credit.close();
            }
            StreamMode::AwaitingResponse {
                credit: Some(credit),
            } => credit.close(),
            _ => {}
        }
    }
    if st.reported_active_streams > 0 {
        node.metrics
            .h2_active_streams
            .fetch_sub(st.reported_active_streams as u64, Ordering::Relaxed);
        st.reported_active_streams = 0;
    }
    if st.rapid_reset_rejected {
        node.metrics
            .h2_rapid_reset_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }
    st.metrics_batch.flush(&node.metrics);
}

mod bridge;
mod fast_kv;
mod frames;

pub use frames::fuzz_h2_frames;

use bridge::*;
use fast_kv::*;
use frames::*;
