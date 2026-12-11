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
    encode_range_output_into, encode_range_single_slice_into, encode_txn_output_into,
    is_learner_allowed_path, is_pre_append_retryable_err, is_read_retryable_err, ConnMetricsBatch,
    DeadlineBody, FastKvMethod, HttpProbeFn, LazyAdmissionState,
    INFLIGHT_ADMISSION_THRESHOLD_BYTES,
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

struct PendingReadBatch {
    stage: PendingReadStage,
    items: SmallVec<[StagedBatchRead; 16]>,
    has_deadlines: bool,
}

struct StagedBatchRead {
    sid: u32,
    kind: PendingReadKind,
    fallback_req: FallbackKvReq,
    permits: SmallVec<[OwnedSemaphorePermit; 4]>,
    rpc_t0: Instant,
    deadline: Option<tokio::time::Instant>,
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
                    st.metrics_batch.read_index_fallbacks += batch_n as u64;
                    match node.enroll_read_index_batch(batch_n) {
                        Ok((slot, enroll_term)) => {
                            let items = std::mem::take(&mut st.staged_batch_reads);
                            let has_deadlines = items.iter().any(|r| r.deadline.is_some());
                            st.pending_reads.push_back(PendingReadBatch {
                                stage: PendingReadStage::WaitingReadIndex { slot, enroll_term },
                                items,
                                has_deadlines,
                            });
                        }
                        Err(e) => {
                            let drained: SmallVec<[StagedBatchRead; 16]> =
                                st.staged_batch_reads.drain(..).collect();
                            for sr in drained {
                                if is_read_retryable_err(&e) {
                                    spawn_kv_fallback_core(
                                        sr.sid,
                                        svc.clone(),
                                        Arc::clone(&node),
                                        sr.fallback_req,
                                        bridge_out_tx.clone(),
                                        sr.deadline,
                                        sr.rpc_t0,
                                        sr.permits,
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
    st.metrics_batch.flush(&node.metrics);
}

#[allow(clippy::too_many_arguments)]
fn process_frames_slice(
    buf: &[u8],
    st: &mut H2ConnState,
    node: &Arc<KvoxNode>,
    svc: &GrpcService,
    routes: &Routes,
    http_probe: &HttpProbeFn,
    peer_cn: Option<&Arc<str>>,
    write_done_tx: &mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
    bridge_out_tx: &mpsc::Sender<BridgeOutMsg>,
    max_req_bytes: usize,
    batch_t0: Instant,
    inline_range_ok: &mut u64,
    inline_range_err: &mut u64,
) -> usize {
    let mut pos = 0usize;
    while pos + 9 <= buf.len() {
        if st.fatal_goaway.is_some() {
            return buf.len();
        }
        let frame_len =
            ((buf[pos] as usize) << 16) | ((buf[pos + 1] as usize) << 8) | (buf[pos + 2] as usize);
        let ftype = buf[pos + 3];
        let flags = buf[pos + 4];
        let sid = u32::from_be_bytes([
            buf[pos + 5] & 0x7f,
            buf[pos + 6],
            buf[pos + 7],
            buf[pos + 8],
        ]);

        // RFC 7540 §4.2 / §6.5: Reject frames exceeding the active SETTINGS_MAX_FRAME_SIZE
        // (16,384 bytes until client acknowledges our SETTINGS, then MAX_H2_FRAME_SIZE).
        if frame_len > st.active_max_recv_frame_size {
            st.fail_connection(ERR_FRAME_SIZE_ERROR);
            return buf.len();
        }

        let total = 9 + frame_len;
        if pos + total > buf.len() {
            break;
        }
        let payload = &buf[pos + 9..pos + total];
        pos += total;

        // RFC 7540 §3.5: First frame after client preface MUST be a non-ACK SETTINGS frame!
        if st.expect_initial_settings {
            if ftype != FRAME_SETTINGS || sid != 0 || (flags & FLAG_ACK) != 0 {
                st.fail_connection(ERR_PROTOCOL_ERROR);
                return buf.len();
            }
            st.expect_initial_settings = false;
        }

        // RFC 7540 §6.10: While assembling a fragmented header block, ONLY CONTINUATION for the
        // exact same stream ID is permitted!
        if st.continuation.is_some() {
            if ftype != FRAME_CONTINUATION {
                st.fail_connection(ERR_PROTOCOL_ERROR);
                return buf.len();
            }
            handle_continuation_frame(
                st,
                sid,
                flags,
                payload,
                node,
                svc,
                routes,
                http_probe,
                peer_cn,
                bridge_out_tx,
                max_req_bytes,
                batch_t0,
            );
            continue;
        }

        match ftype {
            FRAME_DATA => {
                handle_data_frame(
                    st,
                    sid,
                    flags,
                    payload,
                    node,
                    svc,
                    routes,
                    http_probe,
                    peer_cn,
                    write_done_tx,
                    bridge_out_tx,
                    max_req_bytes,
                    batch_t0,
                    inline_range_ok,
                    inline_range_err,
                );
            }
            FRAME_HEADERS => {
                handle_headers_frame(
                    st,
                    sid,
                    flags,
                    payload,
                    node,
                    svc,
                    routes,
                    http_probe,
                    peer_cn,
                    bridge_out_tx,
                    max_req_bytes,
                    batch_t0,
                );
            }
            FRAME_PRIORITY => {
                if sid == 0 {
                    st.fail_connection(ERR_PROTOCOL_ERROR);
                    return buf.len();
                }
                if payload.len() != 5 {
                    st.fail_connection(ERR_FRAME_SIZE_ERROR);
                    return buf.len();
                }
                let dep =
                    u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]]);
                if dep == sid {
                    st.send_rst_and_close(sid, ERR_PROTOCOL_ERROR);
                }
            }
            FRAME_RST_STREAM => {
                handle_rst_stream_frame(st, sid, payload);
            }
            FRAME_SETTINGS => {
                handle_settings_frame(st, sid, flags, payload);
            }
            FRAME_PUSH_PROMISE => {
                // RFC 7540 §8.2: Clients MUST NOT send PUSH_PROMISE to servers.
                st.fail_connection(ERR_PROTOCOL_ERROR);
                return buf.len();
            }
            FRAME_PING => {
                if sid != 0 {
                    st.fail_connection(ERR_PROTOCOL_ERROR);
                    return buf.len();
                }
                if payload.len() != 8 {
                    st.fail_connection(ERR_FRAME_SIZE_ERROR);
                    return buf.len();
                }
                let mut opaque = [0u8; 8];
                opaque.copy_from_slice(payload);
                if (flags & FLAG_ACK) == 0 {
                    write_ping(&mut st.write_buf, true, opaque);
                } else {
                    if opaque == DRAIN_PING_OPAQUE {
                        st.drain_pong_received = true;
                    }
                    st.pong_received = true;
                }
            }
            FRAME_GOAWAY => {
                if sid != 0 {
                    st.fail_connection(ERR_PROTOCOL_ERROR);
                    return buf.len();
                }
                if payload.len() < 8 {
                    st.fail_connection(ERR_FRAME_SIZE_ERROR);
                    return buf.len();
                }
            }
            FRAME_WINDOW_UPDATE => {
                handle_window_update_frame(st, sid, payload);
            }
            FRAME_CONTINUATION => {
                // Unexpected CONTINUATION without preceding HEADERS (RFC 7540 §6.10).
                st.fail_connection(ERR_PROTOCOL_ERROR);
                return buf.len();
            }
            _ => {
                // RFC 7540 §4.1: Implementations MUST ignore unknown extension frame types!
            }
        }
    }
    pos
}

fn handle_settings_frame(st: &mut H2ConnState, sid: u32, flags: u8, payload: &[u8]) {
    if sid != 0 {
        st.fail_connection(ERR_PROTOCOL_ERROR);
        return;
    }
    if (flags & FLAG_ACK) != 0 {
        if !payload.is_empty() {
            st.fail_connection(ERR_FRAME_SIZE_ERROR);
            return;
        }
        // Peer acknowledged our advertised SETTINGS.
        st.active_max_recv_frame_size = MAX_H2_FRAME_SIZE as usize;
        return;
    }
    if payload.len() % 6 != 0 {
        st.fail_connection(ERR_FRAME_SIZE_ERROR);
        return;
    }
    let mut off = 0usize;
    while off + 6 <= payload.len() {
        let id = u16::from_be_bytes([payload[off], payload[off + 1]]);
        let val = u32::from_be_bytes([
            payload[off + 2],
            payload[off + 3],
            payload[off + 4],
            payload[off + 5],
        ]);
        off += 6;
        match id {
            0x01 => {
                // SETTINGS_HEADER_TABLE_SIZE (RFC 7541 §4.2): track peer decoder table ceiling and
                // signal dynamic table size update on the next header block whenever shrinking.
                if st.hpack_primed && val < st.peer_header_table_size {
                    st.pending_enc_table_size_update = Some(
                        st.pending_enc_table_size_update
                            .map_or(val, |cur| cur.min(val)),
                    );
                    if val < GRPC_OK_PRIME_TABLE_BYTES {
                        st.hpack_primed = false;
                    }
                }
                st.peer_header_table_size = val;
            }
            0x02 => {
                // SETTINGS_ENABLE_PUSH
                if val > 1 {
                    st.fail_connection(ERR_PROTOCOL_ERROR);
                    return;
                }
            }
            0x03 => {
                // SETTINGS_MAX_CONCURRENT_STREAMS
            }
            0x04 => {
                // SETTINGS_INITIAL_WINDOW_SIZE (RFC 7540 §6.5.2 & §6.9.2)
                if val > MAX_H2_WINDOW as u32 {
                    st.fail_connection(ERR_FLOW_CONTROL_ERROR);
                    return;
                }
                let delta = val as i64 - st.peer_initial_window_size;
                st.peer_initial_window_size = val as i64;
                for s in st.streams.values_mut() {
                    s.send_window += delta;
                    if s.send_window > MAX_H2_WINDOW {
                        st.fail_connection(ERR_FLOW_CONTROL_ERROR);
                        return;
                    }
                }
            }
            0x05 => {
                // SETTINGS_MAX_FRAME_SIZE
                if !(16_384..=16_777_215).contains(&val) {
                    st.fail_connection(ERR_PROTOCOL_ERROR);
                    return;
                }
                st.peer_max_frame_size = val as usize;
            }
            0x06 => {
                // SETTINGS_MAX_HEADER_LIST_SIZE
            }
            _ => {
                // Unknown settings MUST be ignored (RFC 7540 §6.5.2).
            }
        }
    }
    write_frame_hdr(&mut st.write_buf, 0, FRAME_SETTINGS, FLAG_ACK, 0);
    if !st.pending_sends.is_empty() && st.conn_send_window > 0 {
        st.drain_pending_sends();
    }
}

fn handle_window_update_frame(st: &mut H2ConnState, sid: u32, payload: &[u8]) {
    if payload.len() != 4 {
        st.fail_connection(ERR_FRAME_SIZE_ERROR);
        return;
    }
    let inc = u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]]);
    if inc == 0 {
        if sid == 0 {
            st.fail_connection(ERR_PROTOCOL_ERROR);
        } else {
            st.send_rst_and_close(sid, ERR_PROTOCOL_ERROR);
        }
        return;
    }
    if sid == 0 {
        st.conn_send_window += inc as i64;
        if st.conn_send_window > MAX_H2_WINDOW {
            st.fail_connection(ERR_FLOW_CONTROL_ERROR);
            return;
        }
        if !st.pending_sends.is_empty() {
            st.drain_pending_sends();
        }
        return;
    }
    if st.inline_hdr.as_ref().is_some_and(|ih| ih.sid == sid) {
        st.promote_inline_hdr();
    }
    if sid > st.last_client_stream_id {
        // RFC 7540 §5.1: WINDOW_UPDATE on an idle stream is a connection PROTOCOL_ERROR.
        st.fail_connection(ERR_PROTOCOL_ERROR);
        return;
    }
    if let Some(s) = st.streams.get_mut(&sid) {
        s.send_window += inc as i64;
        if s.send_window > MAX_H2_WINDOW {
            st.send_rst_and_close(sid, ERR_FLOW_CONTROL_ERROR);
            return;
        }
        if !st.pending_sends.is_empty() && st.conn_send_window > 0 {
            st.drain_pending_sends();
        }
    }
    // Closed streams ignore late WINDOW_UPDATE per RFC 7540 §5.1.
}

fn handle_rst_stream_frame(st: &mut H2ConnState, sid: u32, payload: &[u8]) {
    if sid == 0 {
        st.fail_connection(ERR_PROTOCOL_ERROR);
        return;
    }
    if payload.len() != 4 {
        st.fail_connection(ERR_FRAME_SIZE_ERROR);
        return;
    }
    if st.inline_hdr.as_ref().is_some_and(|ih| ih.sid == sid) {
        st.inline_hdr = None;
        st.closed_ring.record(sid);
        record_rapid_reset(st);
        return;
    }
    if sid > st.last_client_stream_id {
        // RFC 7540 §6.4: RST_STREAM on an idle stream is a connection PROTOCOL_ERROR.
        st.fail_connection(ERR_PROTOCOL_ERROR);
        return;
    }
    if st.streams.contains_key(&sid) {
        st.close_stream_state(sid);
        record_rapid_reset(st);
    }
}

#[inline]
fn record_rapid_reset(st: &mut H2ConnState) {
    let now = Instant::now();
    if now.saturating_duration_since(st.rapid_reset_window_start) >= Duration::from_secs(1) {
        st.rapid_reset_window_start = now;
        st.rapid_reset_count = 1;
    } else {
        st.rapid_reset_count = st.rapid_reset_count.saturating_add(1);
        if st.rapid_reset_count > MAX_RAPID_RESETS_PER_WINDOW {
            st.fail_connection(ERR_ENHANCE_YOUR_CALM);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_headers_frame(
    st: &mut H2ConnState,
    sid: u32,
    flags: u8,
    mut payload: &[u8],
    node: &Arc<KvoxNode>,
    svc: &GrpcService,
    routes: &Routes,
    http_probe: &HttpProbeFn,
    peer_cn: Option<&Arc<str>>,
    bridge_out_tx: &mpsc::Sender<BridgeOutMsg>,
    max_req_bytes: usize,
    batch_t0: Instant,
) {
    if sid == 0 || (sid & 1) == 0 {
        st.fail_connection(ERR_PROTOCOL_ERROR);
        return;
    }

    if (flags & FLAG_PADDED) != 0 {
        if payload.is_empty() {
            st.fail_connection(ERR_PROTOCOL_ERROR);
            return;
        }
        let pad_len = payload[0] as usize;
        payload = &payload[1..];
        if pad_len > payload.len() {
            st.fail_connection(ERR_PROTOCOL_ERROR);
            return;
        }
        payload = &payload[..payload.len() - pad_len];
    }

    if (flags & FLAG_PRIORITY) != 0 {
        if payload.len() < 5 {
            st.fail_connection(ERR_FRAME_SIZE_ERROR);
            return;
        }
        let dep = u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]]);
        if dep == sid {
            st.fail_connection(ERR_PROTOCOL_ERROR);
            return;
        }
        payload = &payload[5..];
    }

    let end_stream = (flags & FLAG_END_STREAM) != 0;
    let end_headers = (flags & FLAG_END_HEADERS) != 0;

    if st.inline_hdr.as_ref().is_some_and(|ih| ih.sid == sid) {
        st.promote_inline_hdr();
    }

    // Determine whether this HEADERS frame is opening a new stream, sending trailers, or invalid.
    let is_trailer = if let Some(existing) = st.streams.get(&sid) {
        match existing.recv_state {
            RecvState::Open => {
                // RFC 7540 §8.1: Trailing HEADERS frame on an open stream MUST have END_STREAM set!
                if !end_stream {
                    st.fail_connection(ERR_PROTOCOL_ERROR);
                    return;
                }
                true
            }
            RecvState::HalfClosedRemote => {
                // RFC 7540 §5.1: Receiving HEADERS on HalfClosedRemote is STREAM_CLOSED.
                st.fail_connection(ERR_STREAM_CLOSED);
                return;
            }
        }
    } else if sid <= st.last_client_stream_id {
        if st.closed_ring.contains(sid) {
            st.fail_connection(ERR_STREAM_CLOSED);
        } else {
            // Skipped stream ID <= last_client_stream_id (RFC 7540 §5.1.1).
            st.fail_connection(ERR_PROTOCOL_ERROR);
        }
        return;
    } else {
        // Opening a brand-new stream!
        if st.inline_hdr.is_some() {
            st.promote_inline_hdr();
        }
        false
    };

    if !end_headers {
        let mut cbuf = BytesMut::with_capacity(payload.len().max(256));
        cbuf.extend_from_slice(payload);
        st.continuation = Some(ContinuationState {
            sid,
            end_stream,
            is_trailer,
            buf: cbuf,
            frames: 1,
        });
        return;
    }

    finish_header_block(
        st,
        sid,
        end_stream,
        is_trailer,
        payload,
        node,
        svc,
        routes,
        http_probe,
        peer_cn,
        bridge_out_tx,
        max_req_bytes,
        batch_t0,
    );
}

#[allow(clippy::too_many_arguments)]
fn handle_continuation_frame(
    st: &mut H2ConnState,
    sid: u32,
    flags: u8,
    payload: &[u8],
    node: &Arc<KvoxNode>,
    svc: &GrpcService,
    routes: &Routes,
    http_probe: &HttpProbeFn,
    peer_cn: Option<&Arc<str>>,
    bridge_out_tx: &mpsc::Sender<BridgeOutMsg>,
    max_req_bytes: usize,
    batch_t0: Instant,
) {
    let Some(ref mut cont) = st.continuation else {
        st.fail_connection(ERR_PROTOCOL_ERROR);
        return;
    };
    if sid == 0 || sid != cont.sid {
        st.fail_connection(ERR_PROTOCOL_ERROR);
        return;
    }
    cont.frames = cont.frames.saturating_add(1);
    if cont.frames > MAX_CONTINUATION_FRAMES
        || cont.buf.len().saturating_add(payload.len()) > (MAX_HEADER_LIST_SIZE as usize) * 2
    {
        st.continuation = None;
        st.fail_connection(ERR_ENHANCE_YOUR_CALM);
        return;
    }
    cont.buf.extend_from_slice(payload);
    if (flags & FLAG_END_HEADERS) != 0 {
        let Some(finished) = st.continuation.take() else {
            return;
        };
        finish_header_block(
            st,
            finished.sid,
            finished.end_stream,
            finished.is_trailer,
            &finished.buf,
            node,
            svc,
            routes,
            http_probe,
            peer_cn,
            bridge_out_tx,
            max_req_bytes,
            batch_t0,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_header_block(
    st: &mut H2ConnState,
    sid: u32,
    end_stream: bool,
    is_trailer: bool,
    block: &[u8],
    node: &Arc<KvoxNode>,
    svc: &GrpcService,
    routes: &Routes,
    http_probe: &HttpProbeFn,
    peer_cn: Option<&Arc<str>>,
    bridge_out_tx: &mpsc::Sender<BridgeOutMsg>,
    max_req_bytes: usize,
    batch_t0: Instant,
) {
    if let Err(err) = st.hpack.decode_block(
        block,
        is_trailer,
        MAX_HEADER_LIST_SIZE as usize,
        &mut st.decoded,
    ) {
        match err {
            HpackError::Compression(_) => {
                st.fail_connection(ERR_COMPRESSION_ERROR);
            }
            HpackError::Protocol(_) => {
                if !is_trailer && sid > st.last_client_stream_id {
                    st.last_client_stream_id = sid;
                }
                st.send_rst_and_close(sid, ERR_PROTOCOL_ERROR);
            }
            HpackError::HeaderListTooLarge => {
                if !is_trailer && sid > st.last_client_stream_id {
                    st.last_client_stream_id = sid;
                }
                st.send_rst_and_close(sid, ERR_ENHANCE_YOUR_CALM);
            }
        }
        return;
    }

    if is_trailer {
        // Trailers received with END_STREAM: verify content-length & finish open stream!
        complete_stream_end_stream(
            st,
            sid,
            node,
            svc,
            http_probe,
            peer_cn,
            bridge_out_tx,
            max_req_bytes,
        );
        return;
    }

    // Opening a brand-new stream!
    st.last_client_stream_id = sid;

    if st.draining && st.drain_phase2_sent && sid > st.drain_last_sid {
        st.send_rst_and_close(sid, ERR_REFUSED_STREAM);
        return;
    }
    if st.open_stream_count() >= MAX_CONCURRENT_STREAMS_PER_CONN as usize {
        st.send_rst_and_close(sid, ERR_REFUSED_STREAM);
        return;
    }

    // Check `content-length` on immediate `END_STREAM` (RFC 7540 §8.1.2.6).
    if end_stream {
        if let Some(cl) = st.decoded.content_length {
            if cl != 0 {
                st.send_rst_and_close(sid, ERR_PROTOCOL_ERROR);
                return;
            }
        }
    }

    // 1. HTTP/2 GET / HEAD (or non-gRPC HTTP probe such as `h2spec` POST /health!)
    let is_http_probe = matches!(st.decoded.method, MethodKind::Get | MethodKind::Head)
        || (!st.decoded.is_grpc_content_type
            && st.decoded.fast_kv.is_none()
            && !st.decoded.is_watch
            && !is_grpc_service_path(&st.decoded.path));
    if is_http_probe {
        let path_str = String::from_utf8_lossy(&st.decoded.path).into_owned();
        if end_stream {
            emit_http_probe_response(st, sid, st.decoded.method, &path_str, http_probe);
            return;
        }
        // RFC 7540 §5.1 / §8.1: Wait for `END_STREAM` before replying so invalid follow-up
        // frames (`h2spec` 5.1 / 8.1) are caught strictly!
        st.streams.insert(
            sid,
            H2Stream {
                recv_state: RecvState::Open,
                send_window: st.peer_initial_window_size,
                recv_window: INITIAL_STREAM_WINDOW_SIZE as i64,
                recv_unacked: 0,
                content_length: st.decoded.content_length,
                body_bytes: 0,
                rpc_t0: batch_t0,
                deadline: None,
                mode: StreamMode::HttpProbe {
                    method: st.decoded.method,
                    path: path_str,
                },
            },
        );
        return;
    }

    // 2. Enforce etcd `NotSupportedForLearner` at transport boundary.
    let path_str_for_learner = match st.decoded.fast_kv {
        Some(m) => m.as_path(),
        None => std::str::from_utf8(&st.decoded.path).unwrap_or(""),
    };
    if node.is_learner() && !is_learner_allowed_path(path_str_for_learner) {
        let status = Status::failed_precondition("etcdserver: rpc not supported for learner");
        if end_stream {
            st.send_grpc_status(sid, &status);
        } else {
            st.send_grpc_status_abort_open(sid, &status);
        }
        return;
    }

    // 3. Enforce `hasleader: true` at transport boundary.
    if st.decoded.has_leader && node.leader_id().is_none() {
        let status = Status::unavailable("etcdserver: no leader");
        if end_stream {
            st.send_grpc_status(sid, &status);
        } else {
            st.send_grpc_status_abort_open(sid, &status);
        }
        return;
    }

    // 4. Validate `grpc-timeout`.
    if st.decoded.timeout_present && st.decoded.timeout.is_none() {
        let status = Status::invalid_argument("invalid grpc-timeout header");
        if end_stream {
            st.send_grpc_status(sid, &status);
        } else {
            st.send_grpc_status_abort_open(sid, &status);
        }
        return;
    }
    let timeout_dur = st.decoded.timeout;
    let deadline = timeout_dur.map(|d| tokio::time::Instant::now() + d);

    st.metrics_batch.grpc_started += 1;

    // 5. Hot unary KV fast path (uncompressed Range / Put / DeleteRange / Txn).
    if let Some(method) = st.decoded.fast_kv {
        if !st.decoded.non_identity_encoding {
            if end_stream {
                st.send_grpc_status(sid, &Status::internal("truncated gRPC frame"));
                st.metrics_batch.grpc_err += 1;
                return;
            }
            // Place in stack slot `inline_hdr` — zero HashMap insert when DATA(END_STREAM) follows!
            st.inline_hdr = Some(InlinePendingStream {
                sid,
                method,
                auth_token: st.decoded.auth_token.take(),
                content_length: st.decoded.content_length,
                rpc_t0: batch_t0,
                deadline,
            });
            return;
        }
    }

    // 6. Native zero-BoxBody Watch bidirectional stream (uncompressed).
    if st.decoded.is_watch && !st.decoded.non_identity_encoding {
        let credit = StreamSendCredit::new();
        let (in_tx, in_rx) = mpsc::channel::<Bytes>(64);
        let auth_creds = extract_stream_creds(node, st.decoded.auth_token.as_deref(), peer_cn);
        let has_leader = st.decoded.has_leader;

        st.streams.insert(
            sid,
            H2Stream {
                recv_state: if end_stream {
                    RecvState::HalfClosedRemote
                } else {
                    RecvState::Open
                },
                send_window: st.peer_initial_window_size,
                recv_window: INITIAL_STREAM_WINDOW_SIZE as i64,
                recv_unacked: 0,
                content_length: st.decoded.content_length,
                body_bytes: 0,
                rpc_t0: batch_t0,
                deadline,
                mode: if end_stream {
                    StreamMode::AwaitingResponse {
                        credit: Some(Arc::clone(&credit)),
                    }
                } else {
                    StreamMode::NativeWatch {
                        in_tx,
                        credit: Arc::clone(&credit),
                    }
                },
            },
        );
        spawn_native_watch(
            sid,
            Arc::clone(node),
            auth_creds,
            has_leader,
            deadline,
            in_rx,
            bridge_out_tx.clone(),
            credit,
        );
        return;
    }

    // 7. General `tonic::service::Routes` bridge (gzip, RangeStream, LeaseKeepAlive, Auth,
    //    Cluster, Maintenance, Curp, Health, Lock, Election).
    let is_client_stream = matches!(
        st.decoded.path.as_slice(),
        b"/etcdserverpb.Watch/Watch" | b"/etcdserverpb.Lease/LeaseKeepAlive"
    );
    let credit = StreamSendCredit::new();
    let http_req_parts = build_tonic_http_request_parts(&st.decoded, peer_cn);
    if end_stream {
        let req = HttpRequest::from_parts(
            http_req_parts,
            tonic::body::boxed(OnceRequestBody { data: None }),
        );
        st.streams.insert(
            sid,
            H2Stream {
                recv_state: RecvState::HalfClosedRemote,
                send_window: st.peer_initial_window_size,
                recv_window: INITIAL_STREAM_WINDOW_SIZE as i64,
                recv_unacked: 0,
                content_length: st.decoded.content_length,
                body_bytes: 0,
                rpc_t0: batch_t0,
                deadline,
                mode: StreamMode::AwaitingResponse {
                    credit: Some(Arc::clone(&credit)),
                },
            },
        );
        spawn_tonic_bridge_task(
            sid,
            req,
            routes.clone(),
            Arc::clone(node),
            bridge_out_tx.clone(),
            credit,
            LazyAdmissionState::new(),
            timeout_dur,
            batch_t0,
        );
    } else {
        let (in_tx, in_rx) = mpsc::channel::<Result<Bytes, Status>>(32);
        let req = HttpRequest::from_parts(
            http_req_parts,
            tonic::body::boxed(ChannelRequestBody {
                rx: in_rx,
                done: false,
            }),
        );
        let adm_state = LazyAdmissionState::new();
        st.streams.insert(
            sid,
            H2Stream {
                recv_state: RecvState::Open,
                send_window: st.peer_initial_window_size,
                recv_window: INITIAL_STREAM_WINDOW_SIZE as i64,
                recv_unacked: 0,
                content_length: st.decoded.content_length,
                body_bytes: 0,
                rpc_t0: batch_t0,
                deadline,
                mode: StreamMode::TonicBridge {
                    in_tx: Some(in_tx),
                    is_client_stream,
                    permits: SmallVec::new(),
                    acquired_bytes: 0,
                    credit: Arc::clone(&credit),
                },
            },
        );
        let _ = max_req_bytes;
        spawn_tonic_bridge_task(
            sid,
            req,
            routes.clone(),
            Arc::clone(node),
            bridge_out_tx.clone(),
            credit,
            adm_state,
            timeout_dur,
            batch_t0,
        );
    }
    let _ = svc;
}

#[inline]
fn is_grpc_service_path(path: &[u8]) -> bool {
    path.starts_with(b"/etcdserverpb.")
        || path.starts_with(b"/kvox.")
        || path.starts_with(b"/grpc.")
        || path.starts_with(b"/v3lockpb.")
        || path.starts_with(b"/v3electionpb.")
}

fn emit_http_probe_response(
    st: &mut H2ConnState,
    sid: u32,
    method: MethodKind,
    path: &str,
    http_probe: &HttpProbeFn,
) {
    let (status, ct, body_str) = http_probe(path);
    let len = body_str.len();
    let len_str = len.to_string();
    st.hdr_enc_buf.clear();
    encode_status_header(&mut st.hdr_enc_buf, status);
    st.hdr_enc_buf.put_u8(0x0f);
    st.hdr_enc_buf.put_u8(0x10);
    crate::hpack::encode_hpack_str(&mut st.hdr_enc_buf, ct.as_bytes());
    encode_literal_header(&mut st.hdr_enc_buf, b"content-length", len_str.as_bytes());
    let hdr_block = st.hdr_enc_buf.split().freeze();

    if method == MethodKind::Head || body_str.is_empty() {
        st.write_header_block_frames(sid, &hdr_block, true);
        st.close_stream_state(sid);
    } else {
        st.write_header_block_frames(sid, &hdr_block, false);
        // Ensure stream exists in case body exceeds peer window.
        st.streams.entry(sid).or_insert_with(|| H2Stream {
            recv_state: RecvState::HalfClosedRemote,
            send_window: st.peer_initial_window_size,
            recv_window: INITIAL_STREAM_WINDOW_SIZE as i64,
            recv_unacked: 0,
            content_length: None,
            body_bytes: 0,
            rpc_t0: Instant::now(),
            deadline: None,
            mode: StreamMode::AwaitingResponse { credit: None },
        });
        st.send_stream_data(sid, Bytes::from(body_str), true);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_data_frame(
    st: &mut H2ConnState,
    sid: u32,
    flags: u8,
    payload: &[u8],
    node: &Arc<KvoxNode>,
    svc: &GrpcService,
    _routes: &Routes,
    http_probe: &HttpProbeFn,
    peer_cn: Option<&Arc<str>>,
    write_done_tx: &mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
    bridge_out_tx: &mpsc::Sender<BridgeOutMsg>,
    max_req_bytes: usize,
    _batch_t0: Instant,
    inline_range_ok: &mut u64,
    inline_range_err: &mut u64,
) {
    if sid == 0 || (sid & 1) == 0 {
        st.fail_connection(ERR_PROTOCOL_ERROR);
        return;
    }

    // RFC 7540 §6.9.1: Entire DATA frame length (including pad length + padding) counts against flow control!
    let wire_len = payload.len();
    st.conn_recv_window -= wire_len as i64;
    if st.conn_recv_window < 0 {
        st.fail_connection(ERR_FLOW_CONTROL_ERROR);
        return;
    }

    let data = if (flags & FLAG_PADDED) != 0 {
        if payload.is_empty() {
            st.fail_connection(ERR_PROTOCOL_ERROR);
            return;
        }
        let pad_len = payload[0] as usize;
        let rem = &payload[1..];
        if pad_len > rem.len() {
            st.fail_connection(ERR_PROTOCOL_ERROR);
            return;
        }
        &rem[..rem.len() - pad_len]
    } else {
        payload
    };

    let end_stream = (flags & FLAG_END_STREAM) != 0;

    // ULTRA-HOT ZERO-ALLOC INLINE PATH:
    // HEADERS(sid) -> DATA(sid, END_STREAM) arriving back-to-back in the same read!
    if end_stream && st.inline_hdr.as_ref().is_some_and(|ih| ih.sid == sid) {
        let Some(ih) = st.inline_hdr.take() else {
            return;
        };
        if let Some(cl) = ih.content_length {
            if data.len() as u64 != cl {
                st.ack_conn_recv(wire_len as u32);
                st.send_rst_and_close(sid, ERR_PROTOCOL_ERROR);
                return;
            }
        }
        if wire_len as i64 > INITIAL_STREAM_WINDOW_SIZE as i64 {
            st.ack_conn_recv(wire_len as u32);
            st.send_rst_and_close(sid, ERR_FLOW_CONTROL_ERROR);
            return;
        }
        st.ack_conn_recv(wire_len as u32);

        // Enforce max_request_bytes and InFlightByteLimiter admission before dispatching!
        let mut permits: SmallVec<[OwnedSemaphorePermit; 4]> = SmallVec::new();
        let mut acquired = 0usize;
        let mut expected_total = None;
        if data.len() > max_req_bytes {
            st.send_grpc_status(
                sid,
                &Status::resource_exhausted("etcdserver: request is too large"),
            );
            st.metrics_batch.grpc_err += 1;
            return;
        }
        if data.len() >= 5 {
            if let Err(status) = admit_grpc_frame_prefix(
                &data[..5],
                max_req_bytes,
                node,
                &mut acquired,
                &mut permits,
                &mut expected_total,
            ) {
                st.send_grpc_status(sid, &status);
                st.metrics_batch.grpc_err += 1;
                return;
            }
        }
        if data.len() >= INFLIGHT_ADMISSION_THRESHOLD_BYTES && data.len() > acquired {
            let delta = data.len() - acquired;
            match node.inflight_limiter.try_acquire(delta) {
                Some(p) => permits.push(p),
                None => {
                    node.metrics
                        .inflight_rejected_total
                        .fetch_add(1, Ordering::Relaxed);
                    st.send_grpc_status(
                        sid,
                        &Status::resource_exhausted("etcdserver: too many in-flight request bytes"),
                    );
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            }
        }

        dispatch_fast_kv_slice(
            sid,
            ih.method,
            ih.auth_token.as_deref(),
            data,
            None,
            permits,
            ih.rpc_t0,
            ih.deadline,
            st,
            node,
            svc,
            peer_cn,
            write_done_tx,
            bridge_out_tx,
            max_req_bytes,
            inline_range_ok,
            inline_range_err,
        );
        return;
    }

    if st.inline_hdr.is_some() {
        st.promote_inline_hdr();
    }

    // Validate stream state (RFC 7540 §5.1 / §6.1 / §8.1).
    let Some(s) = st.streams.get_mut(&sid) else {
        st.ack_conn_recv(wire_len as u32);
        if st.server_reset_ring.contains(sid) {
            // RFC 7540 §5.1 & §8.1: Ignore already-in-flight DATA frames arriving right after
            // server-initiated early rejection + RST_STREAM(NO_ERROR) (while keeping connection
            // flow control window accurately accounted above!).
            return;
        }
        if sid > st.last_client_stream_id {
            st.fail_connection(ERR_PROTOCOL_ERROR);
        } else {
            st.fail_connection(ERR_STREAM_CLOSED);
        }
        return;
    };

    if s.recv_state == RecvState::HalfClosedRemote {
        st.ack_conn_recv(wire_len as u32);
        st.send_rst_and_close(sid, ERR_STREAM_CLOSED);
        return;
    }

    s.recv_window -= wire_len as i64;
    if s.recv_window < 0 {
        st.ack_conn_recv(wire_len as u32);
        st.send_rst_and_close(sid, ERR_FLOW_CONTROL_ERROR);
        return;
    }
    s.body_bytes = s.body_bytes.saturating_add(data.len() as u64);
    if let Some(cl) = s.content_length {
        if s.body_bytes > cl || (end_stream && s.body_bytes != cl) {
            st.ack_conn_recv(wire_len as u32);
            st.send_rst_and_close(sid, ERR_PROTOCOL_ERROR);
            return;
        }
    }

    // Handle stream-specific DATA consumption.
    let mut reject_status: Option<Status> = None;
    let mut release_stream_win: u32 = 0;

    match &mut s.mode {
        StreamMode::FastKv {
            buf,
            permits,
            acquired_bytes,
            expected_total,
            ..
        } => {
            if s.body_bytes as usize > max_req_bytes {
                permits.clear();
                reject_status = Some(Status::resource_exhausted(
                    "etcdserver: request is too large",
                ));
            } else {
                if expected_total.is_none() && buf.is_empty() && data.len() >= 5 {
                    if let Err(status) = admit_grpc_frame_prefix(
                        &data[..5],
                        max_req_bytes,
                        node,
                        acquired_bytes,
                        permits,
                        expected_total,
                    ) {
                        reject_status = Some(status);
                    } else if let Some(exp) = *expected_total {
                        if exp > buf.capacity() {
                            buf.reserve(exp.saturating_sub(buf.len()));
                        }
                    }
                }
                if reject_status.is_none()
                    && (s.body_bytes as usize) >= INFLIGHT_ADMISSION_THRESHOLD_BYTES
                    && (s.body_bytes as usize) > *acquired_bytes
                {
                    let delta = (s.body_bytes as usize) - *acquired_bytes;
                    match node.inflight_limiter.try_acquire(delta) {
                        Some(p) => {
                            *acquired_bytes = s.body_bytes as usize;
                            permits.push(p);
                        }
                        None => {
                            permits.clear();
                            node.metrics
                                .inflight_rejected_total
                                .fetch_add(1, Ordering::Relaxed);
                            reject_status = Some(Status::resource_exhausted(
                                "etcdserver: too many in-flight request bytes",
                            ));
                        }
                    }
                }
                if reject_status.is_none() {
                    buf.extend_from_slice(data);
                    if expected_total.is_none() && buf.len() >= 5 {
                        let p5 = [buf[0], buf[1], buf[2], buf[3], buf[4]];
                        if let Err(status) = admit_grpc_frame_prefix(
                            &p5,
                            max_req_bytes,
                            node,
                            acquired_bytes,
                            permits,
                            expected_total,
                        ) {
                            reject_status = Some(status);
                        } else if let Some(exp) = *expected_total {
                            if exp > buf.capacity() {
                                buf.reserve(exp.saturating_sub(buf.len()));
                            }
                        }
                    }
                    if !end_stream {
                        s.recv_unacked = s.recv_unacked.saturating_add(wire_len as u32);
                        if s.recv_unacked >= INITIAL_STREAM_WINDOW_SIZE / 2 {
                            release_stream_win = s.recv_unacked;
                            s.recv_unacked = 0;
                            s.recv_window += release_stream_win as i64;
                        }
                    }
                }
            }
        }
        StreamMode::HttpProbe { .. } => {
            if !end_stream {
                s.recv_unacked = s.recv_unacked.saturating_add(wire_len as u32);
                if s.recv_unacked >= INITIAL_STREAM_WINDOW_SIZE / 2 {
                    release_stream_win = s.recv_unacked;
                    s.recv_unacked = 0;
                    s.recv_window += release_stream_win as i64;
                }
            }
        }
        StreamMode::NativeWatch { in_tx, .. } => {
            if !data.is_empty() {
                let _ = in_tx.try_send(Bytes::copy_from_slice(data));
            }
            if !end_stream {
                s.recv_unacked = s.recv_unacked.saturating_add(wire_len as u32);
                if s.recv_unacked >= INITIAL_STREAM_WINDOW_SIZE / 2 {
                    release_stream_win = s.recv_unacked;
                    s.recv_unacked = 0;
                    s.recv_window += release_stream_win as i64;
                }
            }
        }
        StreamMode::TonicBridge {
            in_tx,
            is_client_stream,
            permits,
            acquired_bytes,
            ..
        } => {
            if !*is_client_stream && s.body_bytes as usize > max_req_bytes {
                permits.clear();
                reject_status = Some(Status::resource_exhausted(
                    "etcdserver: request is too large",
                ));
            } else if !*is_client_stream
                && (s.body_bytes as usize) >= INFLIGHT_ADMISSION_THRESHOLD_BYTES
                && (s.body_bytes as usize) > *acquired_bytes
            {
                let delta = (s.body_bytes as usize) - *acquired_bytes;
                match node.inflight_limiter.try_acquire(delta) {
                    Some(p) => {
                        *acquired_bytes = s.body_bytes as usize;
                        permits.push(p);
                    }
                    None => {
                        permits.clear();
                        node.metrics
                            .inflight_rejected_total
                            .fetch_add(1, Ordering::Relaxed);
                        reject_status = Some(Status::resource_exhausted(
                            "etcdserver: too many in-flight request bytes",
                        ));
                    }
                }
            }
            if reject_status.is_none() {
                if !data.is_empty() {
                    if let Some(ref tx) = in_tx {
                        let _ = tx.try_send(Ok(Bytes::copy_from_slice(data)));
                    }
                }
                if !end_stream {
                    s.recv_unacked = s.recv_unacked.saturating_add(wire_len as u32);
                    if s.recv_unacked >= INITIAL_STREAM_WINDOW_SIZE / 2 {
                        release_stream_win = s.recv_unacked;
                        s.recv_unacked = 0;
                        s.recv_window += release_stream_win as i64;
                    }
                }
            }
        }
        StreamMode::AwaitingResponse { .. } => {
            st.ack_conn_recv(wire_len as u32);
            st.send_rst_and_close(sid, ERR_STREAM_CLOSED);
            return;
        }
    }

    st.ack_conn_recv(wire_len as u32);

    if let Some(status) = reject_status {
        if end_stream {
            st.send_grpc_status(sid, &status);
        } else {
            st.send_grpc_status_abort_open(sid, &status);
        }
        st.metrics_batch.grpc_err += 1;
        return;
    }

    if release_stream_win > 0 {
        write_window_update(&mut st.write_buf, sid, release_stream_win);
    }

    if end_stream {
        complete_stream_end_stream_with_counters(
            st,
            sid,
            node,
            svc,
            http_probe,
            peer_cn,
            write_done_tx,
            bridge_out_tx,
            max_req_bytes,
            inline_range_ok,
            inline_range_err,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn complete_stream_end_stream(
    st: &mut H2ConnState,
    sid: u32,
    node: &Arc<KvoxNode>,
    svc: &GrpcService,
    http_probe: &HttpProbeFn,
    peer_cn: Option<&Arc<str>>,
    bridge_out_tx: &mpsc::Sender<BridgeOutMsg>,
    max_req_bytes: usize,
) {
    let mut dummy_ok = 0u64;
    let mut dummy_err = 0u64;
    // Trailers on FastKv don't have a write_done_tx passed here; promote directly via fallback if ever used.
    let Some(s) = st.streams.get_mut(&sid) else {
        return;
    };
    s.recv_state = RecvState::HalfClosedRemote;
    if let Some(cl) = s.content_length {
        if s.body_bytes != cl {
            st.send_rst_and_close(sid, ERR_PROTOCOL_ERROR);
            return;
        }
    }
    match &mut s.mode {
        StreamMode::HttpProbe { method, path } => {
            let m = *method;
            let p = std::mem::take(path);
            emit_http_probe_response(st, sid, m, &p, http_probe);
        }
        StreamMode::NativeWatch { credit, .. } => {
            let c = Arc::clone(credit);
            s.mode = StreamMode::AwaitingResponse { credit: Some(c) };
        }
        StreamMode::TonicBridge { in_tx, credit, .. } => {
            let _ = in_tx.take();
            let c = Arc::clone(credit);
            s.mode = StreamMode::AwaitingResponse { credit: Some(c) };
        }
        StreamMode::FastKv {
            method,
            auth_token,
            buf,
            permits,
            ..
        } => {
            let m = *method;
            let tok = auth_token.take();
            let raw = buf.split().freeze();
            let perms = std::mem::take(permits);
            let rpc_t0 = s.rpc_t0;
            let deadline = s.deadline;
            s.mode = StreamMode::AwaitingResponse { credit: None };
            if raw.len() < 5 {
                st.send_grpc_status(sid, &Status::internal("truncated gRPC frame"));
                st.metrics_batch.grpc_err += 1;
                return;
            }
            let msg_len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
            if msg_len > max_req_bytes {
                st.send_grpc_status(
                    sid,
                    &Status::resource_exhausted("etcdserver: request is too large"),
                );
                st.metrics_batch.grpc_err += 1;
                return;
            }
            if raw.len() < 5 + msg_len {
                st.send_grpc_status(sid, &Status::internal("incomplete gRPC frame payload"));
                st.metrics_batch.grpc_err += 1;
                return;
            }
            let payload = raw.slice(5..5 + msg_len);
            let creds = extract_unary_auth_creds(node, tok.as_deref(), peer_cn);
            spawn_kv_fallback_core(
                sid,
                svc.clone(),
                Arc::clone(node),
                FallbackKvReq {
                    method: m,
                    payload,
                    creds,
                },
                bridge_out_tx.clone(),
                deadline,
                rpc_t0,
                perms,
            );
        }
        StreamMode::AwaitingResponse { .. } => {}
    }
    let _ = (&mut dummy_ok, &mut dummy_err);
}

#[allow(clippy::too_many_arguments)]
fn complete_stream_end_stream_with_counters(
    st: &mut H2ConnState,
    sid: u32,
    node: &Arc<KvoxNode>,
    svc: &GrpcService,
    http_probe: &HttpProbeFn,
    peer_cn: Option<&Arc<str>>,
    write_done_tx: &mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
    bridge_out_tx: &mpsc::Sender<BridgeOutMsg>,
    max_req_bytes: usize,
    inline_range_ok: &mut u64,
    inline_range_err: &mut u64,
) {
    let Some(s) = st.streams.get_mut(&sid) else {
        return;
    };
    s.recv_state = RecvState::HalfClosedRemote;
    match &mut s.mode {
        StreamMode::HttpProbe { method, path } => {
            let m = *method;
            let p = std::mem::take(path);
            emit_http_probe_response(st, sid, m, &p, http_probe);
        }
        StreamMode::NativeWatch { credit, .. } => {
            let c = Arc::clone(credit);
            s.mode = StreamMode::AwaitingResponse { credit: Some(c) };
        }
        StreamMode::TonicBridge { in_tx, credit, .. } => {
            let _ = in_tx.take();
            let c = Arc::clone(credit);
            s.mode = StreamMode::AwaitingResponse { credit: Some(c) };
        }
        StreamMode::FastKv {
            method,
            auth_token,
            buf,
            permits,
            ..
        } => {
            let m = *method;
            let tok = auth_token.take();
            let raw = buf.split().freeze();
            let perms = std::mem::take(permits);
            let rpc_t0 = s.rpc_t0;
            let deadline = s.deadline;
            s.mode = StreamMode::AwaitingResponse { credit: None };
            let raw_len = raw.len();
            let raw_ref = raw.clone();
            let _ = raw_len;
            dispatch_fast_kv_slice(
                sid,
                m,
                tok.as_deref(),
                &raw_ref,
                Some(raw),
                perms,
                rpc_t0,
                deadline,
                st,
                node,
                svc,
                peer_cn,
                write_done_tx,
                bridge_out_tx,
                max_req_bytes,
                inline_range_ok,
                inline_range_err,
            );
        }
        StreamMode::AwaitingResponse { .. } => {}
    }
}

#[inline]
fn extract_unary_auth_creds(
    node: &KvoxNode,
    token: Option<&str>,
    peer_cn: Option<&Arc<str>>,
) -> AuthCreds {
    if !node.is_auth_enabled() {
        return AuthCreds::None;
    }
    extract_stream_creds(node, token, peer_cn)
}

#[inline]
fn extract_stream_creds(
    node: &KvoxNode,
    token: Option<&str>,
    peer_cn: Option<&Arc<str>>,
) -> AuthCreds {
    if let Some(t) = token {
        return AuthCreds::Token(t.to_owned());
    }
    if node.cfg.client_tls.client_cert_auth {
        if let Some(cn) = peer_cn {
            return AuthCreds::CertCn(cn.to_string());
        }
    }
    AuthCreds::None
}

#[allow(clippy::too_many_arguments)]
fn dispatch_fast_kv_slice(
    sid: u32,
    method: FastKvMethod,
    auth_token: Option<&str>,
    raw_frame: &[u8],
    owned_raw: Option<Bytes>,
    permits: SmallVec<[OwnedSemaphorePermit; 4]>,
    rpc_t0: Instant,
    deadline: Option<tokio::time::Instant>,
    st: &mut H2ConnState,
    node: &Arc<KvoxNode>,
    svc: &GrpcService,
    peer_cn: Option<&Arc<str>>,
    write_done_tx: &mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
    bridge_out_tx: &mpsc::Sender<BridgeOutMsg>,
    max_req_bytes: usize,
    inline_range_ok: &mut u64,
    inline_range_err: &mut u64,
) {
    if raw_frame.len() < 5 {
        st.send_grpc_status(sid, &Status::internal("truncated gRPC frame"));
        st.metrics_batch.grpc_err += 1;
        return;
    }
    let compressed = raw_frame[0];
    let msg_len =
        u32::from_be_bytes([raw_frame[1], raw_frame[2], raw_frame[3], raw_frame[4]]) as usize;
    if msg_len > max_req_bytes {
        st.send_grpc_status(
            sid,
            &Status::resource_exhausted("etcdserver: request is too large"),
        );
        st.metrics_batch.grpc_err += 1;
        return;
    }
    if compressed != 0 {
        st.send_grpc_status(
            sid,
            &Status::unimplemented("compressed flag set without grpc-encoding"),
        );
        st.metrics_batch.grpc_err += 1;
        return;
    }
    if raw_frame.len() < 5 + msg_len {
        st.send_grpc_status(sid, &Status::internal("incomplete gRPC frame payload"));
        st.metrics_batch.grpc_err += 1;
        return;
    }
    let payload_slice = &raw_frame[5..5 + msg_len];
    let materialize_payload = || -> Bytes {
        match &owned_raw {
            Some(r) => r.slice(5..5 + msg_len),
            None => Bytes::copy_from_slice(payload_slice),
        }
    };
    let creds = extract_unary_auth_creds(node, auth_token, peer_cn);

    match method {
        FastKvMethod::Range => {
            if let Some((key_slice, serializable, keys_only)) =
                crate::h2grpc::parse_simple_range_payload(payload_slice)
            {
                if !serializable && node.is_learner() {
                    st.send_grpc_status(
                        sid,
                        &Status::failed_precondition("etcdserver: rpc not supported for learner"),
                    );
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
                if node.is_auth_enabled() {
                    if let Err(e) = node.check_kv_permission(&creds, key_slice, &[], false) {
                        st.send_grpc_status(sid, &map_node_err(e));
                        st.metrics_batch.grpc_err += 1;
                        return;
                    }
                }
                if !serializable
                    && (node.is_draining()
                        || (!node.is_leader()
                            && (node.is_auth_enabled() || !node.can_follower_read_index())))
                {
                    spawn_kv_fallback_core(
                        sid,
                        svc.clone(),
                        Arc::clone(node),
                        FallbackKvReq {
                            method: FastKvMethod::Range,
                            payload: materialize_payload(),
                            creds,
                        },
                        bridge_out_tx.clone(),
                        deadline,
                        rpc_t0,
                        permits,
                    );
                    return;
                }

                let cid = node.cfg.cluster_id;
                let mid = node.cfg.node_id;
                st.enc_buf.clear();
                if let Some(inline_res) =
                    node.try_inline_fast_get_with(key_slice, serializable, |rev, raft_term, kv| {
                        st.enc_buf.clear();
                        encode_range_single_slice_into(
                            cid,
                            mid,
                            rev,
                            raft_term,
                            kv,
                            keys_only,
                            &mut st.enc_buf,
                        );
                    })
                {
                    st.metrics_batch.kv_range += 1;
                    match inline_res {
                        Ok(((), was_lease)) => {
                            if was_lease {
                                st.metrics_batch.lease_hits += 1;
                            }
                            st.send_enc_buf_grpc_unary(sid);
                            *inline_range_ok += 1;
                        }
                        Err(e) => {
                            st.send_grpc_status(sid, &map_node_err(e));
                            st.metrics_batch.grpc_err += 1;
                            *inline_range_err += 1;
                        }
                    }
                    return;
                }

                // Batched linearizable ReadIndex (default `--lease-read=false`).
                st.metrics_batch.kv_range += 1;
                let payload_bytes = materialize_payload();
                let key = Bytes::copy_from_slice(key_slice);
                st.staged_batch_reads.push(StagedBatchRead {
                    sid,
                    kind: PendingReadKind::SingleKey { key, keys_only },
                    fallback_req: FallbackKvReq {
                        method: FastKvMethod::Range,
                        payload: payload_bytes,
                        creds,
                    },
                    permits,
                    rpc_t0,
                    deadline,
                });
                return;
            }

            let payload_bytes = materialize_payload();
            let req = match etcdserverpb::RangeRequest::decode(payload_bytes.clone()) {
                Ok(r) => r,
                Err(e) => {
                    st.send_grpc_status(
                        sid,
                        &Status::invalid_argument(format!("invalid RangeRequest: {e}")),
                    );
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            };
            if !req.serializable && node.is_learner() {
                st.send_grpc_status(
                    sid,
                    &Status::failed_precondition("etcdserver: rpc not supported for learner"),
                );
                st.metrics_batch.grpc_err += 1;
                return;
            }
            if node.is_auth_enabled() {
                if let Err(e) = node.check_kv_permission(&creds, &req.key, &req.range_end, false) {
                    st.send_grpc_status(sid, &map_node_err(e));
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            }
            let serializable = req.serializable;
            let keys_only = req.keys_only;
            if !serializable
                && (node.is_draining()
                    || (!node.is_leader()
                        && (node.is_auth_enabled() || !node.can_follower_read_index())))
            {
                spawn_kv_fallback_core(
                    sid,
                    svc.clone(),
                    Arc::clone(node),
                    FallbackKvReq {
                        method: FastKvMethod::Range,
                        payload: payload_bytes,
                        creds,
                    },
                    bridge_out_tx.clone(),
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
                        st.enc_buf.clear();
                        encode_range_single_slice_into(
                            cid,
                            mid,
                            rev,
                            raft_term,
                            kv,
                            keys_only,
                            &mut st.enc_buf,
                        );
                    })
                {
                    st.metrics_batch.kv_range += 1;
                    match inline_res {
                        Ok(((), was_lease)) => {
                            if was_lease {
                                st.metrics_batch.lease_hits += 1;
                            }
                            st.send_enc_buf_grpc_unary(sid);
                            *inline_range_ok += 1;
                        }
                        Err(e) => {
                            st.send_grpc_status(sid, &map_node_err(e));
                            st.metrics_batch.grpc_err += 1;
                            *inline_range_err += 1;
                        }
                    }
                    return;
                }
                st.metrics_batch.kv_range += 1;
                st.staged_batch_reads.push(StagedBatchRead {
                    sid,
                    kind: PendingReadKind::SingleKey {
                        key: req.key,
                        keys_only,
                    },
                    fallback_req: FallbackKvReq {
                        method: FastKvMethod::Range,
                        payload: payload_bytes,
                        creds,
                    },
                    permits,
                    rpc_t0,
                    deadline,
                });
                return;
            }

            let cmd = RangeCmd::from_proto(req);
            if serializable {
                st.metrics_batch.kv_range += 1;
                let elapsed_ns = rpc_t0.elapsed().as_nanos() as u64;
                match node.mvcc.range(&cmd) {
                    Ok(out) => {
                        st.enc_buf.clear();
                        encode_range_output_into(
                            node.cfg.cluster_id,
                            node.cfg.node_id,
                            node.current_term(),
                            &out,
                            keys_only,
                            &mut st.enc_buf,
                        );
                        st.send_enc_buf_grpc_unary(sid);
                        st.metrics_batch.grpc_ok += 1;
                        st.metrics_batch.range_hist.record_ns(elapsed_ns);
                        st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                    }
                    Err(e) => {
                        st.send_grpc_status(sid, &map_node_err(NodeError::Mvcc(e)));
                        st.metrics_batch.grpc_err += 1;
                        st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                    }
                }
                return;
            }

            if node.shared.lease_read_enabled
                && node.shared.is_leader.load(Ordering::Acquire)
                && node.shared.term_ready.load(Ordering::Acquire)
            {
                let term_before = node.shared.term.load(Ordering::Acquire);
                let single_node = node.shared.voter_count.load(Ordering::Acquire) == 1;
                let valid_now =
                    single_node || node.shared.lease_valid_until_ms.load(Ordering::Acquire) > 0;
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
                        st.metrics_batch.kv_range += 1;
                        st.metrics_batch.lease_hits += 1;
                        let elapsed_ns = rpc_t0.elapsed().as_nanos() as u64;
                        match res {
                            Ok(out) => {
                                st.enc_buf.clear();
                                encode_range_output_into(
                                    node.cfg.cluster_id,
                                    node.cfg.node_id,
                                    term_before,
                                    &out,
                                    keys_only,
                                    &mut st.enc_buf,
                                );
                                st.send_enc_buf_grpc_unary(sid);
                                st.metrics_batch.grpc_ok += 1;
                                st.metrics_batch.range_hist.record_ns(elapsed_ns);
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                            Err(e) => {
                                st.send_grpc_status(sid, &map_node_err(NodeError::Mvcc(e)));
                                st.metrics_batch.grpc_err += 1;
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                        }
                        return;
                    }
                }
            }

            st.metrics_batch.kv_range += 1;
            st.staged_batch_reads.push(StagedBatchRead {
                sid,
                kind: PendingReadKind::Range { cmd, keys_only },
                fallback_req: FallbackKvReq {
                    method: FastKvMethod::Range,
                    payload: payload_bytes,
                    creds,
                },
                permits,
                rpc_t0,
                deadline,
            });
        }

        FastKvMethod::Put => {
            let payload_bytes = materialize_payload();
            let req = match etcdserverpb::PutRequest::decode(payload_bytes.clone()) {
                Ok(r) => r,
                Err(e) => {
                    st.send_grpc_status(
                        sid,
                        &Status::invalid_argument(format!("invalid PutRequest: {e}")),
                    );
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            };
            if node.is_auth_enabled() {
                if let Err(e) = node.check_put_permission(&creds, &req.key, req.prev_kv, req.lease)
                {
                    st.send_grpc_status(sid, &map_node_err(e));
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            }
            let est_cost = 256 + req.key.len() + req.value.len();
            let direct_leader = node.is_leader() && !node.is_draining();
            let direct_fwd =
                !node.is_leader() && !node.is_auth_enabled() && node.can_peer_forward_writes();
            if (!direct_leader && !direct_fwd) || !node.write_quota_fast_ok(est_cost) {
                spawn_kv_fallback_core(
                    sid,
                    svc.clone(),
                    Arc::clone(node),
                    FallbackKvReq {
                        method: FastKvMethod::Put,
                        payload: payload_bytes,
                        creds,
                    },
                    bridge_out_tx.clone(),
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
            let submit_res = if direct_leader {
                node.try_propose_direct(cmd, sid, write_done_tx.clone())
            } else {
                node.try_forward_propose_direct(cmd, sid, write_done_tx.clone())
            };
            match submit_res {
                Ok(()) => {
                    st.metrics_batch.kv_put += 1;
                    st.pending_writes.insert(
                        sid,
                        PendingH2Write {
                            fallback_req: FallbackKvReq {
                                method: FastKvMethod::Put,
                                payload: payload_bytes,
                                creds,
                            },
                            rpc_t0,
                            deadline,
                            _permits: permits,
                        },
                    );
                }
                Err(_) => {
                    spawn_kv_fallback_core(
                        sid,
                        svc.clone(),
                        Arc::clone(node),
                        FallbackKvReq {
                            method: FastKvMethod::Put,
                            payload: payload_bytes,
                            creds,
                        },
                        bridge_out_tx.clone(),
                        deadline,
                        rpc_t0,
                        permits,
                    );
                }
            }
        }

        FastKvMethod::DeleteRange => {
            let payload_bytes = materialize_payload();
            let req = match etcdserverpb::DeleteRangeRequest::decode(payload_bytes.clone()) {
                Ok(r) => r,
                Err(e) => {
                    st.send_grpc_status(
                        sid,
                        &Status::invalid_argument(format!("invalid DeleteRangeRequest: {e}")),
                    );
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            };
            if node.is_auth_enabled() {
                if let Err(e) =
                    node.check_delete_permission(&creds, &req.key, &req.range_end, req.prev_kv)
                {
                    st.send_grpc_status(sid, &map_node_err(e));
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            }
            let direct_leader = node.is_leader() && !node.is_draining();
            let direct_fwd =
                !node.is_leader() && !node.is_auth_enabled() && node.can_peer_forward_writes();
            if !direct_leader && !direct_fwd {
                spawn_kv_fallback_core(
                    sid,
                    svc.clone(),
                    Arc::clone(node),
                    FallbackKvReq {
                        method: FastKvMethod::DeleteRange,
                        payload: payload_bytes,
                        creds,
                    },
                    bridge_out_tx.clone(),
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
            let submit_res = if direct_leader {
                node.try_propose_direct(cmd, sid, write_done_tx.clone())
            } else {
                node.try_forward_propose_direct(cmd, sid, write_done_tx.clone())
            };
            match submit_res {
                Ok(()) => {
                    st.metrics_batch.kv_delete += 1;
                    st.pending_writes.insert(
                        sid,
                        PendingH2Write {
                            fallback_req: FallbackKvReq {
                                method: FastKvMethod::DeleteRange,
                                payload: payload_bytes,
                                creds,
                            },
                            rpc_t0,
                            deadline,
                            _permits: permits,
                        },
                    );
                }
                Err(_) => {
                    spawn_kv_fallback_core(
                        sid,
                        svc.clone(),
                        Arc::clone(node),
                        FallbackKvReq {
                            method: FastKvMethod::DeleteRange,
                            payload: payload_bytes,
                            creds,
                        },
                        bridge_out_tx.clone(),
                        deadline,
                        rpc_t0,
                        permits,
                    );
                }
            }
        }

        FastKvMethod::Txn => {
            let payload_bytes = materialize_payload();
            let req = match etcdserverpb::TxnRequest::decode(payload_bytes.clone()) {
                Ok(r) => r,
                Err(e) => {
                    st.send_grpc_status(
                        sid,
                        &Status::invalid_argument(format!("invalid TxnRequest: {e}")),
                    );
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            };
            let txn_cmd = match TxnCmd::try_from_proto(req) {
                Ok(c) => c,
                Err(msg) => {
                    st.send_grpc_status(sid, &Status::invalid_argument(msg));
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            };
            if node.is_auth_enabled() {
                if let Err(e) = node.check_txn_permission(&creds, &txn_cmd) {
                    st.send_grpc_status(sid, &map_node_err(e));
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            }
            if txn_cmd.is_readonly() {
                if node.is_draining()
                    || (!node.is_leader()
                        && (node.is_auth_enabled() || !node.can_follower_read_index()))
                {
                    spawn_kv_fallback_core(
                        sid,
                        svc.clone(),
                        Arc::clone(node),
                        FallbackKvReq {
                            method: FastKvMethod::Txn,
                            payload: payload_bytes,
                            creds,
                        },
                        bridge_out_tx.clone(),
                        deadline,
                        rpc_t0,
                        permits,
                    );
                    return;
                }
                st.metrics_batch.kv_txn += 1;
                if node.shared.lease_read_enabled
                    && node.shared.is_leader.load(Ordering::Acquire)
                    && node.shared.term_ready.load(Ordering::Acquire)
                {
                    let term_before = node.shared.term.load(Ordering::Acquire);
                    let single_node = node.shared.voter_count.load(Ordering::Acquire) == 1;
                    let valid_now =
                        single_node || node.shared.lease_valid_until_ms.load(Ordering::Acquire) > 0;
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
                            st.metrics_batch.lease_hits += 1;
                            match res {
                                Ok(out) => {
                                    st.enc_buf.clear();
                                    encode_txn_output_into(
                                        node.cfg.cluster_id,
                                        node.cfg.node_id,
                                        term_before,
                                        &out,
                                        &mut st.enc_buf,
                                    );
                                    st.send_enc_buf_grpc_unary(sid);
                                    st.metrics_batch.grpc_ok += 1;
                                    st.metrics_batch.txn_hist.record_ns(elapsed_ns);
                                    st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                                Err(e) => {
                                    st.send_grpc_status(sid, &map_node_err(NodeError::Mvcc(e)));
                                    st.metrics_batch.grpc_err += 1;
                                    st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                            }
                            return;
                        }
                    }
                }
                st.staged_batch_reads.push(StagedBatchRead {
                    sid,
                    kind: PendingReadKind::ReadOnlyTxn { cmd: txn_cmd },
                    fallback_req: FallbackKvReq {
                        method: FastKvMethod::Txn,
                        payload: payload_bytes,
                        creds,
                    },
                    permits,
                    rpc_t0,
                    deadline,
                });
                return;
            }

            let est_cost = txn_cmd.estimated_write_bytes();
            let direct_leader = node.is_leader() && !node.is_draining();
            let direct_fwd =
                !node.is_leader() && !node.is_auth_enabled() && node.can_peer_forward_writes();
            if (!direct_leader && !direct_fwd)
                || (est_cost > 0 && !node.write_quota_fast_ok(est_cost))
            {
                spawn_kv_fallback_core(
                    sid,
                    svc.clone(),
                    Arc::clone(node),
                    FallbackKvReq {
                        method: FastKvMethod::Txn,
                        payload: payload_bytes,
                        creds,
                    },
                    bridge_out_tx.clone(),
                    deadline,
                    rpc_t0,
                    permits,
                );
                return;
            }
            let cmd = StateMachineCommand::Txn(txn_cmd);
            let submit_res = if direct_leader {
                node.try_propose_direct(cmd, sid, write_done_tx.clone())
            } else {
                node.try_forward_propose_direct(cmd, sid, write_done_tx.clone())
            };
            match submit_res {
                Ok(()) => {
                    st.metrics_batch.kv_txn += 1;
                    st.pending_writes.insert(
                        sid,
                        PendingH2Write {
                            fallback_req: FallbackKvReq {
                                method: FastKvMethod::Txn,
                                payload: payload_bytes,
                                creds,
                            },
                            rpc_t0,
                            deadline,
                            _permits: permits,
                        },
                    );
                }
                Err(_) => {
                    spawn_kv_fallback_core(
                        sid,
                        svc.clone(),
                        Arc::clone(node),
                        FallbackKvReq {
                            method: FastKvMethod::Txn,
                            payload: payload_bytes,
                            creds,
                        },
                        bridge_out_tx.clone(),
                        deadline,
                        rpc_t0,
                        permits,
                    );
                }
            }
        }
    }
}

fn resolve_pending_reads(
    st: &mut H2ConnState,
    node: &Arc<KvoxNode>,
    svc: &GrpcService,
    bridge_out_tx: &mpsc::Sender<BridgeOutMsg>,
    cluster_id: u64,
    member_id: u64,
) {
    // O(1) zero-syscall fast exit when the oldest pending batch is still awaiting its
    // ReadIndex heartbeat and has no `grpc-timeout` deadlines.
    if st.pending_reads.len() == 1 {
        if let Some(front) = st.pending_reads.front() {
            if !front.has_deadlines {
                if let PendingReadStage::WaitingReadIndex { slot, .. } = &front.stage {
                    if slot.poll_ready().is_none() {
                        return;
                    }
                }
            }
        }
    }

    let cur_applied = node.applied_index();
    let cur_term = node.current_term();
    let now_t = Instant::now();
    let any_deadlines = st.pending_reads.iter().any(|b| b.has_deadlines);
    let now_tokio = any_deadlines.then(tokio::time::Instant::now);

    let batch_count = st.pending_reads.len();
    for _ in 0..batch_count {
        let Some(mut batch) = st.pending_reads.pop_front() else {
            break;
        };
        if batch.items.is_empty() {
            continue;
        }
        if batch.has_deadlines {
            if let Some(nt) = now_tokio {
                let mut i = 0;
                while i < batch.items.len() {
                    if batch.items[i].deadline.is_some_and(|dl| nt >= dl) {
                        let expired = batch.items.remove(i);
                        st.send_grpc_status(
                            expired.sid,
                            &Status::deadline_exceeded("grpc-timeout deadline exceeded"),
                        );
                        st.metrics_batch.grpc_err += 1;
                        st.metrics_batch.grpc_hist.record_ns(
                            now_t.saturating_duration_since(expired.rpc_t0).as_nanos() as u64,
                        );
                    } else {
                        i += 1;
                    }
                }
                if batch.items.is_empty() {
                    continue;
                }
            }
        }

        let mut transition_to_applied: Option<(u64, u64)> = None;
        let mut ready_to_exec: Option<u64> = None;
        let mut err_to_handle: Option<NodeError> = None;

        match &batch.stage {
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
                    err_to_handle = Some(NodeError::Storage(kvox_storage::StorageError::Io(
                        io::Error::other("node poisoned after persistence failure"),
                    )));
                } else if cur_applied >= *required_index {
                    ready_to_exec = Some(*term);
                } else if cur_term != *term
                    || node.is_learner()
                    || (!node.is_leader() && node.leader_id().is_none())
                {
                    err_to_handle = Some(NodeError::Consensus(
                        kvox_consensus::ConsensusError::NotLeader {
                            leader_id: node.leader_id(),
                        },
                    ));
                }
            }
        }

        if let Some((req_idx, t)) = transition_to_applied {
            batch.stage = PendingReadStage::WaitingApplied {
                required_index: req_idx,
                term: t,
            };
            st.pending_reads.push_back(batch);
            continue;
        }

        if let Some(err) = err_to_handle {
            let retryable = is_read_retryable_err(&err);
            let err_status = (!retryable).then(|| map_node_err(err));
            for item in batch.items {
                if retryable {
                    spawn_kv_fallback_core(
                        item.sid,
                        svc.clone(),
                        Arc::clone(node),
                        item.fallback_req,
                        bridge_out_tx.clone(),
                        item.deadline,
                        item.rpc_t0,
                        item.permits,
                    );
                } else if let Some(ref st_err) = err_status {
                    st.send_grpc_status(item.sid, st_err);
                    st.metrics_batch.grpc_err += 1;
                    st.metrics_batch
                        .grpc_hist
                        .record_ns(now_t.saturating_duration_since(item.rpc_t0).as_nanos() as u64);
                }
            }
            continue;
        }

        if let Some(raft_term) = ready_to_exec {
            for item in batch.items {
                let elapsed_ns = now_t.saturating_duration_since(item.rpc_t0).as_nanos() as u64;
                match item.kind {
                    PendingReadKind::SingleKey { key, keys_only } => {
                        match node.mvcc.fast_point_read_with(&key, |rev, kv| {
                            st.enc_buf.clear();
                            encode_range_single_slice_into(
                                cluster_id,
                                member_id,
                                rev,
                                raft_term,
                                kv,
                                keys_only,
                                &mut st.enc_buf,
                            );
                        }) {
                            Ok(()) => {
                                st.send_enc_buf_grpc_unary(item.sid);
                                st.metrics_batch.grpc_ok += 1;
                                st.metrics_batch.range_hist.record_ns(elapsed_ns);
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                            Err(e) => {
                                st.send_grpc_status(item.sid, &map_node_err(NodeError::Mvcc(e)));
                                st.metrics_batch.grpc_err += 1;
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                        }
                    }
                    PendingReadKind::Range { cmd, keys_only } => match node.mvcc.range(&cmd) {
                        Ok(out) => {
                            st.enc_buf.clear();
                            encode_range_output_into(
                                cluster_id,
                                member_id,
                                raft_term,
                                &out,
                                keys_only,
                                &mut st.enc_buf,
                            );
                            st.send_enc_buf_grpc_unary(item.sid);
                            st.metrics_batch.grpc_ok += 1;
                            st.metrics_batch.range_hist.record_ns(elapsed_ns);
                            st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                        }
                        Err(e) => {
                            st.send_grpc_status(item.sid, &map_node_err(NodeError::Mvcc(e)));
                            st.metrics_batch.grpc_err += 1;
                            st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                        }
                    },
                    PendingReadKind::ReadOnlyTxn { cmd } => match node.mvcc.eval_readonly_txn(&cmd)
                    {
                        Ok(out) => {
                            st.enc_buf.clear();
                            encode_txn_output_into(
                                cluster_id,
                                member_id,
                                raft_term,
                                &out,
                                &mut st.enc_buf,
                            );
                            st.send_enc_buf_grpc_unary(item.sid);
                            st.metrics_batch.grpc_ok += 1;
                            st.metrics_batch.txn_hist.record_ns(elapsed_ns);
                            st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                        }
                        Err(e) => {
                            st.send_grpc_status(item.sid, &map_node_err(NodeError::Mvcc(e)));
                            st.metrics_batch.grpc_err += 1;
                            st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                        }
                    },
                }
            }
            continue;
        }

        st.pending_reads.push_back(batch);
    }
}

fn expire_deadlines(st: &mut H2ConnState) {
    let now_tokio = tokio::time::Instant::now();
    let now_t = Instant::now();

    let expired_writes: SmallVec<[u32; 8]> = st
        .pending_writes
        .iter()
        .filter_map(|(&sid, w)| w.deadline.is_some_and(|d| now_tokio >= d).then_some(sid))
        .collect();
    for sid in expired_writes {
        if let Some(w) = st.pending_writes.remove(&sid) {
            st.send_grpc_status(
                sid,
                &Status::deadline_exceeded("grpc-timeout deadline exceeded"),
            );
            st.metrics_batch.grpc_err += 1;
            st.metrics_batch
                .grpc_hist
                .record_ns(now_t.saturating_duration_since(w.rpc_t0).as_nanos() as u64);
        }
    }

    let expired_streams: SmallVec<[u32; 8]> = st
        .streams
        .iter()
        .filter_map(|(&sid, s)| {
            (matches!(s.mode, StreamMode::FastKv { .. })
                && s.deadline.is_some_and(|d| now_tokio >= d))
            .then_some(sid)
        })
        .collect();
    for sid in expired_streams {
        let t0 = st.streams.get(&sid).map_or(now_t, |s| s.rpc_t0);
        st.send_grpc_status(
            sid,
            &Status::deadline_exceeded("grpc-timeout deadline exceeded"),
        );
        st.metrics_batch.grpc_err += 1;
        st.metrics_batch
            .grpc_hist
            .record_ns(now_t.saturating_duration_since(t0).as_nanos() as u64);
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_kv_fallback_core(
    sid: u32,
    svc: GrpcService,
    node: Arc<KvoxNode>,
    fallback_req: FallbackKvReq,
    bridge_out_tx: mpsc::Sender<BridgeOutMsg>,
    deadline: Option<tokio::time::Instant>,
    rpc_t0: Instant,
    permits: SmallVec<[OwnedSemaphorePermit; 4]>,
) {
    use kvox_proto::etcdserverpb::kv_server::Kv;
    tokio::spawn(async move {
        let _permits = permits;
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
                let _ = bridge_out_tx
                    .send(BridgeOutMsg::GrpcUnaryOk { sid, frame })
                    .await;
                node.metrics
                    .grpc_handled_ok_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(status) => {
                let _ = bridge_out_tx
                    .send(BridgeOutMsg::GrpcStatusOnly { sid, status })
                    .await;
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

fn build_tonic_http_request_parts(
    decoded: &DecodedHeaders,
    peer_cn: Option<&Arc<str>>,
) -> http::request::Parts {
    let method = match decoded.method {
        MethodKind::Post => Method::POST,
        MethodKind::Get => Method::GET,
        MethodKind::Head => Method::HEAD,
        MethodKind::Other => Method::from_bytes(&decoded.method_raw).unwrap_or(Method::POST),
    };
    let path_str = match decoded.fast_kv {
        Some(m) => m.as_path(),
        None => std::str::from_utf8(&decoded.path).unwrap_or("/"),
    };
    let uri = Uri::try_from(path_str).unwrap_or_else(|_| Uri::from_static("/"));
    let mut builder = HttpRequest::builder()
        .method(method)
        .uri(uri)
        .version(http::Version::HTTP_2);
    if let Some(headers) = builder.headers_mut() {
        if decoded.is_grpc_content_type {
            headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/grpc"),
            );
        }
        headers.insert(http::header::TE, HeaderValue::from_static("trailers"));
        if !decoded.grpc_encoding.is_empty() {
            if let Ok(v) = HeaderValue::from_bytes(&decoded.grpc_encoding) {
                headers.insert(HeaderName::from_static("grpc-encoding"), v);
            }
        }
        if !decoded.grpc_accept_encoding.is_empty() {
            if let Ok(v) = HeaderValue::from_bytes(&decoded.grpc_accept_encoding) {
                headers.insert(HeaderName::from_static("grpc-accept-encoding"), v);
            }
        }
        if decoded.has_leader {
            headers.insert(
                HeaderName::from_static("hasleader"),
                HeaderValue::from_static("true"),
            );
        }
        if let Some(ref tok) = decoded.auth_token {
            if let Ok(v) = HeaderValue::from_str(tok) {
                headers.insert(HeaderName::from_static("token"), v);
            }
        }
        for (name, val) in &decoded.extra_headers {
            if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(name), HeaderValue::from_bytes(val)) {
                if !matches!(
                    hn.as_str(),
                    "content-type"
                        | "te"
                        | "grpc-encoding"
                        | "grpc-accept-encoding"
                        | "hasleader"
                        | "token"
                ) {
                    headers.append(hn, hv);
                }
            }
        }
    }
    let req = builder.body(()).unwrap_or_else(|_| HttpRequest::new(()));
    let (mut parts, ()) = req.into_parts();
    if let Some(cn) = peer_cn {
        parts.extensions.insert(PeerCertCn(Arc::clone(cn)));
    }
    parts
}

#[allow(clippy::too_many_arguments)]
fn spawn_tonic_bridge_task(
    sid: u32,
    req: HttpRequest<tonic::body::BoxBody>,
    mut routes: Routes,
    node: Arc<KvoxNode>,
    bridge_out_tx: mpsc::Sender<BridgeOutMsg>,
    credit: Arc<StreamSendCredit>,
    state: Arc<LazyAdmissionState>,
    timeout_dur: Option<Duration>,
    rpc_t0: Instant,
) {
    tokio::spawn(async move {
        let call_fut = routes.call(req);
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
                    http::Response::from_parts(rparts, wrapped)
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
        let mut hbuf = BytesMut::with_capacity(128);
        encode_http_headers_block(&mut hbuf, Some(rparts.status), &rparts.headers);
        let is_end = rbody.is_end_stream();
        if bridge_out_tx
            .send(BridgeOutMsg::Headers {
                sid,
                block: hbuf.freeze(),
                end_stream: is_end,
            })
            .await
            .is_err()
        {
            return;
        }
        if is_end {
            return;
        }

        let mut sent_trailers = false;
        while let Some(frame_res) = rbody.frame().await {
            match frame_res {
                Ok(frame) => match frame.into_data() {
                    Ok(data) => {
                        if data.is_empty() {
                            continue;
                        }
                        if !credit.wait_for_space().await {
                            return;
                        }
                        credit.add_queued(data.len());
                        if bridge_out_tx
                            .send(BridgeOutMsg::Data {
                                sid,
                                data,
                                end_stream: false,
                            })
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            let mut tbuf = BytesMut::with_capacity(64);
                            encode_http_headers_block(&mut tbuf, None, &trailers);
                            let _ = bridge_out_tx
                                .send(BridgeOutMsg::Trailers {
                                    sid,
                                    block: tbuf.freeze(),
                                })
                                .await;
                            sent_trailers = true;
                            break;
                        }
                    }
                },
                Err(status) => {
                    let mut tbuf = BytesMut::with_capacity(64);
                    encode_grpc_status_block(&mut tbuf, &status, false);
                    let _ = bridge_out_tx
                        .send(BridgeOutMsg::Trailers {
                            sid,
                            block: tbuf.freeze(),
                        })
                        .await;
                    sent_trailers = true;
                    break;
                }
            }
        }
        if !sent_trailers {
            let _ = bridge_out_tx
                .send(BridgeOutMsg::Data {
                    sid,
                    data: Bytes::new(),
                    end_stream: true,
                })
                .await;
        }
    });
}

/// Native zero-`BoxBody` bidirectional Watch stream pump connected directly to `h2core`'s
/// coalesced outbound frame writer — eliminates `tonic::Streaming`, `BoxBody`, `h2::SendStream`
/// mutexes, and per-event `HeaderMap` allocations while enforcing 100% of RBAC, `hasleader`,
/// fragmentation, progress-notify, and zero-drop backpressure invariants.
#[allow(clippy::too_many_arguments)]
fn spawn_native_watch(
    sid: u32,
    node: Arc<KvoxNode>,
    token: AuthCreds,
    require_leader: bool,
    deadline: Option<tokio::time::Instant>,
    mut in_rx: mpsc::Receiver<Bytes>,
    bridge_out_tx: mpsc::Sender<BridgeOutMsg>,
    credit: Arc<StreamSendCredit>,
) {
    tokio::spawn(async move {
        if node.is_learner() {
            let _ = bridge_out_tx
                .send(BridgeOutMsg::GrpcStatusOnly {
                    sid,
                    status: Status::failed_precondition(
                        "etcdserver: rpc not supported for learner",
                    ),
                })
                .await;
            return;
        }
        if require_leader && node.leader_id().is_none() {
            let _ = bridge_out_tx
                .send(BridgeOutMsg::GrpcStatusOnly {
                    sid,
                    status: Status::unavailable("etcdserver: no leader"),
                })
                .await;
            return;
        }
        if node.is_auth_enabled() {
            if let Err(err) = node.check_authenticated(&token) {
                let _ = bridge_out_tx
                    .send(BridgeOutMsg::GrpcStatusOnly {
                        sid,
                        status: map_node_err(err),
                    })
                    .await;
                return;
            }
        }

        // Send initial gRPC 200 OK headers for the bidirectional Watch stream.
        if bridge_out_tx
            .send(BridgeOutMsg::Headers {
                sid,
                block: Bytes::from_static(GRPC_OK_HEADERS_BLOCK),
                end_stream: false,
            })
            .await
            .is_err()
        {
            return;
        }

        let make_header = |rev: i64| etcdserverpb::ResponseHeader {
            cluster_id: node.cfg.cluster_id,
            member_id: node.cfg.node_id,
            revision: rev,
            raft_term: node.current_term(),
        };

        let mut frame_buf = BytesMut::with_capacity(4096);
        let mut send_buf = BytesMut::with_capacity(4096);
        let mut active: FxHashMap<i64, (Arc<Watcher>, i64, Bytes, Bytes, bool)> =
            FxHashMap::default();
        let mut rx_map: StreamMap<i64, ReceiverStream<etcdserverpb::WatchResponse>> =
            StreamMap::new();
        let max_per_stream = node.cfg.max_watchers_per_stream.max(1);
        let mut auth_check_iv = tokio::time::interval(Duration::from_secs(1));
        auth_check_iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_checked_auth_rev = node.mvcc.auth_revision();
        let leader_check_period =
            Duration::from_millis(node.cfg.election_timeout_min_ms.clamp(50, 300));
        let mut leader_check_iv = tokio::time::interval(leader_check_period);
        leader_check_iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let prog_secs = node.cfg.watch_progress_notify_interval_secs;
        let mut progress_iv = if prog_secs > 0 {
            let mut iv = tokio::time::interval(Duration::from_secs(prog_secs));
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            iv.tick().await;
            Some(iv)
        } else {
            None
        };

        let encode_resp = |dst: &mut BytesMut, resp: &etcdserverpb::WatchResponse| {
            let len = resp.encoded_len();
            dst.reserve(5 + len);
            dst.put_u8(0);
            dst.put_u32(len as u32);
            let _ = resp.encode(dst);
        };

        let mut terminal_status: Option<Status> = None;

        'watch_loop: loop {
            if !send_buf.is_empty() {
                if !credit.wait_for_space().await {
                    break;
                }
                let data = send_buf.split().freeze();
                credit.add_queued(data.len());
                if bridge_out_tx
                    .send(BridgeOutMsg::Data {
                        sid,
                        data,
                        end_stream: false,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }

            let deadline_fut = async {
                match deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            };

            let progress_fut = async {
                match progress_iv.as_mut() {
                    Some(iv) => {
                        iv.tick().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                biased;

                _ = deadline_fut => {
                    terminal_status = Some(Status::deadline_exceeded(
                        "grpc-timeout deadline exceeded",
                    ));
                    break 'watch_loop;
                }

                _ = leader_check_iv.tick(), if require_leader => {
                    if node.leader_id().is_none() {
                        terminal_status = Some(Status::unavailable("etcdserver: no leader"));
                        break 'watch_loop;
                    }
                }

                _ = progress_fut => {
                    if !active.is_empty() {
                        let cur_rev = node.mvcc.current_revision();
                        let term = node.current_term();
                        for (w, _, _, _, _) in active.values() {
                            if w.progress_notify {
                                node.watch_hub.send_progress_notify(
                                    w,
                                    node.cfg.cluster_id,
                                    node.cfg.node_id,
                                    term,
                                    cur_rev,
                                );
                            }
                        }
                    }
                }

                _ = auth_check_iv.tick() => {
                    if node.is_auth_enabled() && !active.is_empty() {
                        let cur_auth_rev = node.mvcc.auth_revision();
                        match node.verify_auth(&token) {
                            Err(_) => {
                                let cur_rev = node.mvcc.current_revision();
                                let wids: Vec<i64> = active.keys().copied().collect();
                                for wid in wids {
                                    if let Some((w, _, _, _, _)) = active.remove(&wid) {
                                        node.watch_hub.unregister(&w);
                                    }
                                    rx_map.remove(&wid);
                                    encode_resp(
                                        &mut send_buf,
                                        &etcdserverpb::WatchResponse {
                                            header: Some(make_header(cur_rev)),
                                            watch_id: wid,
                                            canceled: true,
                                            cancel_reason: "etcdserver: invalid auth token".into(),
                                            ..Default::default()
                                        },
                                    );
                                }
                                if !send_buf.is_empty() {
                                    let data = send_buf.split().freeze();
                                    credit.add_queued(data.len());
                                    let _ = bridge_out_tx
                                        .send(BridgeOutMsg::Data { sid, data, end_stream: false })
                                        .await;
                                }
                                terminal_status = Some(Status::unauthenticated(
                                    "etcdserver: invalid auth token",
                                ));
                                break 'watch_loop;
                            }
                            Ok(id) if !id.is_root && cur_auth_rev != last_checked_auth_rev => {
                                let revoked: Vec<i64> = active
                                    .iter()
                                    .filter(|(_, (_, _, k, re, _))| {
                                        !node.mvcc.auth_is_range_permitted(&id.username, k, re, false)
                                    })
                                    .map(|(&wid, _)| wid)
                                    .collect();
                                let cur_rev = node.mvcc.current_revision();
                                for wid in revoked {
                                    if let Some((w, _, _, _, _)) = active.remove(&wid) {
                                        node.watch_hub.unregister(&w);
                                    }
                                    rx_map.remove(&wid);
                                    encode_resp(
                                        &mut send_buf,
                                        &etcdserverpb::WatchResponse {
                                            header: Some(make_header(cur_rev)),
                                            watch_id: wid,
                                            canceled: true,
                                            cancel_reason: "etcdserver: permission denied".into(),
                                            ..Default::default()
                                        },
                                    );
                                }
                            }
                            Ok(_) => {}
                        }
                        last_checked_auth_rev = cur_auth_rev;
                    }
                }

                maybe_chunk = in_rx.recv() => {
                    let Some(chunk) = maybe_chunk else { break 'watch_loop; };
                    frame_buf.extend_from_slice(&chunk);
                    while frame_buf.len() >= 5 {
                        let comp = frame_buf[0];
                        let msg_len = u32::from_be_bytes([
                            frame_buf[1], frame_buf[2], frame_buf[3], frame_buf[4],
                        ]) as usize;
                        if comp != 0 {
                            terminal_status = Some(Status::unimplemented("compressed watch frame"));
                            break 'watch_loop;
                        }
                        if frame_buf.len() < 5 + msg_len {
                            break;
                        }
                        frame_buf.advance(5);
                        let payload = frame_buf.split_to(msg_len);
                        let Ok(req) = etcdserverpb::WatchRequest::decode(payload) else {
                            terminal_status = Some(Status::invalid_argument("invalid WatchRequest"));
                            break 'watch_loop;
                        };
                        match req.request_union {
                            Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(create)) => {
                                if create.start_revision < 0 {
                                    encode_resp(
                                        &mut send_buf,
                                        &etcdserverpb::WatchResponse {
                                            header: Some(make_header(node.mvcc.current_revision())),
                                            watch_id: -1,
                                            created: true,
                                            canceled: true,
                                            cancel_reason:
                                                "etcdserver: mvcc: required revision has been compacted".into(),
                                            ..Default::default()
                                        },
                                    );
                                    continue;
                                }
                                if !create.range_end.is_empty()
                                    && create.range_end.as_ref() != [0u8]
                                    && create.key >= create.range_end
                                {
                                    encode_resp(
                                        &mut send_buf,
                                        &etcdserverpb::WatchResponse {
                                            header: Some(make_header(node.mvcc.current_revision())),
                                            watch_id: -1,
                                            created: true,
                                            canceled: true,
                                            cancel_reason: "etcdserver: invalid watch range".into(),
                                            ..Default::default()
                                        },
                                    );
                                    continue;
                                }
                                if create.watch_id == -1
                                    || (create.watch_id != 0 && active.contains_key(&create.watch_id))
                                {
                                    encode_resp(
                                        &mut send_buf,
                                        &etcdserverpb::WatchResponse {
                                            header: Some(make_header(node.mvcc.current_revision())),
                                            watch_id: -1,
                                            created: true,
                                            canceled: true,
                                            cancel_reason: "mvcc: watch id already exists".into(),
                                            ..Default::default()
                                        },
                                    );
                                    continue;
                                }
                                if node.is_auth_enabled() {
                                    if let Err(err) = node.check_kv_permission(
                                        &token,
                                        &create.key,
                                        &create.range_end,
                                        false,
                                    ) {
                                        let reason = map_node_err(err).message().to_string();
                                        encode_resp(
                                            &mut send_buf,
                                            &etcdserverpb::WatchResponse {
                                                header: Some(make_header(node.mvcc.current_revision())),
                                                watch_id: -1,
                                                created: true,
                                                canceled: true,
                                                cancel_reason: reason,
                                                ..Default::default()
                                            },
                                        );
                                        continue;
                                    }
                                }
                                if active.len() >= max_per_stream {
                                    encode_resp(
                                        &mut send_buf,
                                        &etcdserverpb::WatchResponse {
                                            header: Some(make_header(node.mvcc.current_revision())),
                                            watch_id: -1,
                                            canceled: true,
                                            cancel_reason: "etcdserver: per-stream watcher quota exceeded".into(),
                                            ..Default::default()
                                        },
                                    );
                                    continue;
                                }
                                let raw_key = create.key.clone();
                                let raw_range_end = create.range_end.clone();
                                let range = KeyRange::from_etcd(create.key, create.range_end);
                                let mut filters = 0u8;
                                for f in &create.filters {
                                    if *f == etcdserverpb::watch_create_request::FilterType::Noput as i32 {
                                        filters |= FILTER_NO_PUT;
                                    } else if *f == etcdserverpb::watch_create_request::FilterType::Nodelete as i32 {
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
                                        encode_resp(
                                            &mut send_buf,
                                            &etcdserverpb::WatchResponse {
                                                header: Some(make_header(node.mvcc.current_revision())),
                                                watch_id: -1,
                                                canceled: true,
                                                cancel_reason: "etcdserver: global watcher quota exceeded".into(),
                                                ..Default::default()
                                            },
                                        );
                                    }
                                    RegisterOutcome::Compacted {
                                        watch_id,
                                        current_rev,
                                        compact_rev,
                                    } => {
                                        encode_resp(
                                            &mut send_buf,
                                            &etcdserverpb::WatchResponse {
                                                header: Some(make_header(current_rev)),
                                                watch_id,
                                                created: true,
                                                ..Default::default()
                                            },
                                        );
                                        encode_resp(
                                            &mut send_buf,
                                            &etcdserverpb::WatchResponse {
                                                header: Some(make_header(current_rev)),
                                                watch_id,
                                                canceled: true,
                                                compact_revision: compact_rev,
                                                cancel_reason: "mvcc: required revision has been compacted".into(),
                                                ..Default::default()
                                            },
                                        );
                                    }
                                    RegisterOutcome::Registered {
                                        watcher,
                                        created_rev,
                                    } => {
                                        let watch_id = watcher.watch_id;
                                        encode_resp(
                                            &mut send_buf,
                                            &etcdserverpb::WatchResponse {
                                                header: Some(make_header(created_rev)),
                                                watch_id,
                                                created: true,
                                                ..Default::default()
                                            },
                                        );
                                        let start_floor = if create.start_revision > 0 {
                                            create.start_revision - 1
                                        } else {
                                            created_rev
                                        };
                                        active.insert(
                                            watch_id,
                                            (watcher, start_floor, raw_key, raw_range_end, create.fragment),
                                        );
                                        rx_map.insert(watch_id, ReceiverStream::new(w_rx));
                                    }
                                }
                            }
                            Some(etcdserverpb::watch_request::RequestUnion::CancelRequest(cancel)) => {
                                if let Some((w, _, _, _, _)) = active.remove(&cancel.watch_id) {
                                    node.watch_hub.unregister(&w);
                                }
                                rx_map.remove(&cancel.watch_id);
                                encode_resp(
                                    &mut send_buf,
                                    &etcdserverpb::WatchResponse {
                                        header: Some(make_header(node.mvcc.current_revision())),
                                        watch_id: cancel.watch_id,
                                        canceled: true,
                                        ..Default::default()
                                    },
                                );
                            }
                            Some(etcdserverpb::watch_request::RequestUnion::ProgressRequest(_)) => {
                                if node.is_auth_enabled() {
                                    if let Err(err) = node.check_authenticated(&token) {
                                        terminal_status = Some(map_node_err(err));
                                        break 'watch_loop;
                                    }
                                }
                                let cur_rev = node.mvcc.current_revision();
                                if active.is_empty() {
                                    encode_resp(
                                        &mut send_buf,
                                        &etcdserverpb::WatchResponse {
                                            header: Some(make_header(cur_rev)),
                                            watch_id: -1,
                                            ..Default::default()
                                        },
                                    );
                                } else {
                                    let term = node.current_term();
                                    for (w, _, _, _, _) in active.values() {
                                        node.watch_hub.send_progress_notify(
                                            w,
                                            node.cfg.cluster_id,
                                            node.cfg.node_id,
                                            term,
                                            cur_rev,
                                        );
                                    }
                                }
                            }
                            None => {}
                        }
                    }
                }

                Some((first_wid, first_resp)) = rx_map.next(), if !rx_map.is_empty() => {
                    let mut cur_item = Some((first_wid, first_resp));
                    let mut drained = 0usize;
                    while let Some((wid, resp)) = cur_item {
                        let mut remove_reason: Option<Option<String>> = None;
                        if let Some((watcher, last_rev, raw_key, raw_range_end, frag_enabled)) =
                            active.get_mut(&wid)
                        {
                            let frag_enabled = *frag_enabled;
                            let mut skip_item = false;
                            if node.is_auth_enabled() {
                                if let Err(err) = node.check_kv_permission(
                                    &token,
                                    raw_key,
                                    raw_range_end,
                                    false,
                                ) {
                                    remove_reason = Some(Some(map_node_err(err).message().to_string()));
                                    skip_item = true;
                                }
                            }
                            if !skip_item {
                                if watcher.is_unsynced() {
                                    node.watch_hub.notify_unsynced();
                                }
                                if resp.canceled {
                                    encode_resp(&mut send_buf, &resp);
                                    remove_reason = Some(None);
                                    skip_item = true;
                                }
                            }
                            if !skip_item {
                                let ev_rev = resp.header.as_ref().map_or(0, |h| h.revision);
                                if !resp.events.is_empty() {
                                    if ev_rev <= *last_rev {
                                        skip_item = true;
                                    } else {
                                        *last_rev = ev_rev;
                                    }
                                } else if ev_rev > *last_rev {
                                    *last_rev = ev_rev;
                                }
                            }
                            if !skip_item {
                                // Fragment oversized WatchResponse when `fragment = true`.
                                if frag_enabled
                                    && resp.events.len() > 1
                                    && resp.encoded_len() > WATCH_FRAGMENT_BYTES
                                {
                                    let total = resp.events.len();
                                    let mut cur_events = Vec::new();
                                    let mut cur_bytes = 0usize;
                                    for (i, ev) in resp.events.into_iter().enumerate() {
                                        let ev_len = ev.encoded_len();
                                        if !cur_events.is_empty()
                                            && cur_bytes + ev_len > WATCH_FRAGMENT_BYTES
                                        {
                                            encode_resp(
                                                &mut send_buf,
                                                &etcdserverpb::WatchResponse {
                                                    header: resp.header,
                                                    watch_id: resp.watch_id,
                                                    fragment: true,
                                                    events: std::mem::take(&mut cur_events),
                                                    ..Default::default()
                                                },
                                            );
                                            cur_bytes = 0;
                                        }
                                        cur_bytes += ev_len;
                                        cur_events.push(ev);
                                        if i + 1 == total {
                                            encode_resp(
                                                &mut send_buf,
                                                &etcdserverpb::WatchResponse {
                                                    header: resp.header,
                                                    watch_id: resp.watch_id,
                                                    fragment: false,
                                                    events: std::mem::take(&mut cur_events),
                                                    ..Default::default()
                                                },
                                            );
                                        }
                                    }
                                } else {
                                    encode_resp(&mut send_buf, &resp);
                                }
                            }
                        }
                        if let Some(cancel_msg) = remove_reason {
                            if let Some((w, _, _, _, _)) = active.remove(&wid) {
                                node.watch_hub.unregister(&w);
                            }
                            rx_map.remove(&wid);
                            if let Some(reason) = cancel_msg {
                                encode_resp(
                                    &mut send_buf,
                                    &etcdserverpb::WatchResponse {
                                        header: Some(make_header(node.mvcc.current_revision())),
                                        watch_id: wid,
                                        canceled: true,
                                        cancel_reason: reason,
                                        ..Default::default()
                                    },
                                );
                            }
                        }
                        drained += 1;
                        if drained >= 64 || send_buf.len() >= 64 * 1024 || rx_map.is_empty() {
                            break;
                        }
                        cur_item = rx_map.next().now_or_never().flatten();
                    }
                }
            }
        }

        // Cleanup all registered watchers on stream exit.
        for (_, (w, _, _, _, _)) in active.drain() {
            node.watch_hub.unregister(&w);
        }

        if let Some(status) = terminal_status {
            let mut tbuf = BytesMut::with_capacity(64);
            encode_grpc_status_block(&mut tbuf, &status, false);
            let _ = bridge_out_tx
                .send(BridgeOutMsg::Trailers {
                    sid,
                    block: tbuf.freeze(),
                })
                .await;
        } else {
            let _ = bridge_out_tx
                .send(BridgeOutMsg::Trailers {
                    sid,
                    block: Bytes::from_static(GRPC_OK_TRAILERS_BLOCK),
                })
                .await;
        }
    });
}
