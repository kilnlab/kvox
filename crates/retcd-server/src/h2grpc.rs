//! Zero-allocation, lock-free, connection-owned HTTP/2 + gRPC server.
//!
//! Eliminates `tonic`/`hyper`/`axum`/`h2` cross-thread mutex contention and per-frame
//! `writev` syscalls:
//! - Each TCP connection runs inside one dedicated task with reusable `read_buf` & `write_buf`.
//! - Single-key latest `KV/Range` requests execute **completely inline** on the connection task
//!   with zero heap allocations, zero `tokio::spawn`, zero `HeaderMap`, and direct protobuf encoding.
//! - All ready responses (both inline `Range` and completed async `Put`/`Txn`/stream frames) are
//!   coalesced into a single batched `write_all` syscall per loop turn.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use prost::Message;
use retcd_mvcc::{
    CommandResult, KeyRange, MvccError, PutCmd, StateMachineCommand, StoredKv, TxnCmd,
};
use retcd_proto::curppb::curp_server::Curp;
use retcd_proto::etcdserverpb;
use retcd_proto::etcdserverpb::cluster_server::Cluster;
use retcd_proto::etcdserverpb::kv_server::Kv;
use retcd_proto::etcdserverpb::lease_client::LeaseClient;
use retcd_proto::etcdserverpb::lease_server::Lease;
use retcd_proto::etcdserverpb::maintenance_server::Maintenance;
use rustc_hash::FxHashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch as tokio_watch};
use tokio_stream::StreamExt;
use tonic::{Request, Status};

use crate::grpc::GrpcService;
use crate::hpack::{
    encode_grpc_error_headers, HpackDecoder, RpcMethod, GRPC_OK_TRAILERS, GRPC_RESP_HEADERS,
};
use crate::node::RetcdNode;
use crate::watch::{Watcher, FILTER_NO_DELETE, FILTER_NO_PUT};

const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0x00;
const FRAME_HEADERS: u8 = 0x01;
const FRAME_PRIORITY: u8 = 0x02;
const FRAME_RST_STREAM: u8 = 0x03;
const FRAME_SETTINGS: u8 = 0x04;
const FRAME_PING: u8 = 0x06;
const FRAME_GOAWAY: u8 = 0x07;
const FRAME_WINDOW_UPDATE: u8 = 0x08;
const FRAME_CONTINUATION: u8 = 0x09;

const FLAG_END_STREAM: u8 = 0x01;
const FLAG_ACK: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;

const INITIAL_RECV_WINDOW: u32 = 4 * 1024 * 1024;
const CONN_WINDOW_INC: u32 = 16 * 1024 * 1024;

/// Serves gRPC over HTTP/2 on `listen_addr` until `shutdown` fires.
pub async fn serve_h2_grpc(
    listen_addr: SocketAddr,
    node: Arc<RetcdNode>,
    mut shutdown: tokio_watch::Receiver<bool>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    let svc = GrpcService::new(Arc::clone(&node));

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _remote) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "client TCP accept error");
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let n = Arc::clone(&node);
                let s = svc.clone();
                let sd = shutdown.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(stream, n, s, sd).await {
                        tracing::debug!(error = %e, "h2 client connection ended");
                    }
                });
            }
        }
    }
    Ok(())
}

enum ConnOut {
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
    },
    StreamEnd {
        stream_id: u32,
        code: u32,
        message: String,
    },
}

struct ActiveStream {
    method: RpcMethod,
    header_buf: Vec<u8>,
    headers_complete: bool,
    data_buf: BytesMut,
    /// Present for bidirectional streaming RPCs (`Watch`, `LeaseKeepAlive`).
    stream_in_tx: Option<mpsc::Sender<Bytes>>,
    recv_unacked: u32,
}

async fn handle_connection(
    mut tcp: TcpStream,
    node: Arc<RetcdNode>,
    svc: GrpcService,
    mut shutdown: tokio_watch::Receiver<bool>,
) -> std::io::Result<()> {
    // 1. Validate HTTP/2 client connection preface.
    let mut preface = [0u8; 24];
    tcp.read_exact(&mut preface).await?;
    if &preface != CLIENT_PREFACE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid HTTP/2 client preface",
        ));
    }

    let mut read_buf = BytesMut::with_capacity(128 * 1024);
    let mut write_buf = BytesMut::with_capacity(128 * 1024);
    let mut hpack = HpackDecoder::new(4096);
    let mut streams: FxHashMap<u32, ActiveStream> = FxHashMap::default();
    let mut peer_max_frame_size: usize = 16_384;
    let mut conn_recv_unacked: u32 = 0;

    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<ConnOut>();
    let (direct_tx, mut direct_rx) =
        mpsc::unbounded_channel::<(u32, u64, crate::node::NodeResult<CommandResult>)>();

    // 2. Send Server SETTINGS + initial Connection WINDOW_UPDATE.
    write_server_settings(&mut write_buf);
    write_window_update(&mut write_buf, 0, CONN_WINDOW_INC);
    tcp.write_all(&write_buf).await?;
    write_buf.clear();

    let cluster_id = node.cfg.cluster_id;
    let member_id = node.cfg.node_id;

    // 3. Main connection loop: batch reads & writes on ONE task with ZERO mutexes!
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

            Some((sid, term, res)) = direct_rx.recv() => {
                encode_direct_cmd_result(
                    sid,
                    cluster_id,
                    member_id,
                    term,
                    res,
                    peer_max_frame_size,
                    &mut write_buf,
                );
                // Greedily coalesce ALL completed Put/Txn replies from the committed wave into ONE write_all!
                for _ in 0..1024 {
                    match direct_rx.try_recv() {
                        Ok((sid2, term2, res2)) => encode_direct_cmd_result(
                            sid2,
                            cluster_id,
                            member_id,
                            term2,
                            res2,
                            peer_max_frame_size,
                            &mut write_buf,
                        ),
                        Err(_) => break,
                    }
                    if write_buf.len() >= 256 * 1024 {
                        break;
                    }
                }
                if !write_buf.is_empty() {
                    tcp.write_all(&write_buf).await?;
                    write_buf.clear();
                }
            }

            Some(msg) = out_rx.recv() => {
                encode_conn_out(msg, peer_max_frame_size, &mut write_buf);
                // Greedily coalesce all ready async responses into ONE write_all!
                for _ in 0..512 {
                    match out_rx.try_recv() {
                        Ok(m) => encode_conn_out(m, peer_max_frame_size, &mut write_buf),
                        Err(_) => break,
                    }
                    if write_buf.len() >= 256 * 1024 {
                        break;
                    }
                }
                if !write_buf.is_empty() {
                    tcp.write_all(&write_buf).await?;
                    write_buf.clear();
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
                        FRAME_SETTINGS => {
                            if (flags & FLAG_ACK) == 0 {
                                // Parse peer settings (especially MAX_FRAME_SIZE = 0x05)
                                let mut pos = 0;
                                while pos + 6 <= payload.len() {
                                    let id = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
                                    let val = u32::from_be_bytes([
                                        payload[pos + 2],
                                        payload[pos + 3],
                                        payload[pos + 4],
                                        payload[pos + 5],
                                    ]);
                                    if id == 0x05 && (16_384..=16_777_215).contains(&val) {
                                        peer_max_frame_size = val as usize;
                                    }
                                    pos += 6;
                                }
                                write_settings_ack(&mut write_buf);
                            }
                        }

                        FRAME_PING => {
                            if (flags & FLAG_ACK) == 0 && payload.len() == 8 {
                                write_frame_header(&mut write_buf, 8, FRAME_PING, FLAG_ACK, 0);
                                write_buf.put_slice(&payload);
                            }
                        }

                        FRAME_WINDOW_UPDATE | FRAME_PRIORITY => {}

                        FRAME_GOAWAY => {
                            return Ok(());
                        }

                        FRAME_RST_STREAM => {
                            streams.remove(&stream_id);
                        }

                        FRAME_HEADERS => {
                            let frag = strip_header_padding_and_priority(&payload, flags)?;
                            let end_headers = (flags & FLAG_END_HEADERS) != 0;
                            let end_stream = (flags & FLAG_END_STREAM) != 0;

                            if end_headers {
                                let method = hpack.decode_path(frag).map_err(|e| {
                                    std::io::Error::new(std::io::ErrorKind::InvalidData, e)
                                })?;
                                if method.is_streaming() {
                                    let st = start_streaming_rpc(
                                        stream_id,
                                        method,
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
                                } else if end_stream {
                                    // Unary with empty DATA (e.g. StatusRequest, MemberListRequest)
                                    dispatch_unary(
                                        stream_id,
                                        method,
                                        Bytes::new(),
                                        cluster_id,
                                        member_id,
                                        peer_max_frame_size,
                                        &node,
                                        &svc,
                                        &out_tx,
                                        &mut write_buf,
                                    );
                                } else {
                                    streams.insert(
                                        stream_id,
                                        ActiveStream {
                                            method,
                                            header_buf: Vec::new(),
                                            headers_complete: true,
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
                                    ActiveStream {
                                        method: RpcMethod::Unknown,
                                        header_buf: hb,
                                        headers_complete: false,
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
                                    let method =
                                        hpack.decode_path(&st.header_buf).map_err(|e| {
                                            std::io::Error::new(
                                                std::io::ErrorKind::InvalidData,
                                                e,
                                            )
                                        })?;
                                    st.header_buf.clear();
                                    st.method = method;
                                    st.headers_complete = true;
                                    if method.is_streaming() {
                                        let new_st = start_streaming_rpc(
                                            stream_id,
                                            method,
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
                            if conn_recv_unacked >= 2 * 1024 * 1024 {
                                write_window_update(&mut write_buf, 0, conn_recv_unacked);
                                conn_recv_unacked = 0;
                            }

                            let data_slice = strip_data_padding(&payload, flags)?;
                            let end_stream = (flags & FLAG_END_STREAM) != 0;

                            if let Some(mut st) = streams.remove(&stream_id) {
                                if st.method.is_streaming() {
                                    st.data_buf.extend_from_slice(data_slice);
                                    st.recv_unacked = st.recv_unacked.saturating_add(raw_len);
                                    if st.recv_unacked >= 1024 * 1024 {
                                        write_window_update(&mut write_buf, stream_id, st.recv_unacked);
                                        st.recv_unacked = 0;
                                    }
                                    // Extract all complete 5-byte length-prefixed gRPC messages!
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
                                    // HOT PATH: Single-DATA-frame unary RPC (99.99% of Range & Put)!
                                    if st.data_buf.is_empty() {
                                        let proto_slice = extract_grpc_payload_slice(data_slice);
                                        // ZERO-ALLOC INLINE FAST PATH for KV/Range!!
                                        if st.method == RpcMethod::KvRange {
                                            if let Some(body) = proto_slice {
                                                if try_handle_inline_range(
                                                    stream_id,
                                                    body,
                                                    cluster_id,
                                                    member_id,
                                                    peer_max_frame_size,
                                                    &node,
                                                    &mut write_buf,
                                                ) {
                                                    continue;
                                                }
                                            }
                                        }
                                        // ZERO-SPAWN DIRECT SUBMISSION for KV/Put and KV/Txn on Leader!
                                        if (st.method == RpcMethod::KvPut || st.method == RpcMethod::KvTxn)
                                            && node.is_leader()
                                        {
                                            if let Some(body) = proto_slice {
                                                let body_b = Bytes::copy_from_slice(body);
                                                if try_submit_direct_write(
                                                    stream_id,
                                                    st.method,
                                                    &body_b,
                                                    &node,
                                                    &direct_tx,
                                                ) {
                                                    continue;
                                                }
                                            }
                                        }
                                        let body_bytes = proto_slice
                                            .map(Bytes::copy_from_slice)
                                            .unwrap_or_default();
                                        dispatch_unary(
                                            stream_id,
                                            st.method,
                                            body_bytes,
                                            cluster_id,
                                            member_id,
                                            peer_max_frame_size,
                                            &node,
                                            &svc,
                                            &out_tx,
                                            &mut write_buf,
                                        );
                                    } else {
                                        st.data_buf.extend_from_slice(data_slice);
                                        let body_bytes = extract_grpc_payload_owned(st.data_buf);
                                        dispatch_unary(
                                            stream_id,
                                            st.method,
                                            body_bytes,
                                            cluster_id,
                                            member_id,
                                            peer_max_frame_size,
                                            &node,
                                            &svc,
                                            &out_tx,
                                            &mut write_buf,
                                        );
                                    }
                                } else {
                                    st.data_buf.extend_from_slice(data_slice);
                                    streams.insert(stream_id, st);
                                }
                            }
                        }

                        _ => {}
                    }
                }

                // Also drain any immediately ready async/direct responses before single batched write!
                while let Ok((sid2, term2, res2)) = direct_rx.try_recv() {
                    encode_direct_cmd_result(
                        sid2,
                        cluster_id,
                        member_id,
                        term2,
                        res2,
                        peer_max_frame_size,
                        &mut write_buf,
                    );
                    if write_buf.len() >= 256 * 1024 {
                        break;
                    }
                }
                while let Ok(m) = out_rx.try_recv() {
                    encode_conn_out(m, peer_max_frame_size, &mut write_buf);
                    if write_buf.len() >= 256 * 1024 {
                        break;
                    }
                }

                // ONE batched write_all syscall for ALL responses processed from this read!
                if !write_buf.is_empty() {
                    tcp.write_all(&write_buf).await?;
                    write_buf.clear();
                }
            }
        }
    }

    Ok(())
}

/// Attempts to handle `/etcdserverpb.KV/Range` **completely inline** with ZERO heap allocation,
/// ZERO `tokio::spawn`, ZERO `RangeRequest`/`RangeResponse` struct allocation, and direct
/// protobuf serialization straight into `write_buf`!
///
/// Returns `true` if handled inline, or `false` to fall back to the full async `GrpcService::range`.
#[inline]
fn try_handle_inline_range(
    stream_id: u32,
    proto: &[u8],
    cluster_id: u64,
    member_id: u64,
    peer_max_frame_size: usize,
    node: &RetcdNode,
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
            // Compute exact encoded protobuf size so we write directly into `write_buf`!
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
            if grpc_frame_len > peer_max_frame_size {
                // Rare >16 KiB single value -> let chunked async path handle frame splitting.
                return false;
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

            // Field 1: ResponseHeader
            write_buf.put_u8(0x0a);
            put_varint(write_buf, hdr_len as u64);
            write_pb_response_header(write_buf, cluster_id, member_id, rev, raft_term);

            // Field 2: repeated KeyValue kvs
            if let Some(ref kv) = kv_opt {
                if !req.count_only {
                    write_buf.put_u8(0x12);
                    put_varint(write_buf, kv_len as u64);
                    write_pb_kv(write_buf, kv, req.keys_only);
                }
            }

            // Field 4: int64 count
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
            true
        }
        Err(e) => {
            let status = status_from_node_err(e);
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

/// Zero-allocation protobuf parser for simple single-key latest `etcdserverpb.RangeRequest`.
/// Returns `None` if `range_end`, `revision`, `limit`, `sort_*`, or rev filters are present.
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
                    return None; // range_end non-empty -> general scan path
                }
                pos += len;
            }
            (3, 0) | (4, 0) | (5, 0) | (6, 0) | (10, 0) | (11, 0) | (12, 0) | (13, 0) => {
                let v = read_varint(buf, &mut pos)?;
                if v != 0 {
                    return None; // historical / sorted / filtered -> general path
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

#[allow(clippy::too_many_arguments)]
fn dispatch_unary(
    stream_id: u32,
    method: RpcMethod,
    body: Bytes,
    _cluster_id: u64,
    _member_id: u64,
    _peer_max_frame_size: usize,
    _node: &Arc<RetcdNode>,
    svc: &GrpcService,
    out_tx: &mpsc::UnboundedSender<ConnOut>,
    write_buf: &mut BytesMut,
) {
    if method == RpcMethod::Unknown {
        write_unary_error(write_buf, stream_id, 12, "unimplemented method");
        return;
    }

    let svc = svc.clone();
    let tx = out_tx.clone();
    tokio::spawn(async move {
        let res: Result<Bytes, Status> = match method {
            RpcMethod::KvRange => {
                decode_and_call(body, |r| async move {
                    svc.range(Request::new(r)).await.map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::KvPut => {
                decode_and_call(body, |r| async move {
                    svc.put(Request::new(r)).await.map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::KvDeleteRange => {
                decode_and_call(body, |r| async move {
                    svc.delete_range(Request::new(r))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::KvTxn => {
                decode_and_call(body, |r| async move {
                    svc.txn(Request::new(r)).await.map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::KvCompact => {
                decode_and_call(body, |r| async move {
                    svc.compact(Request::new(r)).await.map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::LeaseGrant => {
                decode_and_call(body, |r| async move {
                    svc.lease_grant(Request::new(r))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::LeaseRevoke => {
                decode_and_call(body, |r| async move {
                    svc.lease_revoke(Request::new(r))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::LeaseTimeToLive => {
                decode_and_call(body, |r| async move {
                    svc.lease_time_to_live(Request::new(r))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::LeaseLeases => {
                decode_and_call(body, |r| async move {
                    svc.lease_leases(Request::new(r))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::MaintenanceStatus => {
                decode_and_call(body, |r| async move {
                    svc.status(Request::new(r)).await.map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::MaintenanceAlarm => {
                decode_and_call(body, |r| async move {
                    svc.alarm(Request::new(r)).await.map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::MaintenanceDefragment => {
                decode_and_call(body, |r| async move {
                    svc.defragment(Request::new(r))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::MaintenanceHash => {
                decode_and_call(body, |r| async move {
                    svc.hash(Request::new(r)).await.map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::MaintenanceHashKv => {
                decode_and_call(body, |r| async move {
                    svc.hash_kv(Request::new(r)).await.map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::ClusterMemberList => {
                decode_and_call(body, |r| async move {
                    svc.member_list(Request::new(r))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::CurpPropose => {
                decode_and_call(body, |r| async move {
                    svc.propose(Request::new(r)).await.map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::CurpWaitSynced => {
                decode_and_call(body, |r| async move {
                    svc.wait_synced(Request::new(r))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            RpcMethod::CurpFetchCluster => {
                decode_and_call(body, |r| async move {
                    svc.fetch_cluster(Request::new(r))
                        .await
                        .map(|x| x.into_inner())
                })
                .await
            }
            _ => Err(Status::unimplemented("unimplemented RPC")),
        };

        match res {
            Ok(proto_bytes) => {
                let _ = tx.send(ConnOut::UnaryOk {
                    stream_id,
                    proto_bytes,
                });
            }
            Err(status) => {
                let _ = tx.send(ConnOut::UnaryErr {
                    stream_id,
                    code: status.code() as u32,
                    message: status.message().to_string(),
                });
            }
        }
    });
}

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
    node: &Arc<RetcdNode>,
    svc: &GrpcService,
    out_tx: mpsc::UnboundedSender<ConnOut>,
) -> ActiveStream {
    let (in_tx, mut in_rx) = mpsc::channel::<Bytes>(256);
    let node = Arc::clone(node);
    let svc = svc.clone();

    match method {
        RpcMethod::Watch => {
            tokio::spawn(async move {
                let _ = out_tx.send(ConnOut::StreamHeaders { stream_id });
                run_watch_stream(stream_id, node, &mut in_rx, out_tx).await;
            });
        }
        RpcMethod::LeaseKeepAlive => {
            tokio::spawn(async move {
                let _ = out_tx.send(ConnOut::StreamHeaders { stream_id });
                run_lease_keepalive_stream(stream_id, node, &mut in_rx, out_tx).await;
            });
        }
        RpcMethod::KvRangeStream => {
            tokio::spawn(async move {
                let _ = out_tx.send(ConnOut::StreamHeaders { stream_id });
                if let Some(body) = in_rx.recv().await {
                    match etcdserverpb::RangeRequest::decode(body) {
                        Ok(req) => match svc.range(Request::new(req)).await {
                            Ok(resp) => {
                                let sr = etcdserverpb::RangeStreamResponse {
                                    range_response: Some(resp.into_inner()),
                                };
                                let mut buf = BytesMut::with_capacity(sr.encoded_len());
                                if sr.encode(&mut buf).is_ok() {
                                    let _ = out_tx.send(ConnOut::StreamData {
                                        stream_id,
                                        proto_bytes: buf.freeze(),
                                    });
                                }
                                let _ = out_tx.send(ConnOut::StreamEnd {
                                    stream_id,
                                    code: 0,
                                    message: String::new(),
                                });
                            }
                            Err(st) => {
                                let _ = out_tx.send(ConnOut::StreamEnd {
                                    stream_id,
                                    code: st.code() as u32,
                                    message: st.message().to_string(),
                                });
                            }
                        },
                        Err(e) => {
                            let _ = out_tx.send(ConnOut::StreamEnd {
                                stream_id,
                                code: 3,
                                message: e.to_string(),
                            });
                        }
                    }
                }
            });
        }
        RpcMethod::MaintenanceSnapshot => {
            tokio::spawn(async move {
                let _ = out_tx.send(ConnOut::StreamHeaders { stream_id });
                let data = node.mvcc.snapshot_bytes();
                let rev = node.mvcc.current_revision();
                let resp = etcdserverpb::SnapshotResponse {
                    header: Some(make_header(&node, rev)),
                    remaining_bytes: 0,
                    blob: data,
                    version: "3.7.4-retcd".into(),
                };
                let mut buf = BytesMut::with_capacity(resp.encoded_len());
                if resp.encode(&mut buf).is_ok() {
                    let _ = out_tx.send(ConnOut::StreamData {
                        stream_id,
                        proto_bytes: buf.freeze(),
                    });
                }
                let _ = out_tx.send(ConnOut::StreamEnd {
                    stream_id,
                    code: 0,
                    message: String::new(),
                });
            });
        }
        _ => {}
    }

    ActiveStream {
        method,
        header_buf: Vec::new(),
        headers_complete: true,
        data_buf: BytesMut::new(),
        stream_in_tx: Some(in_tx),
        recv_unacked: 0,
    }
}

async fn run_watch_stream(
    stream_id: u32,
    node: Arc<RetcdNode>,
    in_rx: &mut mpsc::Receiver<Bytes>,
    out_tx: mpsc::UnboundedSender<ConnOut>,
) {
    let mut active: FxHashMap<i64, (Arc<Watcher>, tokio::task::JoinHandle<()>)> =
        FxHashMap::default();

    let send_resp = |tx: &mpsc::UnboundedSender<ConnOut>, resp: &etcdserverpb::WatchResponse| {
        let mut buf = BytesMut::with_capacity(resp.encoded_len());
        if resp.encode(&mut buf).is_ok() {
            let _ = tx.send(ConnOut::StreamData {
                stream_id,
                proto_bytes: buf.freeze(),
            });
        }
    };

    while let Some(raw) = in_rx.recv().await {
        let Ok(req) = etcdserverpb::WatchRequest::decode(raw) else {
            break;
        };
        match req.request_union {
            Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(create)) => {
                let range = KeyRange::from_etcd(create.key, create.range_end);
                let mut filters = 0u8;
                for f in &create.filters {
                    if *f == etcdserverpb::watch_create_request::FilterType::Noput as i32 {
                        filters |= FILTER_NO_PUT;
                    } else if *f == etcdserverpb::watch_create_request::FilterType::Nodelete as i32
                    {
                        filters |= FILTER_NO_DELETE;
                    }
                }

                let comp_rev = node.mvcc.compacted_revision();
                if create.start_revision > 0 && create.start_revision < comp_rev {
                    let cur_rev = node.mvcc.current_revision();
                    send_resp(
                        &out_tx,
                        &etcdserverpb::WatchResponse {
                            header: Some(make_header(&node, cur_rev)),
                            watch_id: create.watch_id,
                            created: true,
                            ..Default::default()
                        },
                    );
                    send_resp(
                        &out_tx,
                        &etcdserverpb::WatchResponse {
                            header: Some(make_header(&node, cur_rev)),
                            watch_id: create.watch_id,
                            canceled: true,
                            compact_revision: comp_rev,
                            cancel_reason: "required revision has been compacted".into(),
                            ..Default::default()
                        },
                    );
                    continue;
                }

                let (w_tx, mut w_rx) = mpsc::channel::<etcdserverpb::WatchResponse>(1024);
                let watcher = node.watch_hub.register(
                    create.watch_id,
                    range.clone(),
                    filters,
                    create.prev_kv,
                    create.progress_notify,
                    w_tx,
                );
                let watch_id = watcher.watch_id;

                let replay = if create.start_revision > 0 {
                    match node.mvcc.events_since(create.start_revision, &range) {
                        Ok(pair) => Ok(pair),
                        Err(MvccError::Compacted(crev)) => Err(crev),
                        Err(_) => Ok((node.mvcc.current_revision(), Vec::new())),
                    }
                } else {
                    Ok((node.mvcc.current_revision(), Vec::new()))
                };

                match replay {
                    Err(crev) => {
                        node.watch_hub.unregister(&watcher);
                        let cur_rev = node.mvcc.current_revision();
                        send_resp(
                            &out_tx,
                            &etcdserverpb::WatchResponse {
                                header: Some(make_header(&node, cur_rev)),
                                watch_id,
                                canceled: true,
                                compact_revision: crev,
                                cancel_reason: "required revision has been compacted".into(),
                                ..Default::default()
                            },
                        );
                    }
                    Ok((replay_rev, hist_events)) => {
                        send_resp(
                            &out_tx,
                            &etcdserverpb::WatchResponse {
                                header: Some(make_header(&node, replay_rev)),
                                watch_id,
                                created: true,
                                ..Default::default()
                            },
                        );

                        let proto_hist: Vec<retcd_proto::mvccpb::Event> = hist_events
                            .iter()
                            .filter(|ev| match ev.kind {
                                retcd_mvcc::EventKind::Put => (filters & FILTER_NO_PUT) == 0,
                                retcd_mvcc::EventKind::Delete => (filters & FILTER_NO_DELETE) == 0,
                            })
                            .map(|ev| ev.to_proto(create.prev_kv))
                            .collect();
                        if !proto_hist.is_empty() {
                            send_resp(
                                &out_tx,
                                &etcdserverpb::WatchResponse {
                                    header: Some(make_header(&node, replay_rev)),
                                    watch_id,
                                    events: proto_hist,
                                    ..Default::default()
                                },
                            );
                        }

                        let fwd_tx = out_tx.clone();
                        let handle = tokio::spawn(async move {
                            let mut last_rev = replay_rev;
                            while let Some(resp) = w_rx.recv().await {
                                let ev_rev = resp.header.as_ref().map_or(0, |h| h.revision);
                                if ev_rev <= last_rev {
                                    continue;
                                }
                                last_rev = ev_rev;
                                let mut buf = BytesMut::with_capacity(resp.encoded_len());
                                if resp.encode(&mut buf).is_ok()
                                    && fwd_tx
                                        .send(ConnOut::StreamData {
                                            stream_id,
                                            proto_bytes: buf.freeze(),
                                        })
                                        .is_err()
                                {
                                    break;
                                }
                            }
                        });
                        active.insert(watch_id, (watcher, handle));
                    }
                }
            }
            Some(etcdserverpb::watch_request::RequestUnion::CancelRequest(cancel)) => {
                if let Some((w, handle)) = active.remove(&cancel.watch_id) {
                    node.watch_hub.unregister(&w);
                    handle.abort();
                }
                let cur_rev = node.mvcc.current_revision();
                send_resp(
                    &out_tx,
                    &etcdserverpb::WatchResponse {
                        header: Some(make_header(&node, cur_rev)),
                        watch_id: cancel.watch_id,
                        canceled: true,
                        ..Default::default()
                    },
                );
            }
            Some(etcdserverpb::watch_request::RequestUnion::ProgressRequest(_)) => {
                let cur_rev = node.mvcc.current_revision();
                send_resp(
                    &out_tx,
                    &etcdserverpb::WatchResponse {
                        header: Some(make_header(&node, cur_rev)),
                        watch_id: -1,
                        ..Default::default()
                    },
                );
            }
            None => {}
        }
    }

    for (_, (w, handle)) in active {
        node.watch_hub.unregister(&w);
        handle.abort();
    }
    let _ = out_tx.send(ConnOut::StreamEnd {
        stream_id,
        code: 0,
        message: String::new(),
    });
}

async fn run_lease_keepalive_stream(
    stream_id: u32,
    node: Arc<RetcdNode>,
    in_rx: &mut mpsc::Receiver<Bytes>,
    out_tx: mpsc::UnboundedSender<ConnOut>,
) {
    while let Some(raw) = in_rx.recv().await {
        let Ok(req) = etcdserverpb::LeaseKeepAliveRequest::decode(raw) else {
            break;
        };
        if !node.is_leader() {
            if let Ok(ch) = node.leader_channel().await {
                let mut client = LeaseClient::new(ch);
                let single = tokio_stream::once(req);
                if let Ok(resp_stream) = client.lease_keep_alive(single).await {
                    let mut inner = resp_stream.into_inner();
                    if let Some(Ok(resp)) = inner.next().await {
                        let mut buf = BytesMut::with_capacity(resp.encoded_len());
                        if resp.encode(&mut buf).is_ok() {
                            let _ = out_tx.send(ConnOut::StreamData {
                                stream_id,
                                proto_bytes: buf.freeze(),
                            });
                        }
                        continue;
                    }
                }
            }
            let _ = out_tx.send(ConnOut::StreamEnd {
                stream_id,
                code: 14, // UNAVAILABLE
                message: "leader unavailable".into(),
            });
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
            let _ = out_tx.send(ConnOut::StreamData {
                stream_id,
                proto_bytes: buf.freeze(),
            });
        }
    }
    let _ = out_tx.send(ConnOut::StreamEnd {
        stream_id,
        code: 0,
        message: String::new(),
    });
}

#[inline]
fn make_header(node: &RetcdNode, revision: i64) -> etcdserverpb::ResponseHeader {
    etcdserverpb::ResponseHeader {
        cluster_id: node.cfg.cluster_id,
        member_id: node.cfg.node_id,
        revision,
        raft_term: node.current_term(),
    }
}

fn encode_conn_out(msg: ConnOut, peer_max_frame_size: usize, dst: &mut BytesMut) {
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
            write_grpc_data_chunked(dst, stream_id, &proto_bytes, peer_max_frame_size);
            write_frame_header(
                dst,
                GRPC_OK_TRAILERS.len(),
                FRAME_HEADERS,
                FLAG_END_STREAM | FLAG_END_HEADERS,
                stream_id,
            );
            dst.put_slice(GRPC_OK_TRAILERS);
        }
        ConnOut::UnaryErr {
            stream_id,
            code,
            message,
        } => {
            write_unary_error(dst, stream_id, code, &message);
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
        } => {
            write_grpc_data_chunked(dst, stream_id, &proto_bytes, peer_max_frame_size);
        }
        ConnOut::StreamEnd {
            stream_id,
            code,
            message,
        } => {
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
                encode_grpc_error_headers(&mut hdr, false, code, &message);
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
    // Chunk across multiple DATA frames respecting `peer_max_frame_size`.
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

fn write_unary_error(dst: &mut BytesMut, stream_id: u32, code: u32, message: &str) {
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
    node: &RetcdNode,
    direct_tx: &mpsc::UnboundedSender<(u32, u64, crate::node::NodeResult<CommandResult>)>,
) -> bool {
    let cmd = match method {
        RpcMethod::KvPut => {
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
            node.metrics.kv_txn_total.fetch_add(1, Ordering::Relaxed);
            StateMachineCommand::Txn(TxnCmd::from_proto(req))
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
    peer_max_frame_size: usize,
    write_buf: &mut BytesMut,
) {
    match res {
        Ok(CommandResult::Put(out)) => {
            // Fast direct protobuf encoding for PutResponse when prev_kv is None (99.9% case)!
            if out.prev_kv.is_none() {
                let hdr_len =
                    pb_response_header_len(cluster_id, member_id, out.revision, raft_term);
                let resp_len = 1 + varint_len(hdr_len as u64) + hdr_len;
                let grpc_len = 5 + resp_len;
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
                write_pb_response_header(write_buf, cluster_id, member_id, out.revision, raft_term);
                write_frame_header(
                    write_buf,
                    GRPC_OK_TRAILERS.len(),
                    FRAME_HEADERS,
                    FLAG_END_STREAM | FLAG_END_HEADERS,
                    stream_id,
                );
                write_buf.put_slice(GRPC_OK_TRAILERS);
                return;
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
                peer_max_frame_size,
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
                peer_max_frame_size,
                write_buf,
            );
        }
        Ok(_) => {
            write_unary_error(write_buf, stream_id, 13, "unexpected direct command result");
        }
        Err(e) => {
            let st = status_from_node_err(e);
            write_unary_error(write_buf, stream_id, st.code() as u32, st.message());
        }
    }
}

fn convert_txn_direct(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: retcd_mvcc::TxnOutput,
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
                retcd_mvcc::TxnOpResult::Range(ro) => {
                    etcdserverpb::response_op::Response::ResponseRange(
                        etcdserverpb::RangeResponse {
                            header: Some(hdr(ro.revision)),
                            kvs: ro.kvs.iter().map(|kv| kv.to_proto(false)).collect(),
                            more: ro.more,
                            count: ro.count,
                        },
                    )
                }
                retcd_mvcc::TxnOpResult::Put(po) => {
                    etcdserverpb::response_op::Response::ResponsePut(etcdserverpb::PutResponse {
                        header: Some(hdr(po.revision)),
                        prev_kv: po.prev_kv.map(|kv| kv.to_proto(false)),
                    })
                }
                retcd_mvcc::TxnOpResult::DeleteRange(do_) => {
                    etcdserverpb::response_op::Response::ResponseDeleteRange(
                        etcdserverpb::DeleteRangeResponse {
                            header: Some(hdr(do_.revision)),
                            deleted: do_.deleted,
                            prev_kvs: do_.prev_kvs.iter().map(|kv| kv.to_proto(false)).collect(),
                        },
                    )
                }
                retcd_mvcc::TxnOpResult::Txn(to) => {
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

fn status_from_node_err(err: crate::node::NodeError) -> Status {
    match err {
        crate::node::NodeError::Mvcc(MvccError::EmptyKey) => {
            Status::invalid_argument("etcdserver: key is not provided")
        }
        crate::node::NodeError::Mvcc(MvccError::Compacted(_)) => {
            Status::out_of_range("etcdserver: mvcc: required revision has been compacted")
        }
        crate::node::NodeError::Mvcc(MvccError::FutureRev(_)) => {
            Status::out_of_range("etcdserver: mvcc: required revision is a future revision")
        }
        crate::node::NodeError::Mvcc(MvccError::KeyNotFound) => {
            Status::invalid_argument("etcdserver: key not found")
        }
        crate::node::NodeError::Mvcc(MvccError::LeaseNotFound(_)) => {
            Status::not_found("etcdserver: requested lease not found")
        }
        crate::node::NodeError::Mvcc(MvccError::LeaseAlreadyExists(_)) => {
            Status::already_exists("etcdserver: lease already exists")
        }
        crate::node::NodeError::Mvcc(MvccError::DuplicateKeyInTxn) => {
            Status::invalid_argument("etcdserver: duplicate key given in txn request")
        }
        other => Status::unavailable(other.to_string()),
    }
}

#[inline]
fn write_frame_header(dst: &mut BytesMut, len: usize, ftype: u8, flags: u8, stream_id: u32) {
    dst.put_u8(((len >> 16) & 0xff) as u8);
    dst.put_u8(((len >> 8) & 0xff) as u8);
    dst.put_u8((len & 0xff) as u8);
    dst.put_u8(ftype);
    dst.put_u8(flags);
    dst.put_u32(stream_id & 0x7fff_ffff);
}

fn write_server_settings(dst: &mut BytesMut) {
    // 3 settings * 6 bytes = 18 bytes
    write_frame_header(dst, 18, FRAME_SETTINGS, 0, 0);
    // MAX_CONCURRENT_STREAMS (0x03) = 4096
    dst.put_u16(0x03);
    dst.put_u32(4096);
    // INITIAL_WINDOW_SIZE (0x04) = 4 MiB
    dst.put_u16(0x04);
    dst.put_u32(INITIAL_RECV_WINDOW);
    // MAX_FRAME_SIZE (0x05) = 1 MiB
    dst.put_u16(0x05);
    dst.put_u32(1024 * 1024);
}

#[inline]
fn write_settings_ack(dst: &mut BytesMut) {
    write_frame_header(dst, 0, FRAME_SETTINGS, FLAG_ACK, 0);
}

#[inline]
fn write_window_update(dst: &mut BytesMut, stream_id: u32, inc: u32) {
    write_frame_header(dst, 4, FRAME_WINDOW_UPDATE, 0, stream_id);
    dst.put_u32(inc & 0x7fff_ffff);
}

fn write_goaway(dst: &mut BytesMut, last_stream_id: u32, error_code: u32) {
    write_frame_header(dst, 8, FRAME_GOAWAY, 0, 0);
    dst.put_u32(last_stream_id & 0x7fff_ffff);
    dst.put_u32(error_code);
}

fn strip_header_padding_and_priority(payload: &[u8], flags: u8) -> std::io::Result<&[u8]> {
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

fn strip_data_padding(payload: &[u8], flags: u8) -> std::io::Result<&[u8]> {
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
fn extract_grpc_payload_slice(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 5 {
        return None;
    }
    let msg_len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
    if 5 + msg_len > data.len() {
        return None;
    }
    Some(&data[5..5 + msg_len])
}

fn extract_grpc_payload_owned(mut buf: BytesMut) -> Bytes {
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
        // 1. Parse RangeRequest encoded by prost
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

        // 2. Encode RangeResponse directly and decode via prost!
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
}
