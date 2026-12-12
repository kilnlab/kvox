use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn process_frames_slice(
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

pub(super) fn handle_settings_frame(st: &mut H2ConnState, sid: u32, flags: u8, payload: &[u8]) {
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
            // SETTINGS_ENABLE_PUSH
            0x02 if val > 1 => {
                st.fail_connection(ERR_PROTOCOL_ERROR);
                return;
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

pub(super) fn handle_window_update_frame(st: &mut H2ConnState, sid: u32, payload: &[u8]) {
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

pub(super) fn handle_rst_stream_frame(st: &mut H2ConnState, sid: u32, payload: &[u8]) {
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
pub(super) fn record_rapid_reset(st: &mut H2ConnState) {
    let now = Instant::now();
    if now.saturating_duration_since(st.rapid_reset_window_start) >= Duration::from_secs(1) {
        st.rapid_reset_window_start = now;
        st.rapid_reset_count = 1;
    } else {
        st.rapid_reset_count = st.rapid_reset_count.saturating_add(1);
        if st.rapid_reset_count > MAX_RAPID_RESETS_PER_WINDOW {
            st.rapid_reset_rejected = true;
            st.fail_connection(ERR_ENHANCE_YOUR_CALM);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_headers_frame(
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
pub(super) fn handle_continuation_frame(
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
pub(super) fn finish_header_block(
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
    let deadline = timeout_dur.and_then(|d| {
        tokio::time::Instant::now().checked_add(d.min(Duration::from_secs(86400 * 365)))
    });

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

    // 6. Native zero-BoxBody Watch bidirectional stream (uncompressed or gzip-compressed).
    let watch_req_gzip =
        st.decoded.non_identity_encoding && st.decoded.grpc_encoding.eq_ignore_ascii_case(b"gzip");
    if st.decoded.is_watch && (!st.decoded.non_identity_encoding || watch_req_gzip) {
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
            watch_req_gzip,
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
pub(super) fn is_grpc_service_path(path: &[u8]) -> bool {
    path.starts_with(b"/etcdserverpb.")
        || path.starts_with(b"/kvox.")
        || path.starts_with(b"/grpc.")
        || path.starts_with(b"/v3lockpb.")
        || path.starts_with(b"/v3electionpb.")
}

pub(super) fn emit_http_probe_response(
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
pub(super) fn handle_data_frame(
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
            if s.body_bytes > max_req_bytes as u64 {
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
            if !*is_client_stream && s.body_bytes > max_req_bytes as u64 {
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
pub(super) fn complete_stream_end_stream(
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
            if raw.len() < 5usize.saturating_add(msg_len) {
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
pub(super) fn complete_stream_end_stream_with_counters(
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
pub(super) fn extract_unary_auth_creds(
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
pub(super) fn extract_stream_creds(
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

/// Pure synchronous HTTP/2 frame decoder & RFC 7540/7541 state-machine harness for
/// fuzzing (`cargo +nightly fuzz` and deterministic `cargo test` regression).
///
/// Exercises the exact connection state (`H2ConnState`), initial `SETTINGS` ordering,
/// `MAX_FRAME_SIZE`, padding/priority validation, `CONTINUATION` assembly and flood limits,
/// `HpackDecoder::decode_block` + Huffman decoding, `grpc-timeout` / `content-length`
/// validation, flow-control windows, rapid-reset accounting, `RST_STREAM`, `PING`, `GOAWAY`,
/// `WINDOW_UPDATE`, HTTP/2 probe responses, and 5-byte gRPC payload + `parse_simple_range_payload`
/// parsing without touching sockets, threads, or a Tokio runtime.
pub fn fuzz_h2_frames(input: &[u8]) {
    let mut st = H2ConnState::new();
    let max_req_bytes: usize = 64 * 1024;
    let probe: HttpProbeFn = Arc::new(|_path| {
        (
            http::StatusCode::OK,
            "application/json",
            r#"{"health":"true"}"#.to_string(),
        )
    });

    // Accept inputs both with and without the 24-byte HTTP/2 client preface.
    let buf = input.strip_prefix(H2_CLIENT_PREFACE).unwrap_or(input);
    let mut pos = 0usize;
    let batch_t0 = Instant::now();

    while pos + 9 <= buf.len() {
        if st.fatal_goaway.is_some() {
            break;
        }
        // Prevent unbounded write_buf growth on adversarial PING/probe floods in fuzz harness.
        if st.write_buf.len() > 256 * 1024 {
            st.write_buf.clear();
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
        if frame_len > st.active_max_recv_frame_size {
            st.fail_connection(ERR_FRAME_SIZE_ERROR);
            break;
        }
        let total = 9 + frame_len;
        if pos + total > buf.len() {
            break;
        }
        let payload = &buf[pos + 9..pos + total];
        pos += total;

        if st.expect_initial_settings {
            if ftype != FRAME_SETTINGS || sid != 0 || (flags & FLAG_ACK) != 0 {
                st.fail_connection(ERR_PROTOCOL_ERROR);
                break;
            }
            st.expect_initial_settings = false;
        }

        if st.continuation.is_some() {
            if ftype != FRAME_CONTINUATION {
                st.fail_connection(ERR_PROTOCOL_ERROR);
                break;
            }
            fuzz_handle_continuation(&mut st, sid, flags, payload, &probe, batch_t0);
            continue;
        }

        match ftype {
            FRAME_DATA => {
                fuzz_handle_data(&mut st, sid, flags, payload, &probe, max_req_bytes);
            }
            FRAME_HEADERS => {
                fuzz_handle_headers(&mut st, sid, flags, payload, &probe, batch_t0);
            }
            FRAME_PRIORITY => {
                if sid == 0 {
                    st.fail_connection(ERR_PROTOCOL_ERROR);
                    break;
                }
                if payload.len() != 5 {
                    st.fail_connection(ERR_FRAME_SIZE_ERROR);
                    break;
                }
                let dep =
                    u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]]);
                if dep == sid {
                    st.send_rst_and_close(sid, ERR_PROTOCOL_ERROR);
                }
            }
            FRAME_RST_STREAM => handle_rst_stream_frame(&mut st, sid, payload),
            FRAME_SETTINGS => handle_settings_frame(&mut st, sid, flags, payload),
            FRAME_PUSH_PROMISE => {
                st.fail_connection(ERR_PROTOCOL_ERROR);
                break;
            }
            FRAME_PING => {
                if sid != 0 {
                    st.fail_connection(ERR_PROTOCOL_ERROR);
                    break;
                }
                if payload.len() != 8 {
                    st.fail_connection(ERR_FRAME_SIZE_ERROR);
                    break;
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
                    break;
                }
                if payload.len() < 8 {
                    st.fail_connection(ERR_FRAME_SIZE_ERROR);
                    break;
                }
            }
            FRAME_WINDOW_UPDATE => handle_window_update_frame(&mut st, sid, payload),
            FRAME_CONTINUATION => {
                st.fail_connection(ERR_PROTOCOL_ERROR);
                break;
            }
            _ => {}
        }
    }
}

fn fuzz_handle_headers(
    st: &mut H2ConnState,
    sid: u32,
    flags: u8,
    mut payload: &[u8],
    http_probe: &HttpProbeFn,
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
    let is_trailer = if let Some(existing) = st.streams.get(&sid) {
        match existing.recv_state {
            RecvState::Open => {
                if !end_stream {
                    st.fail_connection(ERR_PROTOCOL_ERROR);
                    return;
                }
                true
            }
            RecvState::HalfClosedRemote => {
                st.fail_connection(ERR_STREAM_CLOSED);
                return;
            }
        }
    } else if sid <= st.last_client_stream_id {
        if st.closed_ring.contains(sid) {
            st.fail_connection(ERR_STREAM_CLOSED);
        } else {
            st.fail_connection(ERR_PROTOCOL_ERROR);
        }
        return;
    } else {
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
    fuzz_finish_header_block(
        st, sid, end_stream, is_trailer, payload, http_probe, batch_t0,
    );
}

fn fuzz_handle_continuation(
    st: &mut H2ConnState,
    sid: u32,
    flags: u8,
    payload: &[u8],
    http_probe: &HttpProbeFn,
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
        fuzz_finish_header_block(
            st,
            finished.sid,
            finished.end_stream,
            finished.is_trailer,
            &finished.buf,
            http_probe,
            batch_t0,
        );
    }
}

fn fuzz_finish_header_block(
    st: &mut H2ConnState,
    sid: u32,
    end_stream: bool,
    is_trailer: bool,
    block: &[u8],
    http_probe: &HttpProbeFn,
    batch_t0: Instant,
) {
    if let Err(err) = st.hpack.decode_block(
        block,
        is_trailer,
        MAX_HEADER_LIST_SIZE as usize,
        &mut st.decoded,
    ) {
        match err {
            HpackError::Compression(_) => st.fail_connection(ERR_COMPRESSION_ERROR),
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
        if let Some(s) = st.streams.get_mut(&sid) {
            s.recv_state = RecvState::HalfClosedRemote;
            if let Some(cl) = s.content_length {
                if s.body_bytes != cl {
                    st.send_rst_and_close(sid, ERR_PROTOCOL_ERROR);
                    return;
                }
            }
        }
        st.close_stream_state(sid);
        return;
    }

    st.last_client_stream_id = sid;
    if st.open_stream_count() >= MAX_CONCURRENT_STREAMS_PER_CONN as usize {
        st.send_rst_and_close(sid, ERR_REFUSED_STREAM);
        return;
    }
    if end_stream {
        if let Some(cl) = st.decoded.content_length {
            if cl != 0 {
                st.send_rst_and_close(sid, ERR_PROTOCOL_ERROR);
                return;
            }
        }
    }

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

    if st.decoded.timeout_present && st.decoded.timeout.is_none() {
        let status = Status::invalid_argument("invalid grpc-timeout header");
        if end_stream {
            st.send_grpc_status(sid, &status);
        } else {
            st.send_grpc_status_abort_open(sid, &status);
        }
        return;
    }

    if let Some(method) = st.decoded.fast_kv {
        if !st.decoded.non_identity_encoding {
            if end_stream {
                st.send_grpc_status(sid, &Status::internal("truncated gRPC frame"));
                return;
            }
            st.inline_hdr = Some(InlinePendingStream {
                sid,
                method,
                auth_token: st.decoded.auth_token.take(),
                content_length: st.decoded.content_length,
                rpc_t0: batch_t0,
                deadline: None,
            });
            return;
        }
    }

    let _ = build_tonic_http_request_parts(&st.decoded, None);
    if end_stream {
        st.send_grpc_status(sid, &Status::ok(""));
    } else {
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
                mode: StreamMode::FastKv {
                    method: st.decoded.fast_kv.unwrap_or(FastKvMethod::Range),
                    auth_token: st.decoded.auth_token.take(),
                    buf: BytesMut::new(),
                    permits: SmallVec::new(),
                    acquired_bytes: 0,
                    expected_total: None,
                },
            },
        );
    }
}

fn fuzz_handle_data(
    st: &mut H2ConnState,
    sid: u32,
    flags: u8,
    payload: &[u8],
    http_probe: &HttpProbeFn,
    max_req_bytes: usize,
) {
    if sid == 0 || (sid & 1) == 0 {
        st.fail_connection(ERR_PROTOCOL_ERROR);
        return;
    }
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
        if data.len() >= 5 {
            let msg_len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
            if msg_len <= max_req_bytes && data.len() >= 5usize.saturating_add(msg_len) {
                let _ = crate::h2grpc::parse_simple_range_payload(&data[5..5 + msg_len]);
            }
        }
        st.send_grpc_status(sid, &Status::ok(""));
        return;
    }

    if st.inline_hdr.is_some() {
        st.promote_inline_hdr();
    }
    let Some(s) = st.streams.get_mut(&sid) else {
        st.ack_conn_recv(wire_len as u32);
        if st.server_reset_ring.contains(sid) {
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
    let mut reject = false;
    let mut release_stream_win = 0u32;
    let mut probe_reply: Option<(MethodKind, String)> = None;
    match &mut s.mode {
        StreamMode::FastKv { buf, .. } => {
            if s.body_bytes > max_req_bytes as u64 {
                reject = true;
            } else {
                buf.extend_from_slice(data);
                if !end_stream {
                    s.recv_unacked = s.recv_unacked.saturating_add(wire_len as u32);
                    if s.recv_unacked >= INITIAL_STREAM_WINDOW_SIZE / 2 {
                        release_stream_win = s.recv_unacked;
                        s.recv_unacked = 0;
                        s.recv_window += release_stream_win as i64;
                    }
                } else if buf.len() >= 5 {
                    let msg_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
                    if msg_len <= max_req_bytes && buf.len() >= 5usize.saturating_add(msg_len) {
                        let _ = crate::h2grpc::parse_simple_range_payload(&buf[5..5 + msg_len]);
                    }
                }
            }
        }
        StreamMode::HttpProbe { method, path } => {
            if end_stream {
                probe_reply = Some((*method, std::mem::take(path)));
            } else {
                s.recv_unacked = s.recv_unacked.saturating_add(wire_len as u32);
                if s.recv_unacked >= INITIAL_STREAM_WINDOW_SIZE / 2 {
                    release_stream_win = s.recv_unacked;
                    s.recv_unacked = 0;
                    s.recv_window += release_stream_win as i64;
                }
            }
        }
        _ => {
            st.ack_conn_recv(wire_len as u32);
            st.send_rst_and_close(sid, ERR_STREAM_CLOSED);
            return;
        }
    }
    st.ack_conn_recv(wire_len as u32);
    if reject {
        let status = Status::resource_exhausted("etcdserver: request is too large");
        if end_stream {
            st.send_grpc_status(sid, &status);
        } else {
            st.send_grpc_status_abort_open(sid, &status);
        }
        return;
    }
    if release_stream_win > 0 {
        write_window_update(&mut st.write_buf, sid, release_stream_win);
    }
    if let Some((m, p)) = probe_reply {
        emit_http_probe_response(st, sid, m, &p, http_probe);
    } else if end_stream {
        st.close_stream_state(sid);
    }
}
