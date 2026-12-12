use super::*;

pub(super) fn build_tonic_http_request_parts(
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
pub(super) fn spawn_tonic_bridge_task(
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
pub(super) fn spawn_native_watch(
    sid: u32,
    node: Arc<KvoxNode>,
    token: AuthCreds,
    require_leader: bool,
    req_gzip: bool,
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
                    let max_watch_req_bytes = node.cfg.max_request_bytes.max(64 * 1024);
                    while frame_buf.len() >= 5 {
                        let comp = frame_buf[0];
                        let msg_len = u32::from_be_bytes([
                            frame_buf[1], frame_buf[2], frame_buf[3], frame_buf[4],
                        ]) as usize;
                        if msg_len > max_watch_req_bytes {
                            terminal_status = Some(Status::resource_exhausted(
                                "etcdserver: request is too large",
                            ));
                            break 'watch_loop;
                        }
                        if frame_buf.len() < 5usize.saturating_add(msg_len) {
                            break;
                        }
                        frame_buf.advance(5);
                        let payload = frame_buf.split_to(msg_len);
                        let req = match decode_watch_request_frame(
                            comp,
                            payload.freeze(),
                            req_gzip,
                            max_watch_req_bytes,
                        ) {
                            Ok(r) => r,
                            Err(st) => {
                                terminal_status = Some(*st);
                                break 'watch_loop;
                            }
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

/// Decodes a single gRPC-framed `WatchRequest` payload, supporting both uncompressed (`comp == 0`)
/// and gzip-compressed (`comp == 1` with `grpc-encoding: gzip`) frames with strict bounded
/// decompression (`max_req_bytes`) to prevent gzip-bomb OOM attacks.
fn decode_watch_request_frame(
    comp: u8,
    payload: Bytes,
    req_gzip: bool,
    max_req_bytes: usize,
) -> Result<etcdserverpb::WatchRequest, Box<Status>> {
    match comp {
        0 => etcdserverpb::WatchRequest::decode(payload)
            .map_err(|_| Box::new(Status::invalid_argument("invalid WatchRequest"))),
        1 => {
            if !req_gzip {
                return Err(Box::new(Status::internal(
                    "compressed watch frame received without grpc-encoding: gzip",
                )));
            }
            use std::io::Read;
            let limit = (max_req_bytes as u64).saturating_add(1);
            let mut dec = flate2::read::GzDecoder::new(payload.as_ref()).take(limit);
            let mut out = Vec::with_capacity(payload.len().saturating_mul(2).min(max_req_bytes));
            dec.read_to_end(&mut out).map_err(|_| {
                Box::new(Status::invalid_argument("invalid gzip WatchRequest frame"))
            })?;
            if out.len() > max_req_bytes {
                return Err(Box::new(Status::resource_exhausted(
                    "etcdserver: request is too large",
                )));
            }
            etcdserverpb::WatchRequest::decode(out.as_slice())
                .map_err(|_| Box::new(Status::invalid_argument("invalid WatchRequest")))
        }
        _ => Err(Box::new(Status::invalid_argument(
            "invalid gRPC compression flag",
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn test_decode_gzip_watch_request_and_zip_bomb_limit() {
        let req = etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::from_static(b"/app/watch-key"),
                    range_end: Bytes::from_static(b"/app/watch-kez"),
                    start_revision: 42,
                    ..Default::default()
                },
            )),
        };
        let raw = req.encode_to_vec();
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&raw).expect("gz write");
        let compressed = Bytes::from(gz.finish().expect("gz finish"));

        // 1. Valid gzip WatchRequest decodes cleanly when grpc-encoding: gzip is negotiated.
        let decoded = decode_watch_request_frame(1, compressed.clone(), true, 64 * 1024)
            .expect("valid gzip WatchRequest must decode");
        assert_eq!(decoded, req);

        // 2. Compressed flag without grpc-encoding: gzip is rejected cleanly.
        let err = decode_watch_request_frame(1, compressed.clone(), false, 64 * 1024)
            .expect_err("must reject compressed flag without gzip encoding");
        assert_eq!(err.code(), tonic::Code::Internal);

        // 3. Zip-bomb protection: highly compressible payload exceeding max_req_bytes fails with RESOURCE_EXHAUSTED.
        let huge = vec![b'A'; 16 * 1024];
        let mut gz_big = GzEncoder::new(Vec::new(), Compression::best());
        gz_big.write_all(&huge).expect("gz big");
        let bomb = Bytes::from(gz_big.finish().expect("gz big finish"));
        assert!(bomb.len() < 512, "compressed bomb must be tiny");
        let bomb_err = decode_watch_request_frame(1, bomb, true, 4096)
            .expect_err("must reject gzip payload exceeding max_req_bytes");
        assert_eq!(bomb_err.code(), tonic::Code::ResourceExhausted);
    }
}
