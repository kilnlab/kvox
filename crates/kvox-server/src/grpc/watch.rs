use super::*;

#[tonic::async_trait]
impl Watch for GrpcService {
    type WatchStream =
        Pin<Box<dyn Stream<Item = Result<etcdserverpb::WatchResponse, Status>> + Send>>;

    async fn watch(
        &self,
        request: Request<Streaming<etcdserverpb::WatchRequest>>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        self.reject_if_learner()?;
        let require_leader = request
            .metadata()
            .get("hasleader")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == "true");
        if require_leader && self.node.leader_id().is_none() {
            return Err(Status::unavailable("etcdserver: no leader"));
        }
        let token = self.extract_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_authenticated(&token)
                .map_err(Self::map_err)?;
        }
        let mut inbound = request.into_inner();
        // Bounded to 32 frames so HTTP/2 flow-control backpressure propagates promptly to
        // `WatchHub`'s per-watcher channel, demoting slow consumers to unsynced cold replay
        // without unbounded heap buffering or dropped events.
        let (out_tx, out_rx) = mpsc::channel::<Result<etcdserverpb::WatchResponse, Status>>(32);
        let svc = self.clone();

        tokio::spawn(async move {
            const WATCH_FRAGMENT_BYTES: usize = 1_500_000;
            // Single multiplexed event pump for all Watchers on this stream (zero per-Watcher tasks!).
            // Each active entry tracks `(Watcher, last_rev, raw_key, raw_range_end, fragment)` so
            // active watchers are immediately canceled on token expiry / RBAC revocation.
            let mut active: FxHashMap<i64, (Arc<Watcher>, i64, bytes::Bytes, bytes::Bytes, bool)> =
                FxHashMap::default();
            let mut rx_map: StreamMap<i64, ReceiverStream<etcdserverpb::WatchResponse>> =
                StreamMap::new();
            let max_per_stream = svc.node.cfg.max_watchers_per_stream.max(1);
            let mut auth_check_iv = tokio::time::interval(Duration::from_secs(1));
            auth_check_iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_checked_auth_rev = svc.node.mvcc.auth_revision();
            let leader_check_period =
                Duration::from_millis(svc.node.cfg.election_timeout_min_ms.clamp(50, 300));
            let mut leader_check_iv = tokio::time::interval(leader_check_period);
            leader_check_iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let prog_secs = svc.node.cfg.watch_progress_notify_interval_secs;
            let mut progress_iv = if prog_secs > 0 {
                let mut iv = tokio::time::interval(Duration::from_secs(prog_secs));
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                iv.tick().await;
                Some(iv)
            } else {
                None
            };

            loop {
                let progress_fut = async {
                    match progress_iv.as_mut() {
                        Some(iv) => {
                            iv.tick().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    _ = leader_check_iv.tick(), if require_leader => {
                        if svc.node.leader_id().is_none() {
                            let _ = out_tx
                                .send(Err(Status::unavailable("etcdserver: no leader")))
                                .await;
                            break;
                        }
                    }

                    _ = progress_fut => {
                        if !active.is_empty() {
                            let cur_rev = svc.node.mvcc.current_revision();
                            let term = svc.node.current_term();
                            for (w, _, _, _, _) in active.values() {
                                if w.progress_notify {
                                    svc.node.watch_hub.send_progress_notify(
                                        w,
                                        svc.node.cfg.cluster_id,
                                        svc.node.cfg.node_id,
                                        term,
                                        cur_rev,
                                    );
                                }
                            }
                        }
                    }

                    _ = auth_check_iv.tick() => {
                        if svc.node.is_auth_enabled() && !active.is_empty() {
                            let cur_auth_rev = svc.node.mvcc.auth_revision();
                            match svc.node.verify_auth(&token) {
                                Err(_) => {
                                    // Token expired, user deleted, or password changed -> cancel all!
                                    let cur_rev = svc.node.mvcc.current_revision();
                                    let wids: Vec<i64> = active.keys().copied().collect();
                                    for wid in wids {
                                        if let Some((w, _, _, _, _)) = active.remove(&wid) {
                                            svc.node.watch_hub.unregister(&w);
                                        }
                                        rx_map.remove(&wid);
                                        let _ = out_tx
                                            .send(Ok(etcdserverpb::WatchResponse {
                                                header: Some(svc.header(cur_rev)),
                                                watch_id: wid,
                                                canceled: true,
                                                cancel_reason: "etcdserver: invalid auth token".into(),
                                                ..Default::default()
                                            }))
                                            .await;
                                    }
                                    let _ = out_tx
                                        .send(Err(Status::unauthenticated(
                                            "etcdserver: invalid auth token",
                                        )))
                                        .await;
                                    break;
                                }
                                Ok(id) if !id.is_root && cur_auth_rev != last_checked_auth_rev => {
                                    // Permissions changed -> cancel any watcher whose range is no longer permitted!
                                    let revoked: Vec<i64> = active
                                        .iter()
                                        .filter(|(_, (_, _, k, re, _))| {
                                            !svc.node
                                                .mvcc
                                                .auth_is_range_permitted(&id.username, k, re, false)
                                        })
                                        .map(|(&wid, _)| wid)
                                        .collect();
                                    let cur_rev = svc.node.mvcc.current_revision();
                                    for wid in revoked {
                                        if let Some((w, _, _, _, _)) = active.remove(&wid) {
                                            svc.node.watch_hub.unregister(&w);
                                        }
                                        rx_map.remove(&wid);
                                        let _ = out_tx
                                            .send(Ok(etcdserverpb::WatchResponse {
                                                header: Some(svc.header(cur_rev)),
                                                watch_id: wid,
                                                canceled: true,
                                                cancel_reason: "etcdserver: permission denied".into(),
                                                ..Default::default()
                                            }))
                                            .await;
                                    }
                                }
                                Ok(_) => {}
                            }
                            last_checked_auth_rev = cur_auth_rev;
                        }
                    }

                    maybe_in = inbound.next() => {
                        let Some(item) = maybe_in else { break };
                        let req = match item {
                            Ok(r) => r,
                            Err(_) => break,
                        };
                        match req.request_union {
                            Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(create)) => {
                                if create.start_revision < 0 {
                                    let cur_rev = svc.node.mvcc.current_revision();
                                    let _ = out_tx
                                        .send(Ok(etcdserverpb::WatchResponse {
                                            header: Some(svc.header(cur_rev)),
                                            watch_id: -1,
                                            created: true,
                                            canceled: true,
                                            cancel_reason:
                                                "etcdserver: mvcc: required revision has been compacted"
                                                    .into(),
                                            ..Default::default()
                                        }))
                                        .await;
                                    continue;
                                }
                                if !create.range_end.is_empty()
                                    && create.range_end.as_ref() != [0u8]
                                    && create.key >= create.range_end
                                {
                                    let cur_rev = svc.node.mvcc.current_revision();
                                    let _ = out_tx
                                        .send(Ok(etcdserverpb::WatchResponse {
                                            header: Some(svc.header(cur_rev)),
                                            watch_id: -1,
                                            created: true,
                                            canceled: true,
                                            cancel_reason: "etcdserver: invalid watch range".into(),
                                            ..Default::default()
                                        }))
                                        .await;
                                    continue;
                                }
                                if create.watch_id == -1
                                    || (create.watch_id != 0
                                        && active.contains_key(&create.watch_id))
                                {
                                    // Prevent overwriting & leaking an already-registered watcher!
                                    let cur_rev = svc.node.mvcc.current_revision();
                                    let _ = out_tx
                                        .send(Ok(etcdserverpb::WatchResponse {
                                            header: Some(svc.header(cur_rev)),
                                            watch_id: -1,
                                            created: true,
                                            canceled: true,
                                            cancel_reason: "mvcc: watch id already exists".into(),
                                            ..Default::default()
                                        }))
                                        .await;
                                    continue;
                                }
                                if svc.node.is_auth_enabled() {
                                    if let Err(err) = svc.node.check_kv_permission(
                                        &token,
                                        &create.key,
                                        &create.range_end,
                                        false,
                                    ) {
                                        // Cancel ONLY this watcher without disconnecting multiplexed stream!
                                        let cur_rev = svc.node.mvcc.current_revision();
                                        let reason = Self::map_err(err).message().to_string();
                                        let _ = out_tx
                                            .send(Ok(etcdserverpb::WatchResponse {
                                                header: Some(svc.header(cur_rev)),
                                                watch_id: -1,
                                                created: true,
                                                canceled: true,
                                                cancel_reason: reason,
                                                ..Default::default()
                                            }))
                                            .await;
                                        continue;
                                    }
                                }
                                if active.len() >= max_per_stream {
                                    let cur_rev = svc.node.mvcc.current_revision();
                                    let _ = out_tx
                                        .send(Ok(etcdserverpb::WatchResponse {
                                            header: Some(svc.header(cur_rev)),
                                            watch_id: -1,
                                            canceled: true,
                                            cancel_reason: "etcdserver: per-stream watcher quota exceeded".into(),
                                            ..Default::default()
                                        }))
                                        .await;
                                    continue;
                                }
                                let raw_key = create.key.clone();
                                let raw_range_end = create.range_end.clone();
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
                                    svc.node.watch_hub.channel_capacity(),
                                );
                                match svc.node.watch_hub.register_with_mvcc(
                                    &svc.node.mvcc,
                                    create.watch_id,
                                    range,
                                    create.start_revision,
                                    filters,
                                    create.prev_kv,
                                    create.progress_notify,
                                    w_tx,
                                ) {
                                    RegisterOutcome::QuotaExceeded => {
                                        let cur_rev = svc.node.mvcc.current_revision();
                                        let _ = out_tx
                                            .send(Ok(etcdserverpb::WatchResponse {
                                                header: Some(svc.header(cur_rev)),
                                                watch_id: -1,
                                                canceled: true,
                                                cancel_reason: "etcdserver: global watcher quota exceeded".into(),
                                                ..Default::default()
                                            }))
                                            .await;
                                    }
                                    RegisterOutcome::Compacted {
                                        watch_id,
                                        current_rev,
                                        compact_rev,
                                    } => {
                                        let _ = out_tx
                                            .send(Ok(etcdserverpb::WatchResponse {
                                                header: Some(svc.header(current_rev)),
                                                watch_id,
                                                created: true,
                                                ..Default::default()
                                            }))
                                            .await;
                                        let _ = out_tx
                                            .send(Ok(etcdserverpb::WatchResponse {
                                                header: Some(svc.header(current_rev)),
                                                watch_id,
                                                canceled: true,
                                                compact_revision: compact_rev,
                                                cancel_reason: "mvcc: required revision has been compacted"
                                                    .into(),
                                                ..Default::default()
                                            }))
                                            .await;
                                    }
                                    RegisterOutcome::Registered {
                                        watcher,
                                        created_rev,
                                    } => {
                                        let watch_id = watcher.watch_id;
                                        let _ = out_tx
                                            .send(Ok(etcdserverpb::WatchResponse {
                                                header: Some(svc.header(created_rev)),
                                                watch_id,
                                                created: true,
                                                ..Default::default()
                                            }))
                                            .await;
                                        let start_floor = if create.start_revision > 0 {
                                            create.start_revision - 1
                                        } else {
                                            created_rev
                                        };
                                        active.insert(
                                            watch_id,
                                            (
                                                watcher,
                                                start_floor,
                                                raw_key,
                                                raw_range_end,
                                                create.fragment,
                                            ),
                                        );
                                        rx_map.insert(watch_id, ReceiverStream::new(w_rx));
                                    }
                                }
                            }
                            Some(etcdserverpb::watch_request::RequestUnion::CancelRequest(cancel)) => {
                                if let Some((w, _, _, _, _)) = active.remove(&cancel.watch_id) {
                                    svc.node.watch_hub.unregister(&w);
                                }
                                rx_map.remove(&cancel.watch_id);
                                let cur_rev = svc.node.mvcc.current_revision();
                                let _ = out_tx
                                    .send(Ok(etcdserverpb::WatchResponse {
                                        header: Some(svc.header(cur_rev)),
                                        watch_id: cancel.watch_id,
                                        created: false,
                                        canceled: true,
                                        compact_revision: 0,
                                        cancel_reason: String::new(),
                                        fragment: false,
                                        events: Vec::new(),
                                    }))
                                    .await;
                            }
                            Some(etcdserverpb::watch_request::RequestUnion::ProgressRequest(_)) => {
                                if svc.node.is_auth_enabled() {
                                    if let Err(err) = svc.node.check_authenticated(&token) {
                                        let _ = out_tx.send(Err(Self::map_err(err))).await;
                                        break;
                                    }
                                }
                                let cur_rev = svc.node.mvcc.current_revision();
                                if active.is_empty() {
                                    let _ = out_tx
                                        .send(Ok(etcdserverpb::WatchResponse {
                                            header: Some(svc.header(cur_rev)),
                                            watch_id: -1,
                                            created: false,
                                            canceled: false,
                                            compact_revision: 0,
                                            cancel_reason: String::new(),
                                            fragment: false,
                                            events: Vec::new(),
                                        }))
                                        .await;
                                } else {
                                    // Route through WatchHub::send_progress_notify so progress
                                    // responses are FIFO-ordered behind all earlier events and
                                    // emitted ONLY for `synced` watchers (strictly monotonic!).
                                    let term = svc.node.current_term();
                                    for (w, _, _, _, _) in active.values() {
                                        svc.node.watch_hub.send_progress_notify(
                                            w,
                                            svc.node.cfg.cluster_id,
                                            svc.node.cfg.node_id,
                                            term,
                                            cur_rev,
                                        );
                                    }
                                }
                            }
                            None => {}
                        }
                    }

                    Some((wid, resp)) = rx_map.next(), if !rx_map.is_empty() => {
                        let Some((watcher, last_rev, raw_key, raw_range_end, frag_enabled)) =
                            active.get_mut(&wid)
                        else {
                            continue;
                        };
                        let frag_enabled = *frag_enabled;
                        if svc.node.is_auth_enabled() {
                            if let Err(err) = svc.node.check_kv_permission(
                                &token,
                                raw_key,
                                raw_range_end,
                                false,
                            ) {
                                let cur_rev = svc.node.mvcc.current_revision();
                                let reason = Self::map_err(err).message().to_string();
                                if let Some((w, _, _, _, _)) = active.remove(&wid) {
                                    svc.node.watch_hub.unregister(&w);
                                }
                                rx_map.remove(&wid);
                                let _ = out_tx
                                    .send(Ok(etcdserverpb::WatchResponse {
                                        header: Some(svc.header(cur_rev)),
                                        watch_id: wid,
                                        canceled: true,
                                        cancel_reason: reason,
                                        ..Default::default()
                                    }))
                                    .await;
                                continue;
                            }
                        }
                        if watcher.is_unsynced() {
                            svc.node.watch_hub.notify_unsynced();
                        }
                        if resp.canceled {
                            let _ = out_tx.send(Ok(resp)).await;
                            if let Some((w, _, _, _, _)) = active.remove(&wid) {
                                svc.node.watch_hub.unregister(&w);
                            }
                            rx_map.remove(&wid);
                            continue;
                        }
                        let ev_rev = resp.header.as_ref().map_or(0, |h| h.revision);
                        let is_progress = resp.events.is_empty() && !resp.created && !resp.canceled;
                        if is_progress {
                            if ev_rev < *last_rev {
                                continue;
                            }
                            *last_rev = (*last_rev).max(ev_rev);
                            if out_tx.send(Ok(resp)).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        if ev_rev <= *last_rev {
                            continue;
                        }
                        *last_rev = ev_rev;
                        if frag_enabled && resp.events.len() > 1 {
                            let mut chunks: Vec<Vec<kvox_proto::mvccpb::Event>> = Vec::new();
                            let mut cur_chunk = Vec::new();
                            let mut cur_bytes = 0usize;
                            for ev in resp.events {
                                let sz = ev.kv.as_ref().map_or(0, |k| k.key.len() + k.value.len() + 64)
                                    + ev.prev_kv.as_ref().map_or(0, |k| k.key.len() + k.value.len() + 64);
                                if !cur_chunk.is_empty() && cur_bytes + sz > WATCH_FRAGMENT_BYTES {
                                    chunks.push(std::mem::take(&mut cur_chunk));
                                    cur_bytes = 0;
                                }
                                cur_bytes += sz;
                                cur_chunk.push(ev);
                            }
                            if !cur_chunk.is_empty() {
                                chunks.push(cur_chunk);
                            }
                            let n_chunks = chunks.len();
                            let mut send_closed = false;
                            for (idx, evs) in chunks.into_iter().enumerate() {
                                let chunk_resp = etcdserverpb::WatchResponse {
                                    header: resp.header,
                                    watch_id: resp.watch_id,
                                    created: false,
                                    canceled: false,
                                    compact_revision: 0,
                                    cancel_reason: String::new(),
                                    fragment: idx + 1 < n_chunks,
                                    events: evs,
                                };
                                if out_tx.send(Ok(chunk_resp)).await.is_err() {
                                    send_closed = true;
                                    break;
                                }
                            }
                            if send_closed {
                                break;
                            }
                        } else if out_tx.send(Ok(resp)).await.is_err() {
                            break;
                        }
                    }
                }
            }

            // Cleanup all watchers registered on this stream upon client disconnect.
            for (_id, (w, _, _, _, _)) in active {
                svc.node.watch_hub.unregister(&w);
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }
}
