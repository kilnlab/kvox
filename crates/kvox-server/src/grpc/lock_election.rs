use super::*;

struct LockKeyCleanupGuard {
    svc: GrpcService,
    token: AuthCreds,
    key: Option<Bytes>,
}

impl Drop for LockKeyCleanupGuard {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let svc = self.svc.clone();
            let token = self.token.clone();
            tokio::spawn(async move {
                let req = etcdserverpb::DeleteRangeRequest {
                    key,
                    ..Default::default()
                };
                let _ = svc.delete_range(svc.forward_req(req, &token)).await;
            });
        }
    }
}

impl GrpcService {
    fn forward_lock_client(ch: tonic::transport::Channel) -> LockClient<tonic::transport::Channel> {
        LockClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MSG_BYTES)
            .max_encoding_message_size(MAX_GRPC_MSG_BYTES)
    }

    fn forward_election_client(
        ch: tonic::transport::Channel,
    ) -> ElectionClient<tonic::transport::Channel> {
        ElectionClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MSG_BYTES)
            .max_encoding_message_size(MAX_GRPC_MSG_BYTES)
    }

    fn make_concurrency_prefix(name: &[u8]) -> Bytes {
        let mut p = Vec::with_capacity(name.len() + 1);
        p.extend_from_slice(name);
        p.push(b'/');
        Bytes::from(p)
    }

    fn make_concurrency_key(pfx: &[u8], lease_id: i64) -> Bytes {
        let hex = format!("{lease_id:x}");
        let mut k = Vec::with_capacity(pfx.len() + hex.len());
        k.extend_from_slice(pfx);
        k.extend_from_slice(hex.as_bytes());
        Bytes::from(k)
    }

    #[allow(clippy::result_large_err)]
    async fn ensure_session_lease(&self, lease_id: i64, token: &AuthCreds) -> Result<i64, Status> {
        if lease_id > 0 {
            return Ok(lease_id);
        }
        let resp = self
            .lease_grant(
                self.forward_req(etcdserverpb::LeaseGrantRequest { ttl: 60, id: 0 }, token),
            )
            .await?
            .into_inner();
        Ok(resp.id)
    }

    #[allow(clippy::result_large_err)]
    async fn wait_key_deleted_on_leader(
        &self,
        target_key: Bytes,
        start_rev: i64,
        my_key: Option<&Bytes>,
    ) -> Result<(), Status> {
        let (w_tx, mut w_rx) =
            mpsc::channel::<etcdserverpb::WatchResponse>(self.node.watch_hub.channel_capacity());
        let target_guard = match self.node.watch_hub.register_with_mvcc(
            &self.node.mvcc,
            0,
            KeyRange::single(target_key),
            start_rev,
            FILTER_NO_PUT,
            false,
            false,
            w_tx,
        ) {
            RegisterOutcome::Registered { watcher, .. } => WatcherDropGuard {
                node: Arc::clone(&self.node),
                watcher: Some(watcher),
            },
            RegisterOutcome::Compacted { .. } => {
                return Err(Status::out_of_range(
                    "etcdserver: mvcc: required revision has been compacted",
                ));
            }
            RegisterOutcome::QuotaExceeded => {
                return Err(Status::resource_exhausted(
                    "etcdserver: global watcher quota exceeded",
                ));
            }
        };

        let mut my_rx_opt = None;
        let _my_guard = if let Some(mk) = my_key {
            let (m_tx, m_rx) = mpsc::channel::<etcdserverpb::WatchResponse>(
                self.node.watch_hub.channel_capacity(),
            );
            match self.node.watch_hub.register_with_mvcc(
                &self.node.mvcc,
                0,
                KeyRange::single(mk.clone()),
                start_rev,
                FILTER_NO_PUT,
                false,
                false,
                m_tx,
            ) {
                RegisterOutcome::Registered { watcher, .. } => {
                    my_rx_opt = Some(m_rx);
                    Some(WatcherDropGuard {
                        node: Arc::clone(&self.node),
                        watcher: Some(watcher),
                    })
                }
                RegisterOutcome::Compacted { .. } => {
                    return Err(Status::out_of_range(
                        "etcdserver: mvcc: required revision has been compacted",
                    ));
                }
                RegisterOutcome::QuotaExceeded => {
                    return Err(Status::resource_exhausted(
                        "etcdserver: global watcher quota exceeded",
                    ));
                }
            }
        } else {
            None
        };

        let mut leader_tick = tokio::time::interval(Duration::from_millis(100));
        leader_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = leader_tick.tick() => {
                    if !self.node.is_leader() {
                        return Err(Status::unavailable("etcdserver: leader changed"));
                    }
                }
                ev = w_rx.recv() => {
                    let Some(resp) = ev else {
                        return Err(Status::unavailable("watch closed"));
                    };
                    if resp.canceled {
                        return Err(Status::out_of_range(resp.cancel_reason));
                    }
                    if resp.events.iter().any(|e| e.r#type == kvox_proto::mvccpb::event::EventType::Delete as i32) {
                        drop(target_guard);
                        return Ok(());
                    }
                }
                mev = async {
                    match my_rx_opt.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Some(resp) = mev {
                        if resp.events.iter().any(|e| e.r#type == kvox_proto::mvccpb::event::EventType::Delete as i32) {
                            return Err(Status::failed_precondition("mutex: session is expired"));
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::result_large_err)]
    async fn wait_prior_deletes(
        &self,
        token: &AuthCreds,
        pfx: &Bytes,
        max_create_rev: i64,
        my_key: Option<&Bytes>,
    ) -> Result<(), Status> {
        let range_end = prefix_end(pfx);
        loop {
            let range_req = etcdserverpb::RangeRequest {
                key: pfx.clone(),
                range_end: range_end.clone(),
                limit: 1,
                sort_order: 2,  // DESCEND
                sort_target: 1, // CREATE
                max_create_revision: max_create_rev,
                ..Default::default()
            };
            let resp = self
                .range(self.forward_req(range_req, token))
                .await?
                .into_inner();
            let Some(prev_kv) = resp.kvs.into_iter().next() else {
                return Ok(());
            };
            if let Some(mk) = my_key {
                let check_me = self
                    .range(self.forward_req(
                        etcdserverpb::RangeRequest {
                            key: mk.clone(),
                            ..Default::default()
                        },
                        token,
                    ))
                    .await?
                    .into_inner();
                if check_me.kvs.is_empty() {
                    return Err(Status::failed_precondition("mutex: session is expired"));
                }
            }
            let rev = resp.header.map_or(0, |h| h.revision);
            self.wait_key_deleted_on_leader(prev_kv.key, rev + 1, my_key)
                .await?;
        }
    }

    #[inline]
    fn health_serving_status(&self) -> i32 {
        if self.node.is_ready() {
            healthpb::health_check_response::ServingStatus::Serving as i32
        } else {
            healthpb::health_check_response::ServingStatus::NotServing as i32
        }
    }
}

#[tonic::async_trait]
impl Health for GrpcService {
    type WatchStream =
        Pin<Box<dyn Stream<Item = Result<healthpb::HealthCheckResponse, Status>> + Send>>;

    async fn check(
        &self,
        _request: Request<healthpb::HealthCheckRequest>,
    ) -> Result<Response<healthpb::HealthCheckResponse>, Status> {
        Ok(Response::new(healthpb::HealthCheckResponse {
            status: self.health_serving_status(),
        }))
    }

    async fn watch(
        &self,
        _request: Request<healthpb::HealthCheckRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let (tx, rx) = mpsc::channel(16);
        let svc = self.clone();
        tokio::spawn(async move {
            let mut last = svc.health_serving_status();
            if tx
                .send(Ok(healthpb::HealthCheckResponse { status: last }))
                .await
                .is_err()
            {
                return;
            }
            let mut tick = tokio::time::interval(Duration::from_millis(200));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let cur = svc.health_serving_status();
                if cur != last {
                    last = cur;
                    if tx
                        .send(Ok(healthpb::HealthCheckResponse { status: cur }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                } else if tx.is_closed() {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

#[tonic::async_trait]
impl Lock for GrpcService {
    async fn lock(
        &self,
        request: Request<v3lockpb::LockRequest>,
    ) -> Result<Response<v3lockpb::LockResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        if !self.node.is_leader() || self.node.is_draining() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_lock_client(ch);
            let res = client.lock(self.forward_req(req, &token)).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let lease_id = self.ensure_session_lease(req.lease, &token).await?;
        let pfx = Self::make_concurrency_prefix(&req.name);
        let my_key = Self::make_concurrency_key(&pfx, lease_id);
        let range_end = prefix_end(&pfx);

        let get_owner = etcdserverpb::RequestOp {
            request: Some(etcdserverpb::request_op::Request::RequestRange(
                etcdserverpb::RangeRequest {
                    key: pfx.clone(),
                    range_end,
                    limit: 1,
                    sort_order: 1,  // ASCEND
                    sort_target: 1, // CREATE
                    ..Default::default()
                },
            )),
        };
        let txn_req = etcdserverpb::TxnRequest {
            compare: vec![etcdserverpb::Compare {
                result: 0, // EQUAL
                target: 1, // CREATE
                key: my_key.clone(),
                target_union: Some(etcdserverpb::compare::TargetUnion::CreateRevision(0)),
                ..Default::default()
            }],
            success: vec![
                etcdserverpb::RequestOp {
                    request: Some(etcdserverpb::request_op::Request::RequestPut(
                        etcdserverpb::PutRequest {
                            key: my_key.clone(),
                            value: Bytes::new(),
                            lease: lease_id,
                            ..Default::default()
                        },
                    )),
                },
                get_owner.clone(),
            ],
            failure: vec![
                etcdserverpb::RequestOp {
                    request: Some(etcdserverpb::request_op::Request::RequestRange(
                        etcdserverpb::RangeRequest {
                            key: my_key.clone(),
                            ..Default::default()
                        },
                    )),
                },
                get_owner,
            ],
        };
        let resp = self
            .txn(self.forward_req(txn_req, &token))
            .await?
            .into_inner();
        let my_rev = if resp.succeeded {
            resp.header.map_or(0, |h| h.revision)
        } else {
            resp.responses
                .first()
                .and_then(|r| match &r.response {
                    Some(etcdserverpb::response_op::Response::ResponseRange(rr)) => {
                        rr.kvs.first().map(|kv| kv.create_revision)
                    }
                    _ => None,
                })
                .unwrap_or(0)
        };
        let owner_create_rev = resp.responses.get(1).and_then(|r| match &r.response {
            Some(etcdserverpb::response_op::Response::ResponseRange(rr)) => {
                rr.kvs.first().map(|kv| kv.create_revision)
            }
            _ => None,
        });
        if owner_create_rev.is_none() || owner_create_rev == Some(my_rev) {
            return Ok(Response::new(v3lockpb::LockResponse {
                header: resp.header,
                key: my_key,
            }));
        }

        let mut cleanup = LockKeyCleanupGuard {
            svc: self.clone(),
            token: token.clone(),
            key: Some(my_key.clone()),
        };
        self.wait_prior_deletes(&token, &pfx, my_rev - 1, Some(&my_key))
            .await?;
        let check = self
            .range(self.forward_req(
                etcdserverpb::RangeRequest {
                    key: my_key.clone(),
                    ..Default::default()
                },
                &token,
            ))
            .await?
            .into_inner();
        if check.kvs.is_empty() {
            cleanup.key = None;
            return Err(Status::failed_precondition("mutex: session is expired"));
        }
        cleanup.key = None;
        Ok(Response::new(v3lockpb::LockResponse {
            header: check.header,
            key: my_key,
        }))
    }

    async fn unlock(
        &self,
        request: Request<v3lockpb::UnlockRequest>,
    ) -> Result<Response<v3lockpb::UnlockResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        let resp = self
            .delete_range(self.forward_req(
                etcdserverpb::DeleteRangeRequest {
                    key: req.key,
                    ..Default::default()
                },
                &token,
            ))
            .await?
            .into_inner();
        Ok(Response::new(v3lockpb::UnlockResponse {
            header: resp.header,
        }))
    }
}

#[tonic::async_trait]
impl Election for GrpcService {
    type ObserveStream =
        Pin<Box<dyn Stream<Item = Result<v3electionpb::LeaderResponse, Status>> + Send>>;

    async fn campaign(
        &self,
        request: Request<v3electionpb::CampaignRequest>,
    ) -> Result<Response<v3electionpb::CampaignResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        if !self.node.is_leader() || self.node.is_draining() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_election_client(ch);
            let res = client.campaign(self.forward_req(req, &token)).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let lease_id = self.ensure_session_lease(req.lease, &token).await?;
        let pfx = Self::make_concurrency_prefix(&req.name);
        let my_key = Self::make_concurrency_key(&pfx, lease_id);

        let txn_req = etcdserverpb::TxnRequest {
            compare: vec![etcdserverpb::Compare {
                result: 0, // EQUAL
                target: 1, // CREATE
                key: my_key.clone(),
                target_union: Some(etcdserverpb::compare::TargetUnion::CreateRevision(0)),
                ..Default::default()
            }],
            success: vec![etcdserverpb::RequestOp {
                request: Some(etcdserverpb::request_op::Request::RequestPut(
                    etcdserverpb::PutRequest {
                        key: my_key.clone(),
                        value: req.value.clone(),
                        lease: lease_id,
                        ..Default::default()
                    },
                )),
            }],
            failure: vec![etcdserverpb::RequestOp {
                request: Some(etcdserverpb::request_op::Request::RequestRange(
                    etcdserverpb::RangeRequest {
                        key: my_key.clone(),
                        ..Default::default()
                    },
                )),
            }],
        };
        let resp = self
            .txn(self.forward_req(txn_req, &token))
            .await?
            .into_inner();
        let mut hdr = resp.header;
        let my_rev = if resp.succeeded {
            hdr.map_or(0, |h| h.revision)
        } else {
            let existing = resp.responses.first().and_then(|r| match &r.response {
                Some(etcdserverpb::response_op::Response::ResponseRange(rr)) => rr.kvs.first(),
                _ => None,
            });
            let Some(kv) = existing else {
                return Err(Status::internal("missing election key after txn"));
            };
            let rev = kv.create_revision;
            if kv.value != req.value {
                let p_resp = self
                    .proclaim(self.forward_req(
                        v3electionpb::ProclaimRequest {
                            leader: Some(v3electionpb::LeaderKey {
                                name: req.name.clone(),
                                key: my_key.clone(),
                                rev,
                                lease: lease_id,
                            }),
                            value: req.value.clone(),
                        },
                        &token,
                    ))
                    .await?
                    .into_inner();
                hdr = p_resp.header;
            }
            rev
        };

        let mut cleanup = LockKeyCleanupGuard {
            svc: self.clone(),
            token: token.clone(),
            key: Some(my_key.clone()),
        };
        self.wait_prior_deletes(&token, &pfx, my_rev - 1, Some(&my_key))
            .await?;
        let check = self
            .range(self.forward_req(
                etcdserverpb::RangeRequest {
                    key: my_key.clone(),
                    ..Default::default()
                },
                &token,
            ))
            .await?
            .into_inner();
        if check.kvs.is_empty() {
            cleanup.key = None;
            return Err(Status::failed_precondition("election: not leader"));
        }
        cleanup.key = None;
        Ok(Response::new(v3electionpb::CampaignResponse {
            header: hdr.or(check.header),
            leader: Some(v3electionpb::LeaderKey {
                name: req.name,
                key: my_key,
                rev: my_rev,
                lease: lease_id,
            }),
        }))
    }

    async fn proclaim(
        &self,
        request: Request<v3electionpb::ProclaimRequest>,
    ) -> Result<Response<v3electionpb::ProclaimResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        let Some(leader) = req.leader else {
            return Err(Status::invalid_argument(
                "\"leader\" field must be provided",
            ));
        };
        let txn_req = etcdserverpb::TxnRequest {
            compare: vec![etcdserverpb::Compare {
                result: 0, // EQUAL
                target: 1, // CREATE
                key: leader.key.clone(),
                target_union: Some(etcdserverpb::compare::TargetUnion::CreateRevision(
                    leader.rev,
                )),
                ..Default::default()
            }],
            success: vec![etcdserverpb::RequestOp {
                request: Some(etcdserverpb::request_op::Request::RequestPut(
                    etcdserverpb::PutRequest {
                        key: leader.key,
                        value: req.value,
                        lease: leader.lease,
                        ..Default::default()
                    },
                )),
            }],
            failure: Vec::new(),
        };
        let resp = self
            .txn(self.forward_req(txn_req, &token))
            .await?
            .into_inner();
        if !resp.succeeded {
            return Err(Status::failed_precondition("election: not leader"));
        }
        Ok(Response::new(v3electionpb::ProclaimResponse {
            header: resp.header,
        }))
    }

    async fn leader(
        &self,
        request: Request<v3electionpb::LeaderRequest>,
    ) -> Result<Response<v3electionpb::LeaderResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        let pfx = Self::make_concurrency_prefix(&req.name);
        let range_end = prefix_end(&pfx);
        let resp = self
            .range(self.forward_req(
                etcdserverpb::RangeRequest {
                    key: pfx,
                    range_end,
                    limit: 1,
                    sort_order: 1,  // ASCEND
                    sort_target: 1, // CREATE
                    ..Default::default()
                },
                &token,
            ))
            .await?
            .into_inner();
        let Some(kv) = resp.kvs.into_iter().next() else {
            return Err(Status::unknown("election: no leader"));
        };
        Ok(Response::new(v3electionpb::LeaderResponse {
            header: resp.header,
            kv: Some(kv),
        }))
    }

    async fn observe(
        &self,
        request: Request<v3electionpb::LeaderRequest>,
    ) -> Result<Response<Self::ObserveStream>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        if !self.node.is_leader() || self.node.is_draining() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_election_client(ch);
            return match client.observe(self.forward_req(req, &token)).await {
                Ok(resp) => Ok(Response::new(Box::pin(resp.into_inner()))),
                Err(st) => {
                    if let Some(id) = lid {
                        self.node.evict_peer_channel(id);
                    }
                    Err(st)
                }
            };
        }

        let svc = self.clone();
        let pfx = Self::make_concurrency_prefix(&req.name);
        let range_end = prefix_end(&pfx);
        let (out_tx, out_rx) = mpsc::channel::<Result<v3electionpb::LeaderResponse, Status>>(32);

        tokio::spawn(async move {
            loop {
                let resp = match svc
                    .range(svc.forward_req(
                        etcdserverpb::RangeRequest {
                            key: pfx.clone(),
                            range_end: range_end.clone(),
                            limit: 1,
                            sort_order: 1,  // ASCEND
                            sort_target: 1, // CREATE
                            ..Default::default()
                        },
                        &token,
                    ))
                    .await
                {
                    Ok(r) => r.into_inner(),
                    Err(st) => {
                        let _ = out_tx.send(Err(st)).await;
                        break;
                    }
                };

                let (mut hdr, kv) = if let Some(first) = resp.kvs.into_iter().next() {
                    (resp.header, first)
                } else {
                    // Wait for first PUT under prefix.
                    let start_rev = resp.header.map_or(1, |h| h.revision + 1);
                    let (w_tx, mut w_rx) = mpsc::channel(svc.node.watch_hub.channel_capacity());
                    let _guard = match svc.node.watch_hub.register_with_mvcc(
                        &svc.node.mvcc,
                        0,
                        KeyRange::from_etcd(pfx.clone(), range_end.clone()),
                        start_rev,
                        FILTER_NO_DELETE,
                        false,
                        false,
                        w_tx,
                    ) {
                        RegisterOutcome::Registered { watcher, .. } => WatcherDropGuard {
                            node: Arc::clone(&svc.node),
                            watcher: Some(watcher),
                        },
                        RegisterOutcome::Compacted { .. } => {
                            let _ = out_tx
                                .send(Err(Status::out_of_range(
                                    "etcdserver: mvcc: required revision has been compacted",
                                )))
                                .await;
                            break;
                        }
                        RegisterOutcome::QuotaExceeded => {
                            let _ = out_tx
                                .send(Err(Status::resource_exhausted(
                                    "etcdserver: global watcher quota exceeded",
                                )))
                                .await;
                            break;
                        }
                    };
                    let mut found = None;
                    while let Some(wresp) = w_rx.recv().await {
                        if wresp.canceled {
                            break;
                        }
                        for ev in wresp.events {
                            if ev.r#type == kvox_proto::mvccpb::event::EventType::Put as i32 {
                                if let Some(ekv) = ev.kv {
                                    let mut h = wresp.header;
                                    if let Some(ref mut hdr_ref) = h {
                                        hdr_ref.revision = ekv.mod_revision;
                                    }
                                    found = Some((h, ekv));
                                    break;
                                }
                            }
                        }
                        if found.is_some() {
                            break;
                        }
                    }
                    let Some(pair) = found else {
                        break;
                    };
                    pair
                };

                if out_tx
                    .send(Ok(v3electionpb::LeaderResponse {
                        header: hdr,
                        kv: Some(kv.clone()),
                    }))
                    .await
                    .is_err()
                {
                    break;
                }

                // Watch current leader key for value updates until it is deleted.
                let next_rev = hdr.take().map_or(kv.mod_revision, |h| h.revision) + 1;
                let (w_tx, mut w_rx) = mpsc::channel(svc.node.watch_hub.channel_capacity());
                let _guard = match svc.node.watch_hub.register_with_mvcc(
                    &svc.node.mvcc,
                    0,
                    KeyRange::single(kv.key.clone()),
                    next_rev,
                    0,
                    false,
                    false,
                    w_tx,
                ) {
                    RegisterOutcome::Registered { watcher, .. } => WatcherDropGuard {
                        node: Arc::clone(&svc.node),
                        watcher: Some(watcher),
                    },
                    _ => break,
                };
                let mut key_deleted = false;
                while let Some(wresp) = w_rx.recv().await {
                    if wresp.canceled {
                        return;
                    }
                    for ev in wresp.events {
                        if ev.r#type == kvox_proto::mvccpb::event::EventType::Delete as i32 {
                            key_deleted = true;
                            break;
                        }
                        if let Some(ekv) = ev.kv {
                            if out_tx
                                .send(Ok(v3electionpb::LeaderResponse {
                                    header: wresp.header,
                                    kv: Some(ekv),
                                }))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                    if key_deleted {
                        break;
                    }
                }
                if !key_deleted {
                    break;
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }

    async fn resign(
        &self,
        request: Request<v3electionpb::ResignRequest>,
    ) -> Result<Response<v3electionpb::ResignResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        let Some(leader) = req.leader else {
            return Err(Status::invalid_argument(
                "\"leader\" field must be provided",
            ));
        };
        let txn_req = etcdserverpb::TxnRequest {
            compare: vec![etcdserverpb::Compare {
                result: 0, // EQUAL
                target: 1, // CREATE
                key: leader.key.clone(),
                target_union: Some(etcdserverpb::compare::TargetUnion::CreateRevision(
                    leader.rev,
                )),
                ..Default::default()
            }],
            success: vec![etcdserverpb::RequestOp {
                request: Some(etcdserverpb::request_op::Request::RequestDeleteRange(
                    etcdserverpb::DeleteRangeRequest {
                        key: leader.key,
                        ..Default::default()
                    },
                )),
            }],
            failure: Vec::new(),
        };
        let resp = self
            .txn(self.forward_req(txn_req, &token))
            .await?
            .into_inner();
        Ok(Response::new(v3electionpb::ResignResponse {
            header: resp.header,
        }))
    }
}
