use super::*;

#[tonic::async_trait]
impl Lease for GrpcService {
    type LeaseKeepAliveStream =
        Pin<Box<dyn Stream<Item = Result<etcdserverpb::LeaseKeepAliveResponse, Status>> + Send>>;

    async fn lease_grant(
        &self,
        request: Request<etcdserverpb::LeaseGrantRequest>,
    ) -> Result<Response<etcdserverpb::LeaseGrantResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_authenticated(&token)
                .map_err(Self::map_err)?;
        }
        let mut req = request.into_inner();
        if req.id < 0 {
            return Err(Status::invalid_argument(
                "etcdserver: lease id cannot be negative",
            ));
        }
        const MAX_HANDOFF_ATTEMPTS: usize = 30;
        for attempt in 0..MAX_HANDOFF_ATTEMPTS {
            if !self.node.is_leader() || self.node.is_draining() {
                let Some((lid, ch)) = self.resolve_remote_leader_channel(attempt).await? else {
                    continue;
                };
                let mut client = Self::forward_lease_client(ch);
                match client.lease_grant(self.forward_req(req, &token)).await {
                    Ok(resp) => return Ok(resp),
                    Err(st) => {
                        self.node.evict_peer_channel(lid);
                        if Self::is_transient_forward_status(&st)
                            && attempt + 1 < MAX_HANDOFF_ATTEMPTS
                        {
                            tokio::time::sleep(Duration::from_millis(30)).await;
                            continue;
                        }
                        return Err(st);
                    }
                }
            }
            self.node
                .enforce_write_quota(64)
                .await
                .map_err(Self::map_err)?;
            if req.id == 0 {
                req.id = self.node.alloc_lease_id();
            }
            let ttl = req.ttl.max(1);
            let cmd = StateMachineCommand::LeaseGrant { id: req.id, ttl };
            match self.node.propose(cmd).await {
                Ok(CommandResult::LeaseGrant { id, ttl, revision }) => {
                    return Ok(Response::new(etcdserverpb::LeaseGrantResponse {
                        header: Some(self.header(revision)),
                        id,
                        ttl,
                        error: String::new(),
                    }));
                }
                Ok(_) => return Err(Status::internal("unexpected result for LeaseGrant")),
                Err(e)
                    if Self::is_pre_append_handoff_err(&e)
                        && attempt + 1 < MAX_HANDOFF_ATTEMPTS =>
                {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(e) => return Err(Self::map_err(e)),
            }
        }
        Err(Status::unavailable("etcdserver: no leader"))
    }

    async fn lease_revoke(
        &self,
        request: Request<etcdserverpb::LeaseRevokeRequest>,
    ) -> Result<Response<etcdserverpb::LeaseRevokeResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        if self.node.is_auth_enabled() {
            self.node
                .check_lease_write_permission(&token, req.id)
                .map_err(Self::map_err)?;
        }
        const MAX_HANDOFF_ATTEMPTS: usize = 30;
        for attempt in 0..MAX_HANDOFF_ATTEMPTS {
            if !self.node.is_leader() || self.node.is_draining() {
                let Some((lid, ch)) = self.resolve_remote_leader_channel(attempt).await? else {
                    continue;
                };
                let mut client = Self::forward_lease_client(ch);
                match client.lease_revoke(self.forward_req(req, &token)).await {
                    Ok(resp) => return Ok(resp),
                    Err(st) => {
                        self.node.evict_peer_channel(lid);
                        if Self::is_transient_forward_status(&st)
                            && attempt + 1 < MAX_HANDOFF_ATTEMPTS
                        {
                            tokio::time::sleep(Duration::from_millis(30)).await;
                            continue;
                        }
                        return Err(st);
                    }
                }
            }
            let cmd = StateMachineCommand::LeaseRevoke { id: req.id };
            match self.node.propose(cmd).await {
                Ok(CommandResult::LeaseRevoke { revision }) => {
                    return Ok(Response::new(etcdserverpb::LeaseRevokeResponse {
                        header: Some(self.header(revision)),
                    }));
                }
                Ok(_) => return Err(Status::internal("unexpected result for LeaseRevoke")),
                Err(e)
                    if Self::is_pre_append_handoff_err(&e)
                        && attempt + 1 < MAX_HANDOFF_ATTEMPTS =>
                {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(e) => return Err(Self::map_err(e)),
            }
        }
        Err(Status::unavailable("etcdserver: no leader"))
    }

    async fn lease_keep_alive(
        &self,
        request: Request<Streaming<etcdserverpb::LeaseKeepAliveRequest>>,
    ) -> Result<Response<Self::LeaseKeepAliveStream>, Status> {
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
        let (tx, rx) = mpsc::channel(256);
        let svc = self.clone();

        tokio::spawn(async move {
            let mut leader_tick = tokio::time::interval(Duration::from_millis(100));
            leader_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Persistent multiplexed forwarding stream when acting as follower (reused across pings!).
            let mut fwd_stream: Option<(
                u64,
                mpsc::Sender<etcdserverpb::LeaseKeepAliveRequest>,
                Streaming<etcdserverpb::LeaseKeepAliveResponse>,
            )> = None;

            loop {
                let maybe_req = tokio::select! {
                    biased;
                    _ = leader_tick.tick(), if require_leader => {
                        if svc.node.leader_id().is_none() {
                            let _ = tx
                                .send(Err(Status::unavailable("etcdserver: no leader")))
                                .await;
                            break;
                        }
                        continue;
                    }
                    item = inbound.next() => item,
                };
                let Some(Ok(req)) = maybe_req else { break };
                if svc.node.is_auth_enabled() {
                    if let Err(err) = svc.node.check_lease_write_permission(&token, req.id) {
                        let _ = tx.send(Err(Self::map_err(err))).await;
                        break;
                    }
                }
                if !svc.node.is_leader() || svc.node.is_draining() {
                    let mut forwarded_resp = None;
                    for attempt in 0..3usize {
                        let Some(cur_lid) = svc.node.leader_id() else {
                            break;
                        };
                        let need_new = fwd_stream
                            .as_ref()
                            .is_none_or(|(lid, _, _)| *lid != cur_lid);
                        if need_new {
                            fwd_stream = None;
                            if let Ok(ch) = svc.node.leader_channel().await {
                                let mut client = Self::forward_lease_client(ch);
                                let (f_tx, f_rx) = mpsc::channel(64);
                                if let Ok(resp) = client
                                    .lease_keep_alive(
                                        svc.forward_req(ReceiverStream::new(f_rx), &token),
                                    )
                                    .await
                                {
                                    fwd_stream = Some((cur_lid, f_tx, resp.into_inner()));
                                } else {
                                    svc.node.evict_peer_channel(cur_lid);
                                }
                            }
                        }
                        if let Some((lid, ref f_tx, ref mut f_rx)) = fwd_stream {
                            if f_tx.send(req).await.is_ok() {
                                if let Some(Ok(resp)) = f_rx.next().await {
                                    forwarded_resp = Some(resp);
                                    break;
                                }
                            }
                            svc.node.evict_peer_channel(lid);
                            fwd_stream = None;
                        }
                        if attempt + 1 < 3 {
                            tokio::time::sleep(Duration::from_millis(30)).await;
                        }
                    }
                    match forwarded_resp {
                        Some(resp) => {
                            if tx.send(Ok(resp)).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        None => {
                            let _ = tx
                                .send(Err(Status::unavailable("etcdserver: no leader")))
                                .await;
                            break;
                        }
                    }
                }

                // Drop any old follower forwarding stream if we became leader.
                fwd_stream = None;
                // Linearizable leader barrier: prevents a partitioned ex-leader from renewing a
                // lease that the real leader already expired!
                if let Err(err) = svc.node.linearizable_barrier().await {
                    let _ = tx.send(Err(Self::map_err(err))).await;
                    break;
                }
                let had_checkpoint = svc
                    .node
                    .mvcc
                    .lease_info(req.id)
                    .is_some_and(|l| l.remaining_ttl.is_some());
                let cur_rev = svc.node.mvcc.current_revision();
                let ttl = svc.node.lease_tracker.keep_alive(req.id).unwrap_or(0);
                // If an earlier checkpoint persisted a shorter `remaining_ttl`, refresh it
                // asynchronously so rapid leader failover sees the renewed TTL.
                if ttl > 0 && had_checkpoint {
                    let node_bg = Arc::clone(&svc.node);
                    let lid = req.id;
                    tokio::spawn(async move {
                        let _ = node_bg
                            .propose(StateMachineCommand::LeaseCheckpoint {
                                checkpoints: vec![(lid, ttl)],
                            })
                            .await;
                    });
                }
                let resp = etcdserverpb::LeaseKeepAliveResponse {
                    header: Some(svc.header(cur_rev)),
                    id: req.id,
                    ttl,
                };
                if tx.send(Ok(resp)).await.is_err() {
                    break;
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn lease_time_to_live(
        &self,
        request: Request<etcdserverpb::LeaseTimeToLiveRequest>,
    ) -> Result<Response<etcdserverpb::LeaseTimeToLiveResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        let checked_auth_rev = if self.node.is_auth_enabled() {
            if req.keys {
                self.node
                    .check_lease_read_permission(&token, req.id)
                    .map_err(Self::map_err)?
            } else {
                self.node
                    .check_authenticated(&token)
                    .map_err(Self::map_err)?;
                self.node.mvcc.auth_revision()
            }
        } else {
            0
        };
        if !self.node.is_leader() || self.node.is_draining() {
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_lease_client(ch);
            return client
                .lease_time_to_live(self.forward_req(req, &token))
                .await;
        }
        // Linearizable leader barrier: ensures TTL reflects committed cluster state.
        self.node
            .linearizable_barrier()
            .await
            .map_err(Self::map_err)?;
        let cur_rev = self.node.mvcc.current_revision();
        let resp = match self.node.mvcc.lease_info(req.id) {
            Some(info) => {
                let remaining = self
                    .node
                    .lease_tracker
                    .remaining_ttl(req.id)
                    .unwrap_or(info.granted_ttl);
                etcdserverpb::LeaseTimeToLiveResponse {
                    header: Some(self.header(cur_rev)),
                    id: info.id,
                    ttl: remaining,
                    granted_ttl: info.granted_ttl,
                    keys: if req.keys { info.keys } else { Vec::new() },
                }
            }
            None => etcdserverpb::LeaseTimeToLiveResponse {
                header: Some(self.header(cur_rev)),
                id: req.id,
                ttl: -1,
                granted_ttl: 0,
                keys: Vec::new(),
            },
        };
        if req.keys
            && self.node.is_auth_enabled()
            && self.node.mvcc.auth_revision() != checked_auth_rev
        {
            return Err(Status::unauthenticated(
                "etcdserver: revision of auth store is old",
            ));
        }
        Ok(Response::new(resp))
    }

    async fn lease_leases(
        &self,
        request: Request<etcdserverpb::LeaseLeasesRequest>,
    ) -> Result<Response<etcdserverpb::LeaseLeasesResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        let leases_full = self.node.mvcc.list_leases_with_keys();
        if self.node.is_auth_enabled() {
            self.node
                .check_lease_leases_permission(&token, &leases_full)
                .map_err(Self::map_err)?;
        }
        let cur_rev = self.node.mvcc.current_revision();
        let leases = leases_full
            .into_iter()
            .map(|l| etcdserverpb::LeaseStatus { id: l.id })
            .collect();
        Ok(Response::new(etcdserverpb::LeaseLeasesResponse {
            header: Some(self.header(cur_rev)),
            leases,
        }))
    }
}
