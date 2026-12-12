use super::*;

#[tonic::async_trait]
impl Kv for GrpcService {
    type RangeStreamStream =
        Pin<Box<dyn Stream<Item = Result<etcdserverpb::RangeStreamResponse, Status>> + Send>>;

    async fn range(
        &self,
        request: Request<etcdserverpb::RangeRequest>,
    ) -> Result<Response<etcdserverpb::RangeResponse>, Status> {
        let token = self.extract_unary_creds(&request);
        let req = request.into_inner();
        if !req.serializable {
            self.reject_if_learner()?;
        }
        if self.node.is_auth_enabled() {
            self.node
                .check_kv_permission(&token, &req.key, &req.range_end, false)
                .map_err(Self::map_err)?;
        }
        let serializable = req.serializable;
        let keys_only = req.keys_only;

        // Zero-clone fast path for local single-key latest reads (LeaseRead or serializable).
        if req.range_end.is_empty()
            && req.revision == 0
            && !req.count_only
            && req.min_mod_revision <= 0
            && req.max_mod_revision <= 0
            && req.min_create_revision <= 0
            && req.max_create_revision <= 0
            && (serializable || (self.node.is_leader() && !self.node.is_draining()))
        {
            if let Some(res) = self.node.try_inline_fast_get(&req.key, serializable) {
                let (rev, kv) = res.map_err(Self::map_err)?;
                let mut kvs = Vec::with_capacity(usize::from(kv.is_some()));
                let count = i64::from(kv.is_some());
                if let Some(stored) = kv {
                    kvs.push(stored.to_proto(keys_only));
                }
                return Ok(Response::new(etcdserverpb::RangeResponse {
                    header: Some(self.header(rev)),
                    kvs,
                    more: false,
                    count,
                }));
            }
        }

        let cmd = RangeCmd::from_proto(req.clone());
        const MAX_HANDOFF_ATTEMPTS: usize = 30;
        for attempt in 0..MAX_HANDOFF_ATTEMPTS {
            if !serializable && (!self.node.is_leader() || self.node.is_draining()) {
                let Some((lid, ch)) = self.resolve_remote_leader_channel(attempt).await? else {
                    continue;
                };
                let mut client = Self::forward_kv_client(ch);
                match client.range(self.forward_req(req.clone(), &token)).await {
                    Ok(resp) => return Ok(resp),
                    Err(st) => {
                        self.node.evict_peer_channel(lid);
                        if Self::is_transient_forward_status(&st)
                            && attempt + 1 < MAX_HANDOFF_ATTEMPTS
                        {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            continue;
                        }
                        return Err(st);
                    }
                }
            }

            let t0 = Instant::now();
            match self.node.range(&cmd, serializable).await {
                Ok(out) => {
                    self.node
                        .metrics
                        .range_latency
                        .observe_ns(t0.elapsed().as_nanos() as u64);
                    return Ok(Response::new(self.convert_range(out, keys_only)));
                }
                Err(e)
                    if !serializable
                        && Self::is_read_retryable_err(&e)
                        && attempt + 1 < MAX_HANDOFF_ATTEMPTS =>
                {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(e) => return Err(Self::map_err(e)),
            }
        }
        Err(Status::unavailable("etcdserver: no leader"))
    }

    async fn range_stream(
        &self,
        request: Request<etcdserverpb::RangeRequest>,
    ) -> Result<Response<Self::RangeStreamStream>, Status> {
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        if !req.serializable {
            self.reject_if_learner()?;
        }
        if self.node.is_auth_enabled() {
            self.node
                .check_kv_permission(&token, &req.key, &req.range_end, false)
                .map_err(Self::map_err)?;
        }
        let serializable = req.serializable;
        let keys_only = req.keys_only;

        if !serializable && (!self.node.is_leader() || self.node.is_draining()) {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_kv_client(ch);
            let res = client.range_stream(self.forward_req(req, &token)).await;
            match res {
                Ok(resp) => {
                    let inner = resp.into_inner();
                    return Ok(Response::new(Box::pin(inner)));
                }
                Err(st) => {
                    if let Some(id) = lid {
                        self.node.evict_peer_channel(id);
                    }
                    return Err(st);
                }
            }
        }

        // Single-key, count_only, or custom non-ascending sort -> serve via one page.
        if req.range_end.is_empty() || req.count_only || req.sort_order != 0 || req.sort_target != 0
        {
            let cmd = RangeCmd::from_proto(req);
            let out = self
                .node
                .range_stream_page(&cmd, serializable)
                .await
                .map_err(Self::map_err)?;
            let resp = self.convert_range(out, keys_only);
            let item = etcdserverpb::RangeStreamResponse {
                range_response: Some(resp),
            };
            return Ok(Response::new(Box::pin(tokio_stream::once(Ok(item)))));
        }

        // Paginated streaming range at a single consistent snapshot revision so callers can
        // stream arbitrarily large datasets in bounded memory without tripping the non-streaming fuse.
        let svc = self.clone();
        let (tx, rx) = mpsc::channel::<Result<etcdserverpb::RangeStreamResponse, Status>>(4);
        tokio::spawn(async move {
            const PAGE_SIZE: i64 = 512;
            let user_limit = req.limit;
            let mut remaining = if user_limit > 0 { user_limit } else { i64::MAX };
            let mut cursor = req.key.clone();
            let range_end = req.range_end.clone();
            let mut pin_rev = req.revision;
            let mut first_page = true;
            let mut total_count = 0i64;

            loop {
                let page_limit = remaining.min(PAGE_SIZE);
                let mut page_req = req.clone();
                page_req.key = cursor.clone();
                page_req.range_end = range_end.clone();
                page_req.limit = page_limit;
                page_req.revision = pin_rev;
                let cmd = RangeCmd::from_proto(page_req);

                let out = match svc
                    .node
                    .range_stream_page(&cmd, serializable || !first_page)
                    .await
                {
                    Ok(o) => o,
                    Err(e) => {
                        let _ = tx.send(Err(Self::map_err(e))).await;
                        return;
                    }
                };
                if first_page {
                    if pin_rev <= 0 {
                        pin_rev = out.revision;
                    }
                    total_count = out.count;
                }
                first_page = false;

                let last_key = out.kvs.last().map(|kv| kv.key.clone());
                let fetched = out.kvs.len() as i64;
                let page_has_more = out.more && fetched > 0;
                remaining = remaining.saturating_sub(fetched);
                let done = !page_has_more || remaining == 0;

                // Strictly follow `rpc.proto` RangeStream contract:
                // - Intermediate chunks carry ONLY `kvs` (header=None, count=0, more=false).
                // - Final chunk carries `header` (at pinned rev), full range `count`, and
                //   `more = page_has_more` (true when user `limit` stopped with more keys left!).
                let kvs: Vec<kvox_proto::mvccpb::KeyValue> =
                    out.kvs.iter().map(|kv| kv.to_proto(keys_only)).collect();
                let resp = if done {
                    etcdserverpb::RangeResponse {
                        header: Some(svc.header(pin_rev)),
                        kvs,
                        more: page_has_more,
                        count: total_count,
                    }
                } else {
                    etcdserverpb::RangeResponse {
                        header: None,
                        kvs,
                        more: false,
                        count: 0,
                    }
                };
                if tx
                    .send(Ok(etcdserverpb::RangeStreamResponse {
                        range_response: Some(resp),
                    }))
                    .await
                    .is_err()
                {
                    return;
                }

                if done {
                    return;
                }
                let Some(lk) = last_key else {
                    return;
                };
                let mut next_key = Vec::with_capacity(lk.len() + 1);
                next_key.extend_from_slice(&lk);
                next_key.push(0);
                cursor = bytes::Bytes::from(next_key);
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn put(
        &self,
        request: Request<etcdserverpb::PutRequest>,
    ) -> Result<Response<etcdserverpb::PutResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_unary_creds(&request);
        let req = request.into_inner();
        if self.node.is_auth_enabled() {
            self.node
                .check_put_permission(&token, &req.key, req.prev_kv, req.lease)
                .map_err(Self::map_err)?;
        }

        const MAX_HANDOFF_ATTEMPTS: usize = 30;
        for attempt in 0..MAX_HANDOFF_ATTEMPTS {
            if !self.node.is_leader() || self.node.is_draining() {
                let Some((lid, ch)) = self.resolve_remote_leader_channel(attempt).await? else {
                    continue;
                };
                let mut client = Self::forward_kv_client(ch);
                match client.put(self.forward_req(req.clone(), &token)).await {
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

            let est_cost = 256 + req.key.len() + req.value.len();
            self.node
                .enforce_write_quota(est_cost)
                .await
                .map_err(Self::map_err)?;
            self.node
                .metrics
                .kv_put_total
                .fetch_add(1, Ordering::Relaxed);
            let t0 = Instant::now();
            let cmd = StateMachineCommand::Put(PutCmd::from_proto(req.clone()));
            match self.node.propose(cmd).await {
                Ok(CommandResult::Put(out)) => {
                    self.node
                        .metrics
                        .put_latency
                        .observe_ns(t0.elapsed().as_nanos() as u64);
                    return Ok(Response::new(self.convert_put(out)));
                }
                Ok(_) => return Err(Status::internal("unexpected command result for Put")),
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

    async fn delete_range(
        &self,
        request: Request<etcdserverpb::DeleteRangeRequest>,
    ) -> Result<Response<etcdserverpb::DeleteRangeResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_unary_creds(&request);
        let req = request.into_inner();
        if self.node.is_auth_enabled() {
            self.node
                .check_delete_permission(&token, &req.key, &req.range_end, req.prev_kv)
                .map_err(Self::map_err)?;
        }

        const MAX_HANDOFF_ATTEMPTS: usize = 30;
        for attempt in 0..MAX_HANDOFF_ATTEMPTS {
            if !self.node.is_leader() || self.node.is_draining() {
                let Some((lid, ch)) = self.resolve_remote_leader_channel(attempt).await? else {
                    continue;
                };
                let mut client = Self::forward_kv_client(ch);
                match client
                    .delete_range(self.forward_req(req.clone(), &token))
                    .await
                {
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
                .metrics
                .kv_delete_total
                .fetch_add(1, Ordering::Relaxed);
            let cmd = StateMachineCommand::DeleteRange(DeleteRangeCmd::from_proto(req.clone()));
            match self.node.propose(cmd).await {
                Ok(CommandResult::DeleteRange(out)) => {
                    return Ok(Response::new(self.convert_delete(out)));
                }
                Ok(_) => {
                    return Err(Status::internal(
                        "unexpected command result for DeleteRange",
                    ));
                }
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

    async fn txn(
        &self,
        request: Request<etcdserverpb::TxnRequest>,
    ) -> Result<Response<etcdserverpb::TxnResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_unary_creds(&request);
        let req = request.into_inner();
        let auth_enabled = self.node.is_auth_enabled();
        let txn_cmd = TxnCmd::try_from_proto(req.clone()).map_err(Status::invalid_argument)?;
        if auth_enabled {
            self.node
                .check_txn_permission(&token, &txn_cmd)
                .map_err(Self::map_err)?;
        }
        let is_readonly = txn_cmd.is_readonly();
        let est_cost = txn_cmd.estimated_write_bytes();

        const MAX_HANDOFF_ATTEMPTS: usize = 30;
        for attempt in 0..MAX_HANDOFF_ATTEMPTS {
            if !self.node.is_leader() || self.node.is_draining() {
                let Some((lid, ch)) = self.resolve_remote_leader_channel(attempt).await? else {
                    continue;
                };
                let mut client = Self::forward_kv_client(ch);
                match client.txn(self.forward_req(req.clone(), &token)).await {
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
                .metrics
                .kv_txn_total
                .fetch_add(1, Ordering::Relaxed);
            if is_readonly {
                let t0 = Instant::now();
                match self.node.eval_readonly_txn(&txn_cmd).await {
                    Ok(out) => {
                        self.node
                            .metrics
                            .txn_latency
                            .observe_ns(t0.elapsed().as_nanos() as u64);
                        return Ok(Response::new(self.convert_txn(out)));
                    }
                    Err(e)
                        if Self::is_read_retryable_err(&e)
                            && attempt + 1 < MAX_HANDOFF_ATTEMPTS =>
                    {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        continue;
                    }
                    Err(e) => return Err(Self::map_err(e)),
                }
            }
            if est_cost > 0 {
                self.node
                    .enforce_write_quota(est_cost)
                    .await
                    .map_err(Self::map_err)?;
            }
            let t0 = Instant::now();
            let cmd = StateMachineCommand::Txn(txn_cmd.clone());
            match self.node.propose(cmd).await {
                Ok(CommandResult::Txn(out)) => {
                    self.node
                        .metrics
                        .txn_latency
                        .observe_ns(t0.elapsed().as_nanos() as u64);
                    return Ok(Response::new(self.convert_txn(out)));
                }
                Ok(_) => return Err(Status::internal("unexpected command result for Txn")),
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

    async fn compact(
        &self,
        request: Request<etcdserverpb::CompactionRequest>,
    ) -> Result<Response<etcdserverpb::CompactionResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_unary_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(&token)
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        const MAX_HANDOFF_ATTEMPTS: usize = 30;
        for attempt in 0..MAX_HANDOFF_ATTEMPTS {
            if !self.node.is_leader() || self.node.is_draining() {
                let Some((lid, ch)) = self.resolve_remote_leader_channel(attempt).await? else {
                    continue;
                };
                let mut client = Self::forward_kv_client(ch);
                match client.compact(self.forward_req(req, &token)).await {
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
                .metrics
                .kv_compact_total
                .fetch_add(1, Ordering::Relaxed);
            let physical = req.physical;
            let cmd = StateMachineCommand::Compact {
                revision: req.revision,
            };
            match self.node.propose(cmd).await {
                Ok(CommandResult::Compact { revision }) => {
                    if physical {
                        let deadline = Instant::now() + Duration::from_secs(30);
                        while !self.node.mvcc.is_physically_compacted(req.revision)
                            && Instant::now() < deadline
                        {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        let _ = self.node.mvcc.gc_cold_segments();
                    }
                    return Ok(Response::new(etcdserverpb::CompactionResponse {
                        header: Some(self.header(revision)),
                    }));
                }
                Ok(_) => return Err(Status::internal("unexpected command result for Compact")),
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
}
