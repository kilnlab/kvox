use super::*;

#[tonic::async_trait]
impl Maintenance for GrpcService {
    type SnapshotStream =
        Pin<Box<dyn Stream<Item = Result<etcdserverpb::SnapshotResponse, Status>> + Send>>;

    async fn alarm(
        &self,
        request: Request<etcdserverpb::AlarmRequest>,
    ) -> Result<Response<etcdserverpb::AlarmResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        let action = AlarmAction::from_i32(req.action);
        let alarm = AlarmType::from_i32(req.alarm);
        if self.node.is_auth_enabled() {
            if action == AlarmAction::Get {
                self.node
                    .check_authenticated(&token)
                    .map_err(Self::map_err)?;
            } else {
                self.node
                    .check_root_permission(&token)
                    .map_err(Self::map_err)?;
            }
        }

        if action == AlarmAction::Get {
            let cur_rev = self.node.mvcc.current_revision();
            let alarms = self
                .node
                .mvcc
                .alarms()
                .into_iter()
                .filter(|a| {
                    (req.member_id == 0 || a.member_id == req.member_id)
                        && (alarm == AlarmType::None || a.alarm == alarm)
                })
                .map(|a| etcdserverpb::AlarmMember {
                    member_id: a.member_id,
                    alarm: a.alarm as i32,
                })
                .collect();
            return Ok(Response::new(etcdserverpb::AlarmResponse {
                header: Some(self.header(cur_rev)),
                alarms,
            }));
        }

        if !self.node.is_leader() {
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_maint_client(ch);
            return client.alarm(self.forward_req(req, &token)).await;
        }

        let member_id = if req.member_id == 0 && action == AlarmAction::Activate {
            self.node.cfg.node_id
        } else {
            req.member_id
        };
        let cmd = StateMachineCommand::Alarm {
            action,
            member_id,
            alarm,
        };
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        match res {
            CommandResult::Alarm { revision, alarms } => {
                let pb_alarms = alarms
                    .into_iter()
                    .map(|a| etcdserverpb::AlarmMember {
                        member_id: a.member_id,
                        alarm: a.alarm as i32,
                    })
                    .collect();
                Ok(Response::new(etcdserverpb::AlarmResponse {
                    header: Some(self.header(revision)),
                    alarms: pb_alarms,
                }))
            }
            _ => Err(Status::internal("unexpected command result for Alarm")),
        }
    }

    async fn status(
        &self,
        request: Request<etcdserverpb::StatusRequest>,
    ) -> Result<Response<etcdserverpb::StatusResponse>, Status> {
        let token = self.extract_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_authenticated(&token)
                .map_err(Self::map_err)?;
        }
        let cur_rev = self.node.mvcc.current_revision();
        let db_size = self.node.mvcc.approx_db_size().max(4096);
        let db_size_in_use = self.node.mvcc.db_size_in_use().max(4096);
        let leader = self.node.leader_id().unwrap_or(0);
        let mut errors = Vec::new();
        if leader == 0 {
            errors.push("etcdserver: no leader".to_string());
        }
        for a in self.node.mvcc.alarms() {
            let name = match a.alarm {
                AlarmType::NoSpace => "NOSPACE",
                AlarmType::Corrupt => "CORRUPT",
                AlarmType::None => "NONE",
            };
            errors.push(format!("memberID:{} alarm:{} ", a.member_id, name));
        }
        Ok(Response::new(etcdserverpb::StatusResponse {
            header: Some(self.header(cur_rev)),
            version: ETCD_COMPAT_VERSION.into(),
            db_size,
            leader,
            raft_index: self.node.commit_index(),
            raft_term: self.node.current_term(),
            raft_applied_index: self.node.applied_index(),
            errors,
            db_size_in_use,
            is_learner: self.node.is_learner(),
            storage_version: "3.7.0".into(),
            db_size_quota: self.node.cfg.effective_quota_bytes().unwrap_or(0),
            downgrade_info: None,
        }))
    }

    async fn defragment(
        &self,
        request: Request<etcdserverpb::DefragmentRequest>,
    ) -> Result<Response<etcdserverpb::DefragmentResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(&token)
                .map_err(Self::map_err)?;
        }
        let _ = self.node.defragment().await.map_err(Self::map_err)?;
        self.node.audit_event(
            "defragment",
            "ok",
            self.node.audit_actor(&token),
            Some(format!("{:x}", self.node.cfg.node_id)),
            None,
        );
        let cur_rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::DefragmentResponse {
            header: Some(self.header(cur_rev)),
        }))
    }

    async fn hash(
        &self,
        request: Request<etcdserverpb::HashRequest>,
    ) -> Result<Response<etcdserverpb::HashResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(&token)
                .map_err(Self::map_err)?;
        }
        let (h, rev) = self.node.mvcc.hash().map_err(|e| Self::map_err(e.into()))?;
        Ok(Response::new(etcdserverpb::HashResponse {
            header: Some(self.header(rev)),
            hash: h,
        }))
    }

    async fn hash_kv(
        &self,
        request: Request<etcdserverpb::HashKvRequest>,
    ) -> Result<Response<etcdserverpb::HashKvResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(&token)
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        let (h, rev, comp) = self
            .node
            .mvcc
            .hash_kv(req.revision)
            .map_err(|e| Self::map_err(e.into()))?;
        Ok(Response::new(etcdserverpb::HashKvResponse {
            header: Some(self.header(rev)),
            hash: h,
            compact_revision: comp,
            hash_revision: if req.revision <= 0 { rev } else { req.revision },
        }))
    }

    async fn snapshot(
        &self,
        request: Request<etcdserverpb::SnapshotRequest>,
    ) -> Result<Response<Self::SnapshotStream>, Status> {
        let token = self.extract_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(&token)
                .map_err(Self::map_err)?;
        }
        let node = Arc::clone(&self.node);
        self.node.audit_event(
            "snapshot",
            "ok",
            self.node.audit_actor(&token),
            Some(format!("{:x}", self.node.cfg.node_id)),
            None,
        );
        let (tx, rx) = mpsc::channel::<Result<etcdserverpb::SnapshotResponse, Status>>(4);
        tokio::task::spawn_blocking(move || {
            crate::snapshot_io::stream_offline_snapshot(node, tx);
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn move_leader(
        &self,
        request: Request<etcdserverpb::MoveLeaderRequest>,
    ) -> Result<Response<etcdserverpb::MoveLeaderResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(&token)
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            return Err(Status::failed_precondition("etcdserver: not leader"));
        }
        self.node
            .move_leader(req.target_id)
            .await
            .map_err(Self::map_err)?;
        self.node.audit_event(
            "move_leader",
            "ok",
            self.node.audit_actor(&token),
            Some(format!("{:x}", req.target_id)),
            None,
        );
        let cur_rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::MoveLeaderResponse {
            header: Some(self.header(cur_rev)),
        }))
    }

    async fn downgrade(
        &self,
        _request: Request<etcdserverpb::DowngradeRequest>,
    ) -> Result<Response<etcdserverpb::DowngradeResponse>, Status> {
        Err(Status::unimplemented("downgrade not supported"))
    }
}
