use super::*;

#[tonic::async_trait]
impl Cluster for GrpcService {
    async fn member_add(
        &self,
        request: Request<etcdserverpb::MemberAddRequest>,
    ) -> Result<Response<etcdserverpb::MemberAddResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(&token)
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_cluster_client(ch);
            let res = client.member_add(self.forward_req(req, &token)).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let (added, members) = self
            .node
            .member_add(req.peer_ur_ls, req.is_learner)
            .await
            .map_err(Self::map_err)?;
        self.node.audit_event(
            "member_add",
            "ok",
            self.node.audit_actor(&token),
            Some(format!("{:x}", added.id)),
            Some(format!("is_learner={}", added.is_learner)),
        );
        let cur_rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::MemberAddResponse {
            header: Some(self.header(cur_rev)),
            member: Some(Self::member_to_proto(added)),
            members: members.into_iter().map(Self::member_to_proto).collect(),
        }))
    }

    async fn member_remove(
        &self,
        request: Request<etcdserverpb::MemberRemoveRequest>,
    ) -> Result<Response<etcdserverpb::MemberRemoveResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(&token)
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        // Safe single-step `RemoveNode(leader)` handoff: transfer leadership to the healthiest
        // voting follower BEFORE proposing `RemoveNode(self)` so 2→1 and 4→3 clusters never stall!
        if self.node.is_leader()
            && req.id == self.node.cfg.node_id
            && self.node.shared.voter_count.load(Ordering::Acquire) >= 2
        {
            self.node
                .transfer_leader_for_remove(req.id)
                .await
                .map_err(Self::map_err)?;
            for attempt in 0..30usize {
                if let Some((lid, ch)) = self.resolve_remote_leader_channel(attempt).await? {
                    if lid != self.node.cfg.node_id {
                        let mut client = Self::forward_cluster_client(ch);
                        match client.member_remove(self.forward_req(req, &token)).await {
                            Ok(resp) => return Ok(resp),
                            Err(st) => {
                                self.node.evict_peer_channel(lid);
                                if Self::is_transient_forward_status(&st) && attempt + 1 < 30 {
                                    tokio::time::sleep(Duration::from_millis(30)).await;
                                    continue;
                                }
                                return Err(st);
                            }
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            return Err(Status::unavailable("etcdserver: no leader"));
        }
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_cluster_client(ch);
            let res = client.member_remove(self.forward_req(req, &token)).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let members = self
            .node
            .member_remove(req.id)
            .await
            .map_err(Self::map_err)?;
        self.node.audit_event(
            "member_remove",
            "ok",
            self.node.audit_actor(&token),
            Some(format!("{:x}", req.id)),
            None,
        );
        let cur_rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::MemberRemoveResponse {
            header: Some(self.header(cur_rev)),
            members: members.into_iter().map(Self::member_to_proto).collect(),
        }))
    }

    async fn member_update(
        &self,
        request: Request<etcdserverpb::MemberUpdateRequest>,
    ) -> Result<Response<etcdserverpb::MemberUpdateResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(&token)
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_cluster_client(ch);
            let res = client.member_update(self.forward_req(req, &token)).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let members = self
            .node
            .member_update(req.id, req.peer_ur_ls)
            .await
            .map_err(Self::map_err)?;
        self.node.audit_event(
            "member_update",
            "ok",
            self.node.audit_actor(&token),
            Some(format!("{:x}", req.id)),
            None,
        );
        let cur_rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::MemberUpdateResponse {
            header: Some(self.header(cur_rev)),
            members: members.into_iter().map(Self::member_to_proto).collect(),
        }))
    }

    async fn member_list(
        &self,
        request: Request<etcdserverpb::MemberListRequest>,
    ) -> Result<Response<etcdserverpb::MemberListResponse>, Status> {
        self.reject_if_learner()?;
        let req = request.into_inner();
        if req.linearizable {
            if !self.node.is_leader() {
                let lid = self.node.leader_id();
                let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
                let mut client = Self::forward_cluster_client(ch);
                let res = client.member_list(req).await;
                if res.is_err() {
                    if let Some(id) = lid {
                        self.node.evict_peer_channel(id);
                    }
                }
                return res;
            }
            self.node
                .linearizable_barrier()
                .await
                .map_err(Self::map_err)?;
        }
        let cur_rev = self.node.mvcc.current_revision();
        let members = self
            .node
            .cluster_members()
            .into_iter()
            .map(Self::member_to_proto)
            .collect();
        Ok(Response::new(etcdserverpb::MemberListResponse {
            header: Some(self.header(cur_rev)),
            members,
        }))
    }

    async fn member_promote(
        &self,
        request: Request<etcdserverpb::MemberPromoteRequest>,
    ) -> Result<Response<etcdserverpb::MemberPromoteResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(&token)
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_cluster_client(ch);
            let res = client.member_promote(self.forward_req(req, &token)).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let members = self
            .node
            .member_promote(req.id)
            .await
            .map_err(Self::map_err)?;
        self.node.audit_event(
            "member_promote",
            "ok",
            self.node.audit_actor(&token),
            Some(format!("{:x}", req.id)),
            None,
        );
        let cur_rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::MemberPromoteResponse {
            header: Some(self.header(cur_rev)),
            members: members.into_iter().map(Self::member_to_proto).collect(),
        }))
    }
}
