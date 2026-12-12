use super::*;

#[tonic::async_trait]
impl Curp for GrpcService {
    async fn propose(
        &self,
        request: Request<curppb::CurpProposeRequest>,
    ) -> Result<Response<curppb::CurpProposeResponse>, Status> {
        self.reject_if_learner()?;
        if !self.node.cfg.enable_curp {
            return Err(Status::unimplemented(
                "CURP 1-RTT fast path is disabled (start server with --enable-curp)",
            ));
        }
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        let pid = ProposeId {
            client_id: req.client_id,
            seq_num: req.seq_num,
        };
        let auth_enabled = self.node.is_auth_enabled();
        let cmd = match req.cmd {
            Some(curppb::curp_propose_request::Cmd::Put(p)) => {
                if p.key.is_empty() {
                    return Err(Self::map_err(NodeError::Mvcc(MvccError::EmptyKey)));
                }
                if auth_enabled {
                    self.node
                        .check_put_permission(&token, &p.key, p.prev_kv, p.lease)
                        .map_err(Self::map_err)?;
                }
                // Enforce NOSPACE / disk / memory write quota on BOTH Leader AND Witnesses!
                let est = 256 + p.key.len() + p.value.len();
                self.node
                    .enforce_write_quota(est)
                    .await
                    .map_err(Self::map_err)?;
                StateMachineCommand::Put(PutCmd::from_proto(p))
            }
            Some(curppb::curp_propose_request::Cmd::DeleteRange(d)) => {
                if d.key.is_empty() {
                    return Err(Self::map_err(NodeError::Mvcc(MvccError::EmptyKey)));
                }
                if auth_enabled {
                    self.node
                        .check_delete_permission(&token, &d.key, &d.range_end, d.prev_kv)
                        .map_err(Self::map_err)?;
                }
                StateMachineCommand::DeleteRange(DeleteRangeCmd::from_proto(d))
            }
            Some(curppb::curp_propose_request::Cmd::Txn(t)) => {
                let txn_cmd = TxnCmd::try_from_proto(t).map_err(Status::invalid_argument)?;
                if auth_enabled {
                    self.node
                        .check_txn_permission(&token, &txn_cmd)
                        .map_err(Self::map_err)?;
                }
                // Enforce NOSPACE / disk / memory write quota on BOTH Leader AND Witnesses!
                let est = txn_cmd.estimated_write_bytes();
                if est > 0 {
                    self.node
                        .enforce_write_quota(est)
                        .await
                        .map_err(Self::map_err)?;
                }
                StateMachineCommand::Txn(txn_cmd)
            }
            None => return Err(Status::invalid_argument("missing command in CurpPropose")),
        };

        let reply = self
            .node
            .curp_propose(pid, cmd)
            .await
            .map_err(Self::map_err)?;

        let result = if reply.is_leader && reply.fast_ok {
            match reply.spec_result {
                Some(CommandResult::Put(out)) => Some(curppb::curp_propose_response::Result::Put(
                    self.convert_put(out),
                )),
                Some(CommandResult::DeleteRange(out)) => Some(
                    curppb::curp_propose_response::Result::DeleteRange(self.convert_delete(out)),
                ),
                Some(CommandResult::Txn(out)) => Some(curppb::curp_propose_response::Result::Txn(
                    self.convert_txn(out),
                )),
                _ => None,
            }
        } else {
            None
        };

        Ok(Response::new(curppb::CurpProposeResponse {
            term: reply.term,
            node_id: reply.node_id,
            is_leader: reply.is_leader,
            leader_id: reply.leader_id,
            conflict: reply.conflict,
            fast_ok: reply.fast_ok,
            error: String::new(),
            result,
        }))
    }

    async fn wait_synced(
        &self,
        request: Request<curppb::CurpWaitSyncedRequest>,
    ) -> Result<Response<curppb::CurpWaitSyncedResponse>, Status> {
        self.reject_if_learner()?;
        if !self.node.cfg.enable_curp {
            return Err(Status::unimplemented(
                "CURP 1-RTT fast path is disabled (start server with --enable-curp)",
            ));
        }
        let token = self.extract_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_authenticated(&token)
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        let pid = ProposeId {
            client_id: req.client_id,
            seq_num: req.seq_num,
        };
        let (term, cmd_res) = self
            .node
            .curp_wait_synced(pid)
            .await
            .map_err(Self::map_err)?;

        let result = match cmd_res {
            CommandResult::Put(out) => Some(curppb::curp_wait_synced_response::Result::Put(
                self.convert_put(out),
            )),
            CommandResult::DeleteRange(out) => Some(
                curppb::curp_wait_synced_response::Result::DeleteRange(self.convert_delete(out)),
            ),
            CommandResult::Txn(out) => Some(curppb::curp_wait_synced_response::Result::Txn(
                self.convert_txn(out),
            )),
            _ => None,
        };

        Ok(Response::new(curppb::CurpWaitSyncedResponse {
            term,
            committed: true,
            error: String::new(),
            result,
        }))
    }

    async fn fetch_cluster(
        &self,
        request: Request<curppb::FetchClusterRequest>,
    ) -> Result<Response<curppb::FetchClusterResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_authenticated(&token)
                .map_err(Self::map_err)?;
        }
        let members = self
            .node
            .cluster_members()
            .into_iter()
            .filter(|m| !m.is_learner)
            .map(|m| curppb::ClusterMember {
                id: m.id,
                name: m.name,
                client_addr: m.client_urls.first().cloned().unwrap_or_default(),
            })
            .collect();
        Ok(Response::new(curppb::FetchClusterResponse {
            cluster_id: self.node.cfg.cluster_id,
            leader_id: self.node.leader_id().unwrap_or(0),
            term: self.node.current_term(),
            members,
        }))
    }
}
