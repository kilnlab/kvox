use super::*;

#[tonic::async_trait]
impl Auth for GrpcService {
    async fn auth_enable(
        &self,
        request: Request<etcdserverpb::AuthEnableRequest>,
    ) -> Result<Response<etcdserverpb::AuthEnableResponse>, Status> {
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
            let mut client = Self::forward_auth_client(ch);
            let res = client.auth_enable(self.forward_req(req, &token)).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let mut signing_key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut signing_key);
        let cmd = StateMachineCommand::Auth(AuthCommand::Enable { signing_key });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        self.node.audit_event(
            "auth_enable",
            "ok",
            self.node.audit_actor(&token),
            None,
            None,
        );
        let rev = match res {
            CommandResult::Auth { revision, .. } => revision,
            _ => self.node.mvcc.current_revision(),
        };
        Ok(Response::new(etcdserverpb::AuthEnableResponse {
            header: Some(self.header(rev)),
        }))
    }

    async fn auth_disable(
        &self,
        request: Request<etcdserverpb::AuthDisableRequest>,
    ) -> Result<Response<etcdserverpb::AuthDisableResponse>, Status> {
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
            let mut client = Self::forward_auth_client(ch);
            let res = client.auth_disable(self.forward_req(req, &token)).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let cmd = StateMachineCommand::Auth(AuthCommand::Disable);
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        self.node.audit_event(
            "auth_disable",
            "ok",
            self.node.audit_actor(&token),
            None,
            None,
        );
        let rev = match res {
            CommandResult::Auth { revision, .. } => revision,
            _ => self.node.mvcc.current_revision(),
        };
        Ok(Response::new(etcdserverpb::AuthDisableResponse {
            header: Some(self.header(rev)),
        }))
    }

    async fn auth_status(
        &self,
        request: Request<etcdserverpb::AuthStatusRequest>,
    ) -> Result<Response<etcdserverpb::AuthStatusResponse>, Status> {
        self.reject_if_learner()?;
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        if !self.node.is_leader() {
            if let Ok(ch) = self.node.leader_channel().await {
                let mut client = Self::forward_auth_client(ch);
                if let Ok(resp) = client.auth_status(self.forward_req(req, &token)).await {
                    return Ok(resp);
                }
            }
        } else {
            self.node
                .linearizable_barrier()
                .await
                .map_err(Self::map_err)?;
        }
        let (enabled, auth_revision) = self.node.mvcc.auth_status();
        let rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::AuthStatusResponse {
            header: Some(self.header(rev)),
            enabled,
            auth_revision,
        }))
    }

    async fn authenticate(
        &self,
        request: Request<etcdserverpb::AuthenticateRequest>,
    ) -> Result<Response<etcdserverpb::AuthenticateResponse>, Status> {
        self.reject_if_learner()?;
        let req = request.into_inner();
        // Linearizable login: forward to leader (or execute quorum ReadIndex barrier on leader)
        // so Authenticate never accepts revoked/deleted credentials on a stale follower!
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client.authenticate(req).await;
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
        let auth_rev_before = self.node.mvcc.auth_revision();
        let login_user = req.name.clone();
        let prepared = match self.node.mvcc.auth_prepare_login(&req.name) {
            Ok(p) => p,
            Err(e) => {
                self.node.audit_event(
                    "auth_login",
                    "denied",
                    login_user,
                    None,
                    Some("authentication failed".into()),
                );
                return Err(Self::map_err(e.into()));
            }
        };
        let pw = req.password;
        let now_secs = KvoxNode::unix_now_secs();
        // Run 100k-round PBKDF2-HMAC-SHA256 OFF the global MVCC lock & OFF async workers!
        let token =
            match tokio::task::spawn_blocking(move || complete_login(prepared, &pw, now_secs))
                .await
                .map_err(|_| Status::internal("auth worker task canceled"))?
            {
                Ok(t) => t,
                Err(e) => {
                    self.node.audit_event(
                        "auth_login",
                        "denied",
                        login_user,
                        None,
                        Some("invalid credentials".into()),
                    );
                    return Err(Self::map_err(e.into()));
                }
            };
        if self.node.mvcc.auth_revision() != auth_rev_before {
            self.node.audit_event(
                "auth_login",
                "denied",
                login_user,
                None,
                Some("auth revision changed during login".into()),
            );
            return Err(Status::unauthenticated(
                "etcdserver: revision of auth store is old",
            ));
        }
        self.node
            .audit_event("auth_login", "ok", login_user, None, None);
        let rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::AuthenticateResponse {
            header: Some(self.header(rev)),
            token,
        }))
    }

    async fn user_add(
        &self,
        request: Request<etcdserverpb::AuthUserAddRequest>,
    ) -> Result<Response<etcdserverpb::AuthUserAddResponse>, Status> {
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
            let mut client = Self::forward_auth_client(ch);
            let res = client.user_add(self.forward_req(req, &token)).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let no_password = req.options.as_ref().is_some_and(|o| o.no_password);
        let hashed_password = if no_password {
            String::new()
        } else if !req.hashed_password.is_empty() {
            if !is_valid_hashed_password(&req.hashed_password) {
                return Err(Status::invalid_argument(
                    "etcdserver: invalid hashed_password format (expected pbkdf2-sha256)",
                ));
            }
            req.hashed_password
        } else {
            let pw = req.password;
            tokio::task::spawn_blocking(move || Self::hash_plaintext_password(&pw))
                .await
                .map_err(|_| Status::internal("password hashing task canceled"))?
        };
        let target_user = req.name.clone();
        let cmd = StateMachineCommand::Auth(AuthCommand::UserAdd {
            name: req.name,
            hashed_password,
            no_password,
        });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        self.node.audit_event(
            "user_add",
            "ok",
            self.node.audit_actor(&token),
            Some(target_user),
            None,
        );
        let rev = match res {
            CommandResult::Auth { revision, .. } => revision,
            _ => self.node.mvcc.current_revision(),
        };
        Ok(Response::new(etcdserverpb::AuthUserAddResponse {
            header: Some(self.header(rev)),
        }))
    }

    async fn user_get(
        &self,
        request: Request<etcdserverpb::AuthUserGetRequest>,
    ) -> Result<Response<etcdserverpb::AuthUserGetResponse>, Status> {
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client.user_get(self.forward_req(req, &token)).await;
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
        if self.node.is_auth_enabled() {
            let id = self.node.verify_auth(&token).map_err(Self::map_err)?;
            if !id.is_root && id.username != req.name {
                return Err(Status::permission_denied("etcdserver: permission denied"));
            }
        }
        let roles = self
            .node
            .mvcc
            .auth_user_get(&req.name)
            .map_err(|e| Self::map_err(e.into()))?;
        let rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::AuthUserGetResponse {
            header: Some(self.header(rev)),
            roles,
        }))
    }

    async fn user_list(
        &self,
        request: Request<etcdserverpb::AuthUserListRequest>,
    ) -> Result<Response<etcdserverpb::AuthUserListResponse>, Status> {
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client.user_list(self.forward_req(req, &token)).await;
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
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(&token)
                .map_err(Self::map_err)?;
        }
        let users = self.node.mvcc.auth_user_list();
        let rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::AuthUserListResponse {
            header: Some(self.header(rev)),
            users,
        }))
    }

    async fn user_delete(
        &self,
        request: Request<etcdserverpb::AuthUserDeleteRequest>,
    ) -> Result<Response<etcdserverpb::AuthUserDeleteResponse>, Status> {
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
            let mut client = Self::forward_auth_client(ch);
            let res = client.user_delete(self.forward_req(req, &token)).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let target_user = req.name.clone();
        let cmd = StateMachineCommand::Auth(AuthCommand::UserDelete { name: req.name });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        self.node.audit_event(
            "user_delete",
            "ok",
            self.node.audit_actor(&token),
            Some(target_user),
            None,
        );
        let rev = match res {
            CommandResult::Auth { revision, .. } => revision,
            _ => self.node.mvcc.current_revision(),
        };
        Ok(Response::new(etcdserverpb::AuthUserDeleteResponse {
            header: Some(self.header(rev)),
        }))
    }

    async fn user_change_password(
        &self,
        request: Request<etcdserverpb::AuthUserChangePasswordRequest>,
    ) -> Result<Response<etcdserverpb::AuthUserChangePasswordResponse>, Status> {
        let token = self.extract_creds(&request);
        // Match etcd v3.7: AuthUserChangePassword requires root (admin) role!
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(&token)
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client
                .user_change_password(self.forward_req(req, &token))
                .await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let hashed_password = if !req.hashed_password.is_empty() {
            if !is_valid_hashed_password(&req.hashed_password) {
                return Err(Status::invalid_argument(
                    "etcdserver: invalid hashed_password format (expected pbkdf2-sha256)",
                ));
            }
            req.hashed_password
        } else if req.password.is_empty() {
            String::new()
        } else {
            let pw = req.password;
            tokio::task::spawn_blocking(move || Self::hash_plaintext_password(&pw))
                .await
                .map_err(|_| Status::internal("password hashing task canceled"))?
        };
        let target_user = req.name.clone();
        let cmd = StateMachineCommand::Auth(AuthCommand::UserChangePassword {
            name: req.name,
            hashed_password,
        });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        self.node.audit_event(
            "user_change_password",
            "ok",
            self.node.audit_actor(&token),
            Some(target_user),
            None,
        );
        let rev = match res {
            CommandResult::Auth { revision, .. } => revision,
            _ => self.node.mvcc.current_revision(),
        };
        Ok(Response::new(
            etcdserverpb::AuthUserChangePasswordResponse {
                header: Some(self.header(rev)),
            },
        ))
    }

    async fn user_grant_role(
        &self,
        request: Request<etcdserverpb::AuthUserGrantRoleRequest>,
    ) -> Result<Response<etcdserverpb::AuthUserGrantRoleResponse>, Status> {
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
            let mut client = Self::forward_auth_client(ch);
            let res = client.user_grant_role(self.forward_req(req, &token)).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let target_desc = format!("user={} role={}", req.user, req.role);
        let cmd = StateMachineCommand::Auth(AuthCommand::UserGrantRole {
            user: req.user,
            role: req.role,
        });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        self.node.audit_event(
            "user_grant_role",
            "ok",
            self.node.audit_actor(&token),
            Some(target_desc),
            None,
        );
        let rev = match res {
            CommandResult::Auth { revision, .. } => revision,
            _ => self.node.mvcc.current_revision(),
        };
        Ok(Response::new(etcdserverpb::AuthUserGrantRoleResponse {
            header: Some(self.header(rev)),
        }))
    }

    async fn user_revoke_role(
        &self,
        request: Request<etcdserverpb::AuthUserRevokeRoleRequest>,
    ) -> Result<Response<etcdserverpb::AuthUserRevokeRoleResponse>, Status> {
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
            let mut client = Self::forward_auth_client(ch);
            let res = client.user_revoke_role(self.forward_req(req, &token)).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let target_desc = format!("user={} role={}", req.name, req.role);
        let cmd = StateMachineCommand::Auth(AuthCommand::UserRevokeRole {
            user: req.name,
            role: req.role,
        });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        self.node.audit_event(
            "user_revoke_role",
            "ok",
            self.node.audit_actor(&token),
            Some(target_desc),
            None,
        );
        let rev = match res {
            CommandResult::Auth { revision, .. } => revision,
            _ => self.node.mvcc.current_revision(),
        };
        Ok(Response::new(etcdserverpb::AuthUserRevokeRoleResponse {
            header: Some(self.header(rev)),
        }))
    }

    async fn role_add(
        &self,
        request: Request<etcdserverpb::AuthRoleAddRequest>,
    ) -> Result<Response<etcdserverpb::AuthRoleAddResponse>, Status> {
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
            let mut client = Self::forward_auth_client(ch);
            let res = client.role_add(self.forward_req(req, &token)).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let target_role = req.name.clone();
        let cmd = StateMachineCommand::Auth(AuthCommand::RoleAdd { name: req.name });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        self.node.audit_event(
            "role_add",
            "ok",
            self.node.audit_actor(&token),
            Some(target_role),
            None,
        );
        let rev = match res {
            CommandResult::Auth { revision, .. } => revision,
            _ => self.node.mvcc.current_revision(),
        };
        Ok(Response::new(etcdserverpb::AuthRoleAddResponse {
            header: Some(self.header(rev)),
        }))
    }

    async fn role_get(
        &self,
        request: Request<etcdserverpb::AuthRoleGetRequest>,
    ) -> Result<Response<etcdserverpb::AuthRoleGetResponse>, Status> {
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client.role_get(self.forward_req(req, &token)).await;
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
        if self.node.is_auth_enabled() {
            let id = self.node.verify_auth(&token).map_err(Self::map_err)?;
            if !id.is_root {
                let user_roles = self
                    .node
                    .mvcc
                    .auth_user_get(&id.username)
                    .unwrap_or_default();
                if !user_roles.iter().any(|r| r == &req.role) {
                    return Err(Status::permission_denied("etcdserver: permission denied"));
                }
            }
        }
        let perms = self
            .node
            .mvcc
            .auth_role_get(&req.role)
            .map_err(|e| Self::map_err(e.into()))?;
        let pb_perms = perms
            .into_iter()
            .map(|p| authpb::Permission {
                perm_type: p.perm_type as i32,
                key: p.key,
                range_end: p.range_end,
            })
            .collect();
        let rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::AuthRoleGetResponse {
            header: Some(self.header(rev)),
            perm: pb_perms,
        }))
    }

    async fn role_list(
        &self,
        request: Request<etcdserverpb::AuthRoleListRequest>,
    ) -> Result<Response<etcdserverpb::AuthRoleListResponse>, Status> {
        let token = self.extract_creds(&request);
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client.role_list(self.forward_req(req, &token)).await;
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
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(&token)
                .map_err(Self::map_err)?;
        }
        let roles = self.node.mvcc.auth_role_list();
        let rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::AuthRoleListResponse {
            header: Some(self.header(rev)),
            roles,
        }))
    }

    async fn role_delete(
        &self,
        request: Request<etcdserverpb::AuthRoleDeleteRequest>,
    ) -> Result<Response<etcdserverpb::AuthRoleDeleteResponse>, Status> {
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
            let mut client = Self::forward_auth_client(ch);
            let res = client.role_delete(self.forward_req(req, &token)).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let target_role = req.role.clone();
        let cmd = StateMachineCommand::Auth(AuthCommand::RoleDelete { name: req.role });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        self.node.audit_event(
            "role_delete",
            "ok",
            self.node.audit_actor(&token),
            Some(target_role),
            None,
        );
        let rev = match res {
            CommandResult::Auth { revision, .. } => revision,
            _ => self.node.mvcc.current_revision(),
        };
        Ok(Response::new(etcdserverpb::AuthRoleDeleteResponse {
            header: Some(self.header(rev)),
        }))
    }

    async fn role_grant_permission(
        &self,
        request: Request<etcdserverpb::AuthRoleGrantPermissionRequest>,
    ) -> Result<Response<etcdserverpb::AuthRoleGrantPermissionResponse>, Status> {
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
            let mut client = Self::forward_auth_client(ch);
            let res = client
                .role_grant_permission(self.forward_req(req, &token))
                .await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let Some(pb_perm) = req.perm else {
            return Err(Status::invalid_argument("etcdserver: permission not given"));
        };
        let perm_type =
            AuthPermType::from_i32(pb_perm.perm_type).map_err(|e| Self::map_err(e.into()))?;
        let target_role = req.name.clone();
        let cmd = StateMachineCommand::Auth(AuthCommand::RoleGrantPermission {
            role: req.name,
            perm: AuthPermission {
                perm_type,
                key: pb_perm.key,
                range_end: pb_perm.range_end,
            },
        });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        self.node.audit_event(
            "role_grant_permission",
            "ok",
            self.node.audit_actor(&token),
            Some(target_role),
            Some(format!("perm={perm_type:?}")),
        );
        let rev = match res {
            CommandResult::Auth { revision, .. } => revision,
            _ => self.node.mvcc.current_revision(),
        };
        Ok(Response::new(
            etcdserverpb::AuthRoleGrantPermissionResponse {
                header: Some(self.header(rev)),
            },
        ))
    }

    async fn role_revoke_permission(
        &self,
        request: Request<etcdserverpb::AuthRoleRevokePermissionRequest>,
    ) -> Result<Response<etcdserverpb::AuthRoleRevokePermissionResponse>, Status> {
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
            let mut client = Self::forward_auth_client(ch);
            let res = client
                .role_revoke_permission(self.forward_req(req, &token))
                .await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let target_role = req.role.clone();
        let cmd = StateMachineCommand::Auth(AuthCommand::RoleRevokePermission {
            role: req.role,
            key: req.key,
            range_end: req.range_end,
        });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        self.node.audit_event(
            "role_revoke_permission",
            "ok",
            self.node.audit_actor(&token),
            Some(target_role),
            None,
        );
        let rev = match res {
            CommandResult::Auth { revision, .. } => revision,
            _ => self.node.mvcc.current_revision(),
        };
        Ok(Response::new(
            etcdserverpb::AuthRoleRevokePermissionResponse {
                header: Some(self.header(rev)),
            },
        ))
    }
}
