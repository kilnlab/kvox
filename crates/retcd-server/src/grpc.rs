use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use futures::Stream;
use rand::RngCore;
use retcd_consensus::{ConsensusError, MemberInfo, ProposeId};
use retcd_mvcc::{
    hash_password_with_salt, AlarmAction, AlarmType, AuthCommand, AuthPermType, AuthPermission,
    CommandResult, DeleteRangeCmd, DeleteRangeOutput, KeyRange, MvccError, PutCmd, PutOutput,
    RangeCmd, RangeOutput, StateMachineCommand, TxnCmd, TxnOpResult, TxnOutput,
};
use retcd_proto::authpb;
use retcd_proto::curppb;
use retcd_proto::curppb::curp_server::Curp;
use retcd_proto::etcdserverpb;
use retcd_proto::etcdserverpb::auth_client::AuthClient;
use retcd_proto::etcdserverpb::auth_server::Auth;
use retcd_proto::etcdserverpb::cluster_client::ClusterClient;
use retcd_proto::etcdserverpb::cluster_server::Cluster;
use retcd_proto::etcdserverpb::kv_client::KvClient;
use retcd_proto::etcdserverpb::kv_server::Kv;
use retcd_proto::etcdserverpb::lease_client::LeaseClient;
use retcd_proto::etcdserverpb::lease_server::Lease;
use retcd_proto::etcdserverpb::maintenance_client::MaintenanceClient;
use retcd_proto::etcdserverpb::maintenance_server::Maintenance;
use retcd_proto::etcdserverpb::watch_server::Watch;
use rustc_hash::FxHashMap;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::metadata::MetadataValue;
use tonic::{Request, Response, Status, Streaming};

use crate::node::{NodeError, RetcdNode};
use crate::watch::{Watcher, FILTER_NO_DELETE, FILTER_NO_PUT};

const MAX_GRPC_MSG_BYTES: usize = 64 * 1024 * 1024;
pub const ETCD_COMPAT_VERSION: &str = "3.7.4";

/// Maps internal [`NodeError`] to exact `go.etcd.io/etcd/api/v3/v3rpc/rpctypes` gRPC status
/// codes and canonical error strings required by Kubernetes `kube-apiserver` and `clientv3`.
pub fn map_node_err(err: NodeError) -> Status {
    match err {
        NodeError::Mvcc(MvccError::EmptyKey) => {
            Status::invalid_argument("etcdserver: key is not provided")
        }
        NodeError::Mvcc(MvccError::Compacted(_)) => {
            Status::out_of_range("etcdserver: mvcc: required revision has been compacted")
        }
        NodeError::Mvcc(MvccError::FutureRev(_)) => {
            Status::out_of_range("etcdserver: mvcc: required revision is a future revision")
        }
        NodeError::Mvcc(MvccError::KeyNotFound) => {
            Status::invalid_argument("etcdserver: key not found")
        }
        NodeError::Mvcc(MvccError::ValueProvided) => {
            Status::invalid_argument("etcdserver: value is provided")
        }
        NodeError::Mvcc(MvccError::LeaseProvided) => {
            Status::invalid_argument("etcdserver: lease is provided")
        }
        NodeError::Mvcc(MvccError::InvalidSortOption) => {
            Status::invalid_argument("etcdserver: invalid sort option")
        }
        NodeError::Mvcc(MvccError::TooManyOps) => {
            Status::invalid_argument("etcdserver: too many operations in txn request")
        }
        NodeError::Mvcc(MvccError::NoSpace) => {
            Status::resource_exhausted("etcdserver: mvcc: database space exceeded")
        }
        NodeError::Mvcc(MvccError::LeaseNotFound(_)) => {
            Status::not_found("etcdserver: requested lease not found")
        }
        NodeError::Mvcc(MvccError::LeaseAlreadyExists(_)) => {
            Status::failed_precondition("etcdserver: lease already exists")
        }
        NodeError::Mvcc(MvccError::LeaseTtlTooLarge) => {
            Status::out_of_range("etcdserver: too large lease TTL")
        }
        NodeError::Mvcc(MvccError::DuplicateKeyInTxn) => {
            Status::invalid_argument("etcdserver: duplicate key given in txn request")
        }
        NodeError::Mvcc(MvccError::RootUserNotExist) => {
            Status::failed_precondition("etcdserver: root user does not exist")
        }
        NodeError::Mvcc(MvccError::RootRoleNotExist) => {
            Status::failed_precondition("etcdserver: root user does not have root role")
        }
        NodeError::Mvcc(MvccError::UserAlreadyExist) => {
            Status::failed_precondition("etcdserver: user name already exists")
        }
        NodeError::Mvcc(MvccError::UserEmpty) => {
            Status::invalid_argument("etcdserver: user name is empty")
        }
        NodeError::Mvcc(MvccError::UserNotFound) => {
            Status::failed_precondition("etcdserver: user name not found")
        }
        NodeError::Mvcc(MvccError::RoleAlreadyExist) => {
            Status::failed_precondition("etcdserver: role name already exists")
        }
        NodeError::Mvcc(MvccError::RoleNotFound) => {
            Status::failed_precondition("etcdserver: role name not found")
        }
        NodeError::Mvcc(MvccError::RoleEmpty) => {
            Status::invalid_argument("etcdserver: role name is empty")
        }
        NodeError::Mvcc(MvccError::RoleNotGranted) => {
            Status::failed_precondition("etcdserver: role is not granted to the user")
        }
        NodeError::Mvcc(MvccError::PermissionNotGranted) => {
            Status::failed_precondition("etcdserver: permission is not granted to the role")
        }
        NodeError::Mvcc(MvccError::InvalidAuthMgmt) => {
            Status::invalid_argument("etcdserver: invalid auth management")
        }
        NodeError::Mvcc(MvccError::AuthFailed) => Status::invalid_argument(
            "etcdserver: authentication failed, invalid user ID or password",
        ),
        NodeError::Mvcc(MvccError::PermissionDenied) => {
            Status::permission_denied("etcdserver: permission denied")
        }
        NodeError::Mvcc(MvccError::AuthNotEnabled) => {
            Status::failed_precondition("etcdserver: authentication is not enabled")
        }
        NodeError::Mvcc(MvccError::InvalidAuthToken) => {
            Status::unauthenticated("etcdserver: invalid auth token")
        }
        NodeError::NoLeader => Status::unavailable("etcdserver: no leader"),
        NodeError::InvalidArgument(msg) => Status::invalid_argument(msg),
        NodeError::Consensus(ConsensusError::MemberAlreadyExists(_)) => {
            Status::failed_precondition("etcdserver: member ID already exist")
        }
        NodeError::Consensus(ConsensusError::PeerUrlAlreadyExists(_)) => {
            Status::failed_precondition("etcdserver: Peer URLs already exists")
        }
        NodeError::Consensus(ConsensusError::MemberNotFound(_)) => {
            Status::not_found("etcdserver: member not found")
        }
        NodeError::Consensus(ConsensusError::MemberNotLearner(_)) => {
            Status::failed_precondition("etcdserver: can only promote a learner member")
        }
        NodeError::Consensus(ConsensusError::LearnerNotReady { .. }) => {
            Status::failed_precondition(
                "etcdserver: can only promote a learner member which is in sync with leader",
            )
        }
        NodeError::Consensus(ConsensusError::TooManyLearners) => {
            Status::failed_precondition("etcdserver: too many learner members in cluster")
        }
        NodeError::Consensus(ConsensusError::CannotRemoveLastVoter) => Status::failed_precondition(
            "etcdserver: re-configuration failed due to not enough started members",
        ),
        NodeError::Consensus(ConsensusError::ConfChangeInProgress) => {
            Status::unavailable("etcdserver: unhealthy cluster")
        }
        NodeError::Consensus(ConsensusError::BadLeaderTransferee(_)) => {
            Status::failed_precondition("etcdserver: bad leader transferee")
        }
        NodeError::Consensus(ConsensusError::NotSupportedForLearner) => {
            Status::failed_precondition("etcdserver: rpc not supported for learner")
        }
        NodeError::Consensus(_) | NodeError::Canceled => {
            Status::unavailable("etcdserver: leader changed")
        }
        other => Status::internal(other.to_string()),
    }
}

#[derive(Clone)]
pub struct GrpcService {
    node: Arc<RetcdNode>,
}

impl GrpcService {
    pub fn new(node: Arc<RetcdNode>) -> Self {
        Self { node }
    }

    #[inline]
    fn header(&self, revision: i64) -> etcdserverpb::ResponseHeader {
        etcdserverpb::ResponseHeader {
            cluster_id: self.node.cfg.cluster_id,
            member_id: self.node.cfg.node_id,
            revision,
            raft_term: self.node.current_term(),
        }
    }

    fn map_err(err: NodeError) -> Status {
        map_node_err(err)
    }

    #[inline]
    fn extract_token<T>(&self, req: &Request<T>) -> Option<String> {
        if !self.node.is_auth_enabled() {
            return None;
        }
        req.metadata()
            .get("token")
            .or_else(|| req.metadata().get("authorization"))
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
    }

    #[inline]
    fn forward_req<T>(msg: T, token: Option<&str>) -> Request<T> {
        let mut r = Request::new(msg);
        if let Some(tok) = token {
            if let Ok(val) = MetadataValue::try_from(tok) {
                r.metadata_mut().insert("token", val);
            }
        }
        r
    }

    fn forward_auth_client(ch: tonic::transport::Channel) -> AuthClient<tonic::transport::Channel> {
        AuthClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MSG_BYTES)
            .max_encoding_message_size(MAX_GRPC_MSG_BYTES)
    }

    fn hash_plaintext_password(password: &str) -> String {
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        hash_password_with_salt(password, salt)
    }

    fn forward_kv_client(ch: tonic::transport::Channel) -> KvClient<tonic::transport::Channel> {
        KvClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MSG_BYTES)
            .max_encoding_message_size(MAX_GRPC_MSG_BYTES)
    }

    fn forward_lease_client(
        ch: tonic::transport::Channel,
    ) -> LeaseClient<tonic::transport::Channel> {
        LeaseClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MSG_BYTES)
            .max_encoding_message_size(MAX_GRPC_MSG_BYTES)
    }

    fn forward_maint_client(
        ch: tonic::transport::Channel,
    ) -> MaintenanceClient<tonic::transport::Channel> {
        MaintenanceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MSG_BYTES)
            .max_encoding_message_size(MAX_GRPC_MSG_BYTES)
    }

    fn forward_cluster_client(
        ch: tonic::transport::Channel,
    ) -> ClusterClient<tonic::transport::Channel> {
        ClusterClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MSG_BYTES)
            .max_encoding_message_size(MAX_GRPC_MSG_BYTES)
    }

    fn member_to_proto(m: MemberInfo) -> etcdserverpb::Member {
        etcdserverpb::Member {
            id: m.id,
            name: m.name,
            peer_ur_ls: m.peer_urls,
            client_ur_ls: m.client_urls,
            is_learner: m.is_learner,
        }
    }

    fn convert_range(&self, out: RangeOutput, keys_only: bool) -> etcdserverpb::RangeResponse {
        let kvs = out.kvs.iter().map(|kv| kv.to_proto(keys_only)).collect();
        etcdserverpb::RangeResponse {
            header: Some(self.header(out.revision)),
            kvs,
            more: out.more,
            count: out.count,
        }
    }

    fn convert_put(&self, out: PutOutput) -> etcdserverpb::PutResponse {
        etcdserverpb::PutResponse {
            header: Some(self.header(out.revision)),
            prev_kv: out.prev_kv.map(|kv| kv.to_proto(false)),
        }
    }

    fn convert_delete(&self, out: DeleteRangeOutput) -> etcdserverpb::DeleteRangeResponse {
        etcdserverpb::DeleteRangeResponse {
            header: Some(self.header(out.revision)),
            deleted: out.deleted,
            prev_kvs: out.prev_kvs.iter().map(|kv| kv.to_proto(false)).collect(),
        }
    }

    fn convert_txn(&self, out: TxnOutput) -> etcdserverpb::TxnResponse {
        let header = self.header(out.revision);
        let responses = out
            .responses
            .into_iter()
            .map(|r| {
                let inner = match r {
                    TxnOpResult::Range(ro) => etcdserverpb::response_op::Response::ResponseRange(
                        self.convert_range(ro, false),
                    ),
                    TxnOpResult::Put(po) => {
                        etcdserverpb::response_op::Response::ResponsePut(self.convert_put(po))
                    }
                    TxnOpResult::DeleteRange(do_) => {
                        etcdserverpb::response_op::Response::ResponseDeleteRange(
                            self.convert_delete(do_),
                        )
                    }
                    TxnOpResult::Txn(to) => {
                        etcdserverpb::response_op::Response::ResponseTxn(self.convert_txn(to))
                    }
                };
                etcdserverpb::ResponseOp {
                    response: Some(inner),
                }
            })
            .collect();
        etcdserverpb::TxnResponse {
            header: Some(header),
            succeeded: out.succeeded,
            responses,
        }
    }
}

#[tonic::async_trait]
impl Kv for GrpcService {
    type RangeStreamStream =
        Pin<Box<dyn Stream<Item = Result<etcdserverpb::RangeStreamResponse, Status>> + Send>>;

    async fn range(
        &self,
        request: Request<etcdserverpb::RangeRequest>,
    ) -> Result<Response<etcdserverpb::RangeResponse>, Status> {
        let token = self.extract_token(&request);
        let req = request.into_inner();
        if self.node.is_auth_enabled() {
            self.node
                .check_kv_permission(token.as_deref(), &req.key, &req.range_end, false)
                .map_err(Self::map_err)?;
        }
        let serializable = req.serializable;
        let keys_only = req.keys_only;

        if !serializable && !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_kv_client(ch);
            let res = client.range(Self::forward_req(req, token.as_deref())).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }

        let cmd = RangeCmd::from_proto(req);
        let out = self
            .node
            .range(&cmd, serializable)
            .await
            .map_err(Self::map_err)?;
        Ok(Response::new(self.convert_range(out, keys_only)))
    }

    async fn range_stream(
        &self,
        request: Request<etcdserverpb::RangeRequest>,
    ) -> Result<Response<Self::RangeStreamStream>, Status> {
        let resp = self.range(request).await?.into_inner();
        let item = etcdserverpb::RangeStreamResponse {
            range_response: Some(resp),
        };
        let stream = tokio_stream::once(Ok(item));
        Ok(Response::new(Box::pin(stream)))
    }

    async fn put(
        &self,
        request: Request<etcdserverpb::PutRequest>,
    ) -> Result<Response<etcdserverpb::PutResponse>, Status> {
        let token = self.extract_token(&request);
        let req = request.into_inner();
        if self.node.is_auth_enabled() {
            self.node
                .check_kv_permission(token.as_deref(), &req.key, &[], true)
                .map_err(Self::map_err)?;
        }
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_kv_client(ch);
            let res = client.put(Self::forward_req(req, token.as_deref())).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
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
        let cmd = StateMachineCommand::Put(PutCmd::from_proto(req));
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        match res {
            CommandResult::Put(out) => Ok(Response::new(self.convert_put(out))),
            _ => Err(Status::internal("unexpected command result for Put")),
        }
    }

    async fn delete_range(
        &self,
        request: Request<etcdserverpb::DeleteRangeRequest>,
    ) -> Result<Response<etcdserverpb::DeleteRangeResponse>, Status> {
        let token = self.extract_token(&request);
        let req = request.into_inner();
        if self.node.is_auth_enabled() {
            self.node
                .check_kv_permission(token.as_deref(), &req.key, &req.range_end, true)
                .map_err(Self::map_err)?;
        }
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_kv_client(ch);
            let res = client
                .delete_range(Self::forward_req(req, token.as_deref()))
                .await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        self.node
            .metrics
            .kv_delete_total
            .fetch_add(1, Ordering::Relaxed);
        let cmd = StateMachineCommand::DeleteRange(DeleteRangeCmd::from_proto(req));
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        match res {
            CommandResult::DeleteRange(out) => Ok(Response::new(self.convert_delete(out))),
            _ => Err(Status::internal(
                "unexpected command result for DeleteRange",
            )),
        }
    }

    async fn txn(
        &self,
        request: Request<etcdserverpb::TxnRequest>,
    ) -> Result<Response<etcdserverpb::TxnResponse>, Status> {
        let token = self.extract_token(&request);
        let req = request.into_inner();
        let auth_enabled = self.node.is_auth_enabled();
        if !self.node.is_leader() {
            if auth_enabled {
                let txn_check = TxnCmd::from_proto(req.clone());
                self.node
                    .check_txn_permission(token.as_deref(), &txn_check)
                    .map_err(Self::map_err)?;
            }
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_kv_client(ch);
            let res = client.txn(Self::forward_req(req, token.as_deref())).await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        self.node
            .metrics
            .kv_txn_total
            .fetch_add(1, Ordering::Relaxed);
        let txn_cmd = TxnCmd::from_proto(req);
        if auth_enabled {
            self.node
                .check_txn_permission(token.as_deref(), &txn_cmd)
                .map_err(Self::map_err)?;
        }
        if txn_cmd.is_readonly() {
            let out = self
                .node
                .eval_readonly_txn(&txn_cmd)
                .await
                .map_err(Self::map_err)?;
            return Ok(Response::new(self.convert_txn(out)));
        }
        let est_cost = txn_cmd.estimated_write_bytes();
        if est_cost > 0 {
            self.node
                .enforce_write_quota(est_cost)
                .await
                .map_err(Self::map_err)?;
        }
        let cmd = StateMachineCommand::Txn(txn_cmd);
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        match res {
            CommandResult::Txn(out) => Ok(Response::new(self.convert_txn(out))),
            _ => Err(Status::internal("unexpected command result for Txn")),
        }
    }

    async fn compact(
        &self,
        request: Request<etcdserverpb::CompactionRequest>,
    ) -> Result<Response<etcdserverpb::CompactionResponse>, Status> {
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_kv_client(ch);
            let res = client
                .compact(Self::forward_req(req, token.as_deref()))
                .await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        self.node
            .metrics
            .kv_compact_total
            .fetch_add(1, Ordering::Relaxed);
        let physical = req.physical;
        let cmd = StateMachineCommand::Compact {
            revision: req.revision,
        };
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        if physical {
            let _ = self.node.mvcc.gc_cold_segments();
        }
        match res {
            CommandResult::Compact { revision } => {
                Ok(Response::new(etcdserverpb::CompactionResponse {
                    header: Some(self.header(revision)),
                }))
            }
            _ => Err(Status::internal("unexpected command result for Compact")),
        }
    }
}

#[tonic::async_trait]
impl Watch for GrpcService {
    type WatchStream =
        Pin<Box<dyn Stream<Item = Result<etcdserverpb::WatchResponse, Status>> + Send>>;

    async fn watch(
        &self,
        request: Request<Streaming<etcdserverpb::WatchRequest>>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let mut inbound = request.into_inner();
        let (out_tx, out_rx) = mpsc::channel::<Result<etcdserverpb::WatchResponse, Status>>(1024);
        let svc = self.clone();

        tokio::spawn(async move {
            // Map watch_id -> (Arc<Watcher>, abort task handle)
            let mut active: FxHashMap<i64, (Arc<Watcher>, tokio::task::JoinHandle<()>)> =
                FxHashMap::default();

            while let Some(item) = inbound.next().await {
                let req = match item {
                    Ok(r) => r,
                    Err(_) => break,
                };
                match req.request_union {
                    Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(create)) => {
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

                        // Check compaction before registering if start_revision > 0.
                        let comp_rev = svc.node.mvcc.compacted_revision();
                        if create.start_revision > 0 && create.start_revision < comp_rev {
                            let cur_rev = svc.node.mvcc.current_revision();
                            let watch_id = svc.node.watch_hub.alloc_watch_id(create.watch_id);
                            let _ = out_tx
                                .send(Ok(etcdserverpb::WatchResponse {
                                    header: Some(svc.header(cur_rev)),
                                    watch_id,
                                    created: true,
                                    canceled: false,
                                    compact_revision: 0,
                                    cancel_reason: String::new(),
                                    fragment: false,
                                    events: Vec::new(),
                                }))
                                .await;
                            let _ = out_tx
                                .send(Ok(etcdserverpb::WatchResponse {
                                    header: Some(svc.header(cur_rev)),
                                    watch_id,
                                    created: false,
                                    canceled: true,
                                    compact_revision: comp_rev,
                                    cancel_reason: "mvcc: required revision has been compacted"
                                        .into(),
                                    fragment: false,
                                    events: Vec::new(),
                                }))
                                .await;
                            continue;
                        }

                        // Register watcher FIRST so no live event is missed during replay handoff!
                        let (w_tx, mut w_rx) = mpsc::channel::<etcdserverpb::WatchResponse>(1024);
                        let watcher = svc.node.watch_hub.register(
                            create.watch_id,
                            range.clone(),
                            filters,
                            create.prev_kv,
                            create.progress_notify,
                            w_tx,
                        );
                        let watch_id = watcher.watch_id;

                        // Query historical events if `start_revision > 0`.
                        let replay = if create.start_revision > 0 {
                            match svc.node.mvcc.events_since(create.start_revision, &range) {
                                Ok((rev, evs)) => Ok((rev, evs)),
                                Err(MvccError::Compacted(crev)) => Err(crev),
                                Err(_) => Ok((svc.node.mvcc.current_revision(), Vec::new())),
                            }
                        } else {
                            Ok((svc.node.mvcc.current_revision(), Vec::new()))
                        };

                        match replay {
                            Err(crev) => {
                                svc.node.watch_hub.unregister(&watcher);
                                let cur_rev = svc.node.mvcc.current_revision();
                                let _ = out_tx
                                    .send(Ok(etcdserverpb::WatchResponse {
                                        header: Some(svc.header(cur_rev)),
                                        watch_id,
                                        created: false,
                                        canceled: true,
                                        compact_revision: crev,
                                        cancel_reason: "required revision has been compacted"
                                            .into(),
                                        fragment: false,
                                        events: Vec::new(),
                                    }))
                                    .await;
                                continue;
                            }
                            Ok((replay_rev, hist_events)) => {
                                // Send created confirmation first.
                                let _ = out_tx
                                    .send(Ok(etcdserverpb::WatchResponse {
                                        header: Some(svc.header(replay_rev)),
                                        watch_id,
                                        created: true,
                                        canceled: false,
                                        compact_revision: 0,
                                        cancel_reason: String::new(),
                                        fragment: false,
                                        events: Vec::new(),
                                    }))
                                    .await;

                                // Filter and send historical events.
                                let proto_hist: Vec<retcd_proto::mvccpb::Event> = hist_events
                                    .iter()
                                    .filter(|ev| match ev.kind {
                                        retcd_mvcc::EventKind::Put => {
                                            (filters & FILTER_NO_PUT) == 0
                                        }
                                        retcd_mvcc::EventKind::Delete => {
                                            (filters & FILTER_NO_DELETE) == 0
                                        }
                                    })
                                    .map(|ev| ev.to_proto(create.prev_kv))
                                    .collect();
                                if !proto_hist.is_empty() {
                                    let _ = out_tx
                                        .send(Ok(etcdserverpb::WatchResponse {
                                            header: Some(svc.header(replay_rev)),
                                            watch_id,
                                            created: false,
                                            canceled: false,
                                            compact_revision: 0,
                                            cancel_reason: String::new(),
                                            fragment: false,
                                            events: proto_hist,
                                        }))
                                        .await;
                                }

                                // Forward live events strictly > max(replay_rev, start_rev - 1).
                                let fwd_out = out_tx.clone();
                                let start_floor = if create.start_revision > 0 {
                                    replay_rev.max(create.start_revision - 1)
                                } else {
                                    replay_rev
                                };
                                let handle = tokio::spawn(async move {
                                    let mut last_rev = start_floor;
                                    while let Some(resp) = w_rx.recv().await {
                                        let ev_rev = resp.header.as_ref().map_or(0, |h| h.revision);
                                        if ev_rev <= last_rev {
                                            continue;
                                        }
                                        last_rev = ev_rev;
                                        if fwd_out.send(Ok(resp)).await.is_err() {
                                            break;
                                        }
                                    }
                                });
                                active.insert(watch_id, (watcher, handle));
                            }
                        }
                    }
                    Some(etcdserverpb::watch_request::RequestUnion::CancelRequest(cancel)) => {
                        if let Some((w, handle)) = active.remove(&cancel.watch_id) {
                            svc.node.watch_hub.unregister(&w);
                            handle.abort();
                        }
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
                        let cur_rev = svc.node.mvcc.current_revision();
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
                    }
                    None => {}
                }
            }

            // Cleanup all watchers registered on this stream upon client disconnect.
            for (_id, (w, handle)) in active {
                svc.node.watch_hub.unregister(&w);
                handle.abort();
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }
}

#[tonic::async_trait]
impl Lease for GrpcService {
    type LeaseKeepAliveStream =
        Pin<Box<dyn Stream<Item = Result<etcdserverpb::LeaseKeepAliveResponse, Status>> + Send>>;

    async fn lease_grant(
        &self,
        request: Request<etcdserverpb::LeaseGrantRequest>,
    ) -> Result<Response<etcdserverpb::LeaseGrantResponse>, Status> {
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_authenticated(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let mut req = request.into_inner();
        if !self.node.is_leader() {
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_lease_client(ch);
            return client
                .lease_grant(Self::forward_req(req, token.as_deref()))
                .await;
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
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        match res {
            CommandResult::LeaseGrant { id, ttl, revision } => {
                Ok(Response::new(etcdserverpb::LeaseGrantResponse {
                    header: Some(self.header(revision)),
                    id,
                    ttl,
                    error: String::new(),
                }))
            }
            _ => Err(Status::internal("unexpected result for LeaseGrant")),
        }
    }

    async fn lease_revoke(
        &self,
        request: Request<etcdserverpb::LeaseRevokeRequest>,
    ) -> Result<Response<etcdserverpb::LeaseRevokeResponse>, Status> {
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_authenticated(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_lease_client(ch);
            return client
                .lease_revoke(Self::forward_req(req, token.as_deref()))
                .await;
        }
        let cmd = StateMachineCommand::LeaseRevoke { id: req.id };
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
        match res {
            CommandResult::LeaseRevoke { revision } => {
                Ok(Response::new(etcdserverpb::LeaseRevokeResponse {
                    header: Some(self.header(revision)),
                }))
            }
            _ => Err(Status::internal("unexpected result for LeaseRevoke")),
        }
    }

    async fn lease_keep_alive(
        &self,
        request: Request<Streaming<etcdserverpb::LeaseKeepAliveRequest>>,
    ) -> Result<Response<Self::LeaseKeepAliveStream>, Status> {
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(256);
        let svc = self.clone();

        tokio::spawn(async move {
            while let Some(Ok(req)) = inbound.next().await {
                if !svc.node.is_leader() {
                    if let Ok(ch) = svc.node.leader_channel().await {
                        let mut client = LeaseClient::new(ch);
                        let single = tokio_stream::once(req);
                        if let Ok(resp_stream) = client.lease_keep_alive(single).await {
                            let mut inner = resp_stream.into_inner();
                            if let Some(Ok(resp)) = inner.next().await {
                                if tx.send(Ok(resp)).await.is_err() {
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                    let _ = tx
                        .send(Err(Status::unavailable("leader unavailable")))
                        .await;
                    break;
                }

                let ttl = svc.node.lease_tracker.keep_alive(req.id).unwrap_or(0);
                let cur_rev = svc.node.mvcc.current_revision();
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_authenticated(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_lease_client(ch);
            return client
                .lease_time_to_live(Self::forward_req(req, token.as_deref()))
                .await;
        }
        let cur_rev = self.node.mvcc.current_revision();
        match self.node.mvcc.lease_info(req.id) {
            Some(info) => {
                let remaining = self
                    .node
                    .lease_tracker
                    .remaining_ttl(req.id)
                    .unwrap_or(info.granted_ttl);
                Ok(Response::new(etcdserverpb::LeaseTimeToLiveResponse {
                    header: Some(self.header(cur_rev)),
                    id: info.id,
                    ttl: remaining,
                    granted_ttl: info.granted_ttl,
                    keys: if req.keys { info.keys } else { Vec::new() },
                }))
            }
            None => Ok(Response::new(etcdserverpb::LeaseTimeToLiveResponse {
                header: Some(self.header(cur_rev)),
                id: req.id,
                ttl: -1,
                granted_ttl: 0,
                keys: Vec::new(),
            })),
        }
    }

    async fn lease_leases(
        &self,
        _request: Request<etcdserverpb::LeaseLeasesRequest>,
    ) -> Result<Response<etcdserverpb::LeaseLeasesResponse>, Status> {
        let cur_rev = self.node.mvcc.current_revision();
        let leases = self
            .node
            .mvcc
            .list_leases()
            .into_iter()
            .map(|(id, _)| etcdserverpb::LeaseStatus { id })
            .collect();
        Ok(Response::new(etcdserverpb::LeaseLeasesResponse {
            header: Some(self.header(cur_rev)),
            leases,
        }))
    }
}

#[tonic::async_trait]
impl Maintenance for GrpcService {
    type SnapshotStream =
        Pin<Box<dyn Stream<Item = Result<etcdserverpb::SnapshotResponse, Status>> + Send>>;

    async fn alarm(
        &self,
        request: Request<etcdserverpb::AlarmRequest>,
    ) -> Result<Response<etcdserverpb::AlarmResponse>, Status> {
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        let action = AlarmAction::from_i32(req.action);
        let alarm = AlarmType::from_i32(req.alarm);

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
            return client.alarm(Self::forward_req(req, token.as_deref())).await;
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
        _request: Request<etcdserverpb::StatusRequest>,
    ) -> Result<Response<etcdserverpb::StatusResponse>, Status> {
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let _ = self.node.defragment().await.map_err(Self::map_err)?;
        let cur_rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::DefragmentResponse {
            header: Some(self.header(cur_rev)),
        }))
    }

    async fn hash(
        &self,
        request: Request<etcdserverpb::HashRequest>,
    ) -> Result<Response<etcdserverpb::HashResponse>, Status> {
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let (h, rev, _) = self
            .node
            .mvcc
            .hash_kv(0)
            .map_err(|e| Self::map_err(e.into()))?;
        Ok(Response::new(etcdserverpb::HashResponse {
            header: Some(self.header(rev)),
            hash: h,
        }))
    }

    async fn hash_kv(
        &self,
        request: Request<etcdserverpb::HashKvRequest>,
    ) -> Result<Response<etcdserverpb::HashKvResponse>, Status> {
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let node = Arc::clone(&self.node);
        let snap =
            tokio::task::spawn_blocking(move || crate::snapshot_io::build_offline_snapshot(&node))
                .await
                .map_err(|e| Status::internal(format!("snapshot capture task failed: {e}")))?;

        let header = self.header(snap.revision);
        let total = snap.body.len();
        let mut chunks: Vec<Result<etcdserverpb::SnapshotResponse, Status>> =
            Vec::with_capacity(total.div_ceil(crate::snapshot_io::OFFLINE_SNAP_STREAM_CHUNK) + 1);

        let mut offset = 0usize;
        while offset < total {
            let end = (offset + crate::snapshot_io::OFFLINE_SNAP_STREAM_CHUNK).min(total);
            let remaining = (total - end) as u64;
            chunks.push(Ok(etcdserverpb::SnapshotResponse {
                header: if offset == 0 { Some(header) } else { None },
                remaining_bytes: remaining,
                blob: snap.body.slice(offset..end),
                version: ETCD_COMPAT_VERSION.into(),
            }));
            offset = end;
        }
        // Final 32-byte SHA-256 checksum chunk (matches `etcdctl snapshot save` protocol).
        chunks.push(Ok(etcdserverpb::SnapshotResponse {
            header: None,
            remaining_bytes: 0,
            blob: bytes::Bytes::copy_from_slice(&snap.sha256),
            version: ETCD_COMPAT_VERSION.into(),
        }));

        Ok(Response::new(Box::pin(tokio_stream::iter(chunks))))
    }

    async fn move_leader(
        &self,
        request: Request<etcdserverpb::MoveLeaderRequest>,
    ) -> Result<Response<etcdserverpb::MoveLeaderResponse>, Status> {
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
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

#[tonic::async_trait]
impl Cluster for GrpcService {
    async fn member_add(
        &self,
        request: Request<etcdserverpb::MemberAddRequest>,
    ) -> Result<Response<etcdserverpb::MemberAddResponse>, Status> {
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_cluster_client(ch);
            let res = client
                .member_add(Self::forward_req(req, token.as_deref()))
                .await;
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_cluster_client(ch);
            let res = client
                .member_remove(Self::forward_req(req, token.as_deref()))
                .await;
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_cluster_client(ch);
            let res = client
                .member_update(Self::forward_req(req, token.as_deref()))
                .await;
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_cluster_client(ch);
            let res = client
                .member_promote(Self::forward_req(req, token.as_deref()))
                .await;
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
        let cur_rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::MemberPromoteResponse {
            header: Some(self.header(cur_rev)),
            members: members.into_iter().map(Self::member_to_proto).collect(),
        }))
    }
}

#[tonic::async_trait]
impl Auth for GrpcService {
    async fn auth_enable(
        &self,
        request: Request<etcdserverpb::AuthEnableRequest>,
    ) -> Result<Response<etcdserverpb::AuthEnableResponse>, Status> {
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client
                .auth_enable(Self::forward_req(req, token.as_deref()))
                .await;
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client
                .auth_disable(Self::forward_req(req, token.as_deref()))
                .await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let cmd = StateMachineCommand::Auth(AuthCommand::Disable);
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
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
        _request: Request<etcdserverpb::AuthStatusRequest>,
    ) -> Result<Response<etcdserverpb::AuthStatusResponse>, Status> {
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
        let req = request.into_inner();
        let token = self
            .node
            .mvcc
            .auth_authenticate(&req.name, &req.password, RetcdNode::unix_now_secs())
            .map_err(|e| Self::map_err(e.into()))?;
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client
                .user_add(Self::forward_req(req, token.as_deref()))
                .await;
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
        } else if !req.hashed_password.is_empty() && req.hashed_password.starts_with("v1:") {
            req.hashed_password
        } else {
            Self::hash_plaintext_password(&req.password)
        };
        let cmd = StateMachineCommand::Auth(AuthCommand::UserAdd {
            name: req.name,
            hashed_password,
            no_password,
        });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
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
        let token = self.extract_token(&request);
        let req = request.into_inner();
        if self.node.is_auth_enabled() {
            let id = self
                .node
                .verify_auth_token(token.as_deref())
                .map_err(Self::map_err)?;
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client
                .user_delete(Self::forward_req(req, token.as_deref()))
                .await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let cmd = StateMachineCommand::Auth(AuthCommand::UserDelete { name: req.name });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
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
        let token = self.extract_token(&request);
        let req = request.into_inner();
        if self.node.is_auth_enabled() {
            let id = self
                .node
                .verify_auth_token(token.as_deref())
                .map_err(Self::map_err)?;
            if !id.is_root && id.username != req.name {
                return Err(Status::permission_denied("etcdserver: permission denied"));
            }
        }
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client
                .user_change_password(Self::forward_req(req, token.as_deref()))
                .await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let hashed_password =
            if !req.hashed_password.is_empty() && req.hashed_password.starts_with("v1:") {
                req.hashed_password
            } else {
                Self::hash_plaintext_password(&req.password)
            };
        let cmd = StateMachineCommand::Auth(AuthCommand::UserChangePassword {
            name: req.name,
            hashed_password,
        });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client
                .user_grant_role(Self::forward_req(req, token.as_deref()))
                .await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let cmd = StateMachineCommand::Auth(AuthCommand::UserGrantRole {
            user: req.user,
            role: req.role,
        });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client
                .user_revoke_role(Self::forward_req(req, token.as_deref()))
                .await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let cmd = StateMachineCommand::Auth(AuthCommand::UserRevokeRole {
            user: req.name,
            role: req.role,
        });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client
                .role_add(Self::forward_req(req, token.as_deref()))
                .await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let cmd = StateMachineCommand::Auth(AuthCommand::RoleAdd { name: req.name });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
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
        let token = self.extract_token(&request);
        let req = request.into_inner();
        if self.node.is_auth_enabled() {
            let id = self
                .node
                .verify_auth_token(token.as_deref())
                .map_err(Self::map_err)?;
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client
                .role_delete(Self::forward_req(req, token.as_deref()))
                .await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let cmd = StateMachineCommand::Auth(AuthCommand::RoleDelete { name: req.role });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client
                .role_grant_permission(Self::forward_req(req, token.as_deref()))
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
        let cmd = StateMachineCommand::Auth(AuthCommand::RoleGrantPermission {
            role: req.name,
            perm: AuthPermission {
                perm_type,
                key: pb_perm.key,
                range_end: pb_perm.range_end,
            },
        });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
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
        let token = self.extract_token(&request);
        if self.node.is_auth_enabled() {
            self.node
                .check_root_permission(token.as_deref())
                .map_err(Self::map_err)?;
        }
        let req = request.into_inner();
        if !self.node.is_leader() {
            let lid = self.node.leader_id();
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_auth_client(ch);
            let res = client
                .role_revoke_permission(Self::forward_req(req, token.as_deref()))
                .await;
            if res.is_err() {
                if let Some(id) = lid {
                    self.node.evict_peer_channel(id);
                }
            }
            return res;
        }
        let cmd = StateMachineCommand::Auth(AuthCommand::RoleRevokePermission {
            role: req.role,
            key: req.key,
            range_end: req.range_end,
        });
        let res = self.node.propose(cmd).await.map_err(Self::map_err)?;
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

#[tonic::async_trait]
impl Curp for GrpcService {
    async fn propose(
        &self,
        request: Request<curppb::CurpProposeRequest>,
    ) -> Result<Response<curppb::CurpProposeResponse>, Status> {
        let req = request.into_inner();
        let pid = ProposeId {
            client_id: req.client_id,
            seq_num: req.seq_num,
        };
        let cmd = match req.cmd {
            Some(curppb::curp_propose_request::Cmd::Put(p)) => {
                StateMachineCommand::Put(PutCmd::from_proto(p))
            }
            Some(curppb::curp_propose_request::Cmd::DeleteRange(d)) => {
                StateMachineCommand::DeleteRange(DeleteRangeCmd::from_proto(d))
            }
            Some(curppb::curp_propose_request::Cmd::Txn(t)) => {
                StateMachineCommand::Txn(TxnCmd::from_proto(t))
            }
            None => return Err(Status::invalid_argument("missing command in CurpPropose")),
        };

        let is_put = matches!(cmd, StateMachineCommand::Put(_));
        let reply = self
            .node
            .curp_propose(pid, cmd)
            .await
            .map_err(Self::map_err)?;

        let result = if reply.is_leader && reply.fast_ok && is_put {
            Some(curppb::curp_propose_response::Result::Put(
                etcdserverpb::PutResponse {
                    header: Some(self.header(reply.revision + 1)),
                    prev_kv: None,
                },
            ))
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
        _request: Request<curppb::FetchClusterRequest>,
    ) -> Result<Response<curppb::FetchClusterResponse>, Status> {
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
