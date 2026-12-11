use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::Stream;
use kvox_consensus::{ConsensusError, MemberInfo, ProposeId};
use kvox_mvcc::{
    complete_login, hash_password_with_salt, is_valid_hashed_password, prefix_end, AlarmAction,
    AlarmType, AuthCommand, AuthPermType, AuthPermission, CommandResult, DeleteRangeCmd,
    DeleteRangeOutput, KeyRange, MvccError, PutCmd, PutOutput, RangeCmd, RangeOutput,
    StateMachineCommand, TxnCmd, TxnOpResult, TxnOutput,
};
use kvox_proto::authpb;
use kvox_proto::curppb;
use kvox_proto::curppb::curp_server::Curp;
use kvox_proto::etcdserverpb;
use kvox_proto::etcdserverpb::auth_client::AuthClient;
use kvox_proto::etcdserverpb::auth_server::Auth;
use kvox_proto::etcdserverpb::cluster_client::ClusterClient;
use kvox_proto::etcdserverpb::cluster_server::Cluster;
use kvox_proto::etcdserverpb::kv_client::KvClient;
use kvox_proto::etcdserverpb::kv_server::Kv;
use kvox_proto::etcdserverpb::lease_client::LeaseClient;
use kvox_proto::etcdserverpb::lease_server::Lease;
use kvox_proto::etcdserverpb::maintenance_client::MaintenanceClient;
use kvox_proto::etcdserverpb::maintenance_server::Maintenance;
use kvox_proto::etcdserverpb::watch_server::Watch;
use kvox_proto::healthpb;
use kvox_proto::healthpb::health_server::Health;
use kvox_proto::v3electionpb;
use kvox_proto::v3electionpb::election_client::ElectionClient;
use kvox_proto::v3electionpb::election_server::Election;
use kvox_proto::v3lockpb;
use kvox_proto::v3lockpb::lock_client::LockClient;
use kvox_proto::v3lockpb::lock_server::Lock;
use rand::RngCore;
use rustc_hash::FxHashMap;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{StreamExt, StreamMap};
use tonic::metadata::MetadataValue;
use tonic::{Request, Response, Status, Streaming};

use crate::node::{AuthCreds, KvoxNode, NodeError};
use crate::watch::{RegisterOutcome, Watcher, FILTER_NO_DELETE, FILTER_NO_PUT};

/// Unforgeable tonic Request extension carrying the verified X.509 `CommonName (CN)`
/// from an inbound mTLS client certificate (`--client-cert-auth`).
#[derive(Clone, Debug)]
pub struct PeerCertCn(pub Arc<str>);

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
        NodeError::Mvcc(MvccError::ResponseTooLarge(limit)) => Status::resource_exhausted(format!(
            "etcdserver: mvcc: range response exceeded safe limit ({limit} bytes); use --limit pagination or RangeStream"
        )),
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
        NodeError::ResourceExhausted(msg) => {
            Status::resource_exhausted(format!("etcdserver: {msg}"))
        }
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
        NodeError::Consensus(ConsensusError::TransferInProgress) => {
            Status::unavailable("etcdserver: leader transfer in progress")
        }
        NodeError::Consensus(ConsensusError::UnhealthyCluster) => {
            Status::failed_precondition("etcdserver: unhealthy cluster")
        }
        NodeError::Consensus(_) | NodeError::Canceled => {
            Status::unavailable("etcdserver: leader changed")
        }
        other => Status::internal(other.to_string()),
    }
}

#[derive(Clone)]
pub struct GrpcService {
    node: Arc<KvoxNode>,
}

impl GrpcService {
    pub fn new(node: Arc<KvoxNode>) -> Self {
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

    #[allow(clippy::result_large_err)]
    #[inline]
    fn reject_if_learner(&self) -> Result<(), Status> {
        if self.node.is_learner() {
            return Err(Status::failed_precondition(
                "etcdserver: rpc not supported for learner",
            ));
        }
        Ok(())
    }

    #[inline]
    fn is_pre_append_handoff_err(err: &NodeError) -> bool {
        matches!(
            err,
            NodeError::NoLeader
                | NodeError::Forward(_)
                | NodeError::Consensus(
                    ConsensusError::NotLeader { .. }
                        | ConsensusError::TransferInProgress
                        | ConsensusError::LeaderNotReady
                )
        )
    }

    #[inline]
    fn is_read_retryable_err(err: &NodeError) -> bool {
        Self::is_pre_append_handoff_err(err) || matches!(err, NodeError::Canceled)
    }

    #[inline]
    fn is_transient_forward_status(status: &Status) -> bool {
        if status.code() == tonic::Code::Cancelled && status.message() == "operation was canceled" {
            // `hyper::Error(Kind::Canceled)` emitted locally BEFORE wire dispatch when the
            // target peer emits a graceful gRFC A9 HTTP/2 GOAWAY during rolling restart.
            return true;
        }
        if status.code() != tonic::Code::Unavailable {
            return false;
        }
        let m = status.message();
        m.contains("no leader")
            || m.contains("leader changed")
            || m.contains("transfer")
            || m.contains("not leader")
            || m.contains("transport error")
            || m.contains("tcp connect error")
            || m.contains("connection")
            || m.contains("GOAWAY")
            || m.contains("h2 protocol")
            || m.contains("broken pipe")
            || m.contains("reset")
            || m.contains("closed")
    }

    /// Waits briefly for leadership handoff (`MoveLeader`) to converge to a remote leader
    /// when this node is not leader or is actively draining for graceful shutdown.
    #[allow(clippy::result_large_err)]
    async fn resolve_remote_leader_channel(
        &self,
        attempt: usize,
    ) -> Result<Option<(u64, tonic::transport::Channel)>, Status> {
        let lid = self.node.leader_id();
        if lid == Some(self.node.cfg.node_id) {
            if !self.node.is_draining() && self.node.is_leader() {
                return Ok(None);
            }
            if self.node.shared.voter_count.load(Ordering::Acquire) <= 1 {
                return Err(Status::unavailable("etcdserver: server is shutting down"));
            }
            tokio::time::sleep(Duration::from_millis((20 + attempt as u64 * 10).min(80))).await;
            return Ok(None);
        }
        let Some(target) = lid else {
            tokio::time::sleep(Duration::from_millis((25 + attempt as u64 * 10).min(80))).await;
            return Ok(None);
        };
        match self.node.leader_channel().await {
            Ok(ch) => Ok(Some((target, ch))),
            Err(e) if Self::is_pre_append_handoff_err(&e) => {
                self.node.evict_peer_channel(target);
                tokio::time::sleep(Duration::from_millis((25 + attempt as u64 * 10).min(80))).await;
                Ok(None)
            }
            Err(e) => Err(Self::map_err(e)),
        }
    }

    #[inline]
    fn extract_unary_creds<T>(&self, req: &Request<T>) -> AuthCreds {
        // Zero-allocation fast path for unary RPCs when Auth is disabled (default).
        if !self.node.is_auth_enabled() {
            return AuthCreds::None;
        }
        self.extract_creds(req)
    }

    #[inline]
    fn extract_creds<T>(&self, req: &Request<T>) -> AuthCreds {
        // Always extract caller credentials (even if Auth is currently off) so long-lived
        // streams (`Watch`, `LeaseKeepAlive`) can re-verify them if Auth is enabled mid-stream!
        if let Some(tok) = req
            .metadata()
            .get("token")
            .or_else(|| req.metadata().get("authorization"))
            .and_then(|v| v.to_str().ok())
        {
            return AuthCreds::Token(tok.to_owned());
        }
        if self.node.cfg.client_tls.client_cert_auth {
            if let Some(PeerCertCn(cn)) = req.extensions().get::<PeerCertCn>() {
                return AuthCreds::CertCn(cn.to_string());
            }
        }
        AuthCreds::None
    }

    #[inline]
    fn forward_req<T>(&self, msg: T, creds: &AuthCreds) -> Request<T> {
        let mut r = Request::new(msg);
        if let Some(tok) = self.node.forward_token(creds) {
            if let Ok(val) = MetadataValue::try_from(tok.as_str()) {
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
        let prepared = self
            .node
            .mvcc
            .auth_prepare_login(&req.name)
            .map_err(|e| Self::map_err(e.into()))?;
        let pw = req.password;
        let now_secs = KvoxNode::unix_now_secs();
        // Run 100k-round PBKDF2-HMAC-SHA256 OFF the global MVCC lock & OFF async workers!
        let token = tokio::task::spawn_blocking(move || complete_login(prepared, &pw, now_secs))
            .await
            .map_err(|_| Status::internal("auth worker task canceled"))?
            .map_err(|e| Self::map_err(e.into()))?;
        if self.node.mvcc.auth_revision() != auth_rev_before {
            return Err(Status::unauthenticated(
                "etcdserver: revision of auth store is old",
            ));
        }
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

struct WatcherDropGuard {
    node: Arc<KvoxNode>,
    watcher: Option<Arc<Watcher>>,
}

impl Drop for WatcherDropGuard {
    fn drop(&mut self) {
        if let Some(w) = self.watcher.take() {
            self.node.watch_hub.unregister(&w);
        }
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PeerSpec, ServerConfig};
    use bytes::Bytes;
    use futures::StreamExt;
    use kvox_proto::etcdserverpb::watch_client::WatchClient;
    use kvox_proto::etcdserverpb::watch_server::WatchServer;
    use std::net::{SocketAddr, TcpListener};
    use tokio::sync::watch as tokio_watch;

    fn free_addr() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        l.local_addr().expect("local addr")
    }

    fn req_with_token<T>(msg: T, token: &str) -> Request<T> {
        let mut r = Request::new(msg);
        r.metadata_mut().insert(
            "token",
            MetadataValue::try_from(token).expect("valid token"),
        );
        r
    }

    #[tokio::test]
    async fn test_p0_rbac_exhaustive_enforcement_and_auth_hardening() {
        let dir = tempfile::tempdir().expect("tempdir");
        let peer_addr = free_addr();
        let client_addr = free_addr();
        let (sd_tx, sd_rx) = tokio_watch::channel(false);

        let cfg = ServerConfig {
            node_id: 1,
            name: "n1".into(),
            cluster_id: 1,
            data_dir: dir.path().to_path_buf(),
            listen_client_addr: client_addr,
            listen_peer_addr: peer_addr,
            advertise_client_urls: vec![format!("http://{client_addr}")],
            advertise_peer_urls: vec![format!("http://{peer_addr}")],
            peers: vec![PeerSpec {
                id: 1,
                name: "n1".into(),
                peer_addr: peer_addr.into(),
                client_addr: client_addr.into(),
            }],
            wal_sync_mode: kvox_storage::SyncMode::None,
            wal_segment_size: 4 * 1024 * 1024,
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            heartbeat_interval_ms: 30,
            enable_curp: true,
            ..ServerConfig::default()
        };

        let node = KvoxNode::start(cfg, sd_rx).expect("start node");
        for _ in 0..100 {
            if node.is_leader() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(node.is_leader());

        let svc = GrpcService::new(Arc::clone(&node));

        // 1. Seed root + pre-hashed user (`pbkdf2-sha256:`), write-only user (`writer`), and app user (`alice`).
        svc.user_add(Request::new(etcdserverpb::AuthUserAddRequest {
            name: "root".into(),
            password: "rootpass".into(),
            ..Default::default()
        }))
        .await
        .expect("add root");
        svc.role_add(Request::new(etcdserverpb::AuthRoleAddRequest {
            name: "root".into(),
        }))
        .await
        .expect("add root role");
        svc.user_grant_role(Request::new(etcdserverpb::AuthUserGrantRoleRequest {
            user: "root".into(),
            role: "root".into(),
        }))
        .await
        .expect("grant root");

        // Pre-hashed password with valid `pbkdf2-sha256:` prefix must be accepted; bogus `"v1:"` rejected!
        let valid_hash = GrpcService::hash_plaintext_password("prehashed-secret");
        assert!(valid_hash.starts_with("pbkdf2-sha256:"));
        svc.user_add(Request::new(etcdserverpb::AuthUserAddRequest {
            name: "alice".into(),
            hashed_password: valid_hash,
            ..Default::default()
        }))
        .await
        .expect("pre-hashed pbkdf2-sha256 password must be accepted");

        let bad_hash = svc
            .user_add(Request::new(etcdserverpb::AuthUserAddRequest {
                name: "badhash".into(),
                hashed_password: "v1:legacy-bogus".into(),
                ..Default::default()
            }))
            .await;
        assert!(
            bad_hash.is_err(),
            "invalid hashed_password prefix must be rejected"
        );

        svc.role_add(Request::new(etcdserverpb::AuthRoleAddRequest {
            name: "app-rw".into(),
        }))
        .await
        .expect("add app-rw");
        svc.role_grant_permission(Request::new(etcdserverpb::AuthRoleGrantPermissionRequest {
            name: "app-rw".into(),
            perm: Some(kvox_proto::authpb::Permission {
                perm_type: kvox_proto::authpb::permission::Type::Readwrite as i32,
                key: b"/app/".to_vec().into(),
                range_end: b"/app0".to_vec().into(),
            }),
        }))
        .await
        .expect("grant /app/ rw");
        svc.user_grant_role(Request::new(etcdserverpb::AuthUserGrantRoleRequest {
            user: "alice".into(),
            role: "app-rw".into(),
        }))
        .await
        .expect("grant alice app-rw");

        // Write-only user on `/app/` (to verify `prev_kv=true` requires READ!)
        svc.user_add(Request::new(etcdserverpb::AuthUserAddRequest {
            name: "writer".into(),
            password: "wpass".into(),
            ..Default::default()
        }))
        .await
        .expect("add writer");
        svc.role_add(Request::new(etcdserverpb::AuthRoleAddRequest {
            name: "app-wo".into(),
        }))
        .await
        .expect("add app-wo");
        svc.role_grant_permission(Request::new(etcdserverpb::AuthRoleGrantPermissionRequest {
            name: "app-wo".into(),
            perm: Some(kvox_proto::authpb::Permission {
                perm_type: kvox_proto::authpb::permission::Type::Write as i32,
                key: b"/app/".to_vec().into(),
                range_end: b"/app0".to_vec().into(),
            }),
        }))
        .await
        .expect("grant /app/ write-only");
        svc.user_grant_role(Request::new(etcdserverpb::AuthUserGrantRoleRequest {
            user: "writer".into(),
            role: "app-wo".into(),
        }))
        .await
        .expect("grant writer app-wo");

        // Seed a lease attached to `/secret/k` BEFORE enabling auth
        let secret_lease = svc
            .lease_grant(Request::new(etcdserverpb::LeaseGrantRequest {
                ttl: 60,
                id: 0,
            }))
            .await
            .expect("grant secret lease")
            .into_inner()
            .id;
        svc.put(Request::new(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"/secret/k"),
            value: Bytes::from_static(b"sval"),
            lease: secret_lease,
            ..Default::default()
        }))
        .await
        .expect("seed /secret/k");

        svc.auth_enable(Request::new(etcdserverpb::AuthEnableRequest {}))
            .await
            .expect("auth enable");

        // 2. Authenticate all 3 users (proving pre-hashed alice works!)
        let root_tok = svc
            .authenticate(Request::new(etcdserverpb::AuthenticateRequest {
                name: "root".into(),
                password: "rootpass".into(),
            }))
            .await
            .expect("root login")
            .into_inner()
            .token;
        let alice_tok = svc
            .authenticate(Request::new(etcdserverpb::AuthenticateRequest {
                name: "alice".into(),
                password: "prehashed-secret".into(),
            }))
            .await
            .expect("alice prehashed login")
            .into_inner()
            .token;
        let writer_tok = svc
            .authenticate(Request::new(etcdserverpb::AuthenticateRequest {
                name: "writer".into(),
                password: "wpass".into(),
            }))
            .await
            .expect("writer login")
            .into_inner()
            .token;

        // 3. `Put(prev_kv=true)` & `DeleteRange(prev_kv=true)` require READ!
        assert!(svc
            .put(req_with_token(
                etcdserverpb::PutRequest {
                    key: Bytes::from_static(b"/app/a"),
                    value: Bytes::from_static(b"1"),
                    prev_kv: false,
                    ..Default::default()
                },
                &writer_tok
            ))
            .await
            .is_ok());
        assert_eq!(
            svc.put(req_with_token(
                etcdserverpb::PutRequest {
                    key: Bytes::from_static(b"/app/a"),
                    value: Bytes::from_static(b"2"),
                    prev_kv: true,
                    ..Default::default()
                },
                &writer_tok
            ))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            svc.delete_range(req_with_token(
                etcdserverpb::DeleteRangeRequest {
                    key: Bytes::from_static(b"/app/a"),
                    prev_kv: true,
                    ..Default::default()
                },
                &writer_tok
            ))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::PermissionDenied
        );

        // 4. `Put(lease != 0)` attaching a lease bound to `/secret/k` MUST be denied for alice!
        assert_eq!(
            svc.put(req_with_token(
                etcdserverpb::PutRequest {
                    key: Bytes::from_static(b"/app/lease-hijack"),
                    value: Bytes::from_static(b"x"),
                    lease: secret_lease,
                    ..Default::default()
                },
                &alice_tok
            ))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::PermissionDenied
        );

        // 5. LeaseRevoke, LeaseTimeToLive(keys=true), LeaseLeases RBAC enforcement
        assert_eq!(
            svc.lease_revoke(req_with_token(
                etcdserverpb::LeaseRevokeRequest { id: secret_lease },
                &alice_tok
            ))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            svc.lease_time_to_live(req_with_token(
                etcdserverpb::LeaseTimeToLiveRequest {
                    id: secret_lease,
                    keys: true,
                },
                &alice_tok
            ))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            svc.lease_leases(Request::new(etcdserverpb::LeaseLeasesRequest {}))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );

        // 6. Maintenance.Status, Alarm(GET vs ACTIVATE), Curp.FetchCluster / WaitSynced
        assert_eq!(
            svc.status(Request::new(etcdserverpb::StatusRequest {}))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        assert!(svc
            .status(req_with_token(etcdserverpb::StatusRequest {}, &alice_tok))
            .await
            .is_ok());
        assert_eq!(
            svc.alarm(Request::new(etcdserverpb::AlarmRequest {
                action: etcdserverpb::alarm_request::AlarmAction::Get as i32,
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::Unauthenticated
        );
        assert!(svc
            .alarm(req_with_token(
                etcdserverpb::AlarmRequest {
                    action: etcdserverpb::alarm_request::AlarmAction::Get as i32,
                    ..Default::default()
                },
                &alice_tok
            ))
            .await
            .is_ok());
        assert_eq!(
            svc.alarm(req_with_token(
                etcdserverpb::AlarmRequest {
                    action: etcdserverpb::alarm_request::AlarmAction::Activate as i32,
                    member_id: 1,
                    alarm: etcdserverpb::AlarmType::Nospace as i32,
                },
                &alice_tok
            ))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            svc.fetch_cluster(Request::new(curppb::FetchClusterRequest {}))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        assert_eq!(
            svc.wait_synced(Request::new(curppb::CurpWaitSyncedRequest {
                client_id: 1,
                seq_num: 1,
            }))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::Unauthenticated
        );

        // 7. UserChangePassword requires root permission (stock etcd semantics)
        assert_eq!(
            svc.user_change_password(req_with_token(
                etcdserverpb::AuthUserChangePasswordRequest {
                    name: "alice".into(),
                    password: "newpass".into(),
                    ..Default::default()
                },
                &alice_tok
            ))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::PermissionDenied
        );

        // 8. Watch: `key: "", range_end: "\0"` RBAC bypass blocked without killing multiplexed stream,
        //    AND active authorized watch is cancelled immediately when permission is revoked!
        let watch_svc = svc.clone();
        let watch_srv = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(WatchServer::new(watch_svc))
                .serve(client_addr)
                .await;
        });
        let ch = loop {
            match tonic::transport::Endpoint::from_shared(format!("http://{client_addr}"))
                .expect("uri")
                .connect()
                .await
            {
                Ok(c) => break c,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };
        let mut wc = WatchClient::new(ch);
        let (w_tx, w_rx) = tokio::sync::mpsc::channel(16);
        let w_req = req_with_token(
            tokio_stream::wrappers::ReceiverStream::new(w_rx),
            &alice_tok,
        );
        let mut w_stream = wc
            .watch(w_req)
            .await
            .expect("open watch stream")
            .into_inner();

        // 8a. Unauthorized full-cluster Watch("", "\0") must be rejected with canceled=true!
        w_tx.send(etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::new(),
                    range_end: Bytes::from_static(b"\0"),
                    watch_id: 10,
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("send bad watch");
        let bad_resp = tokio::time::timeout(Duration::from_secs(2), w_stream.next())
            .await
            .expect("bad watch resp timeout")
            .expect("stream open")
            .expect("watch resp ok");
        assert!(
            bad_resp.canceled,
            "Watch(\"\", \"\\0\") must be canceled for non-root"
        );

        // 8b. Stream is STILL alive: create valid watch on `/app/`!
        w_tx.send(etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::from_static(b"/app/"),
                    range_end: Bytes::from_static(b"/app0"),
                    watch_id: 20,
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("send good watch");
        let good_resp = tokio::time::timeout(Duration::from_secs(2), w_stream.next())
            .await
            .expect("good watch resp timeout")
            .expect("stream open")
            .expect("watch resp ok");
        assert!(good_resp.created && !good_resp.canceled && good_resp.watch_id == 20);

        // 8c. Revoke alice's `/app/` permission as root -> active watch MUST be canceled!
        svc.role_revoke_permission(req_with_token(
            etcdserverpb::AuthRoleRevokePermissionRequest {
                role: "app-rw".into(),
                key: b"/app/".to_vec().into(),
                range_end: b"/app0".to_vec().into(),
            },
            &root_tok,
        ))
        .await
        .expect("revoke /app/");
        // Trigger a write on `/app/` or wait for periodic auth re-check -> active watch must cancel!
        svc.put(req_with_token(
            etcdserverpb::PutRequest {
                key: Bytes::from_static(b"/app/after-revoke"),
                value: Bytes::from_static(b"secret-now"),
                ..Default::default()
            },
            &root_tok,
        ))
        .await
        .expect("root put /app/after-revoke");
        let cancel_resp = tokio::time::timeout(Duration::from_secs(3), w_stream.next())
            .await
            .expect("revoked watch cancel timeout")
            .expect("stream msg")
            .expect("cancel frame");
        assert!(
            cancel_resp.canceled && cancel_resp.events.is_empty(),
            "revoked watch MUST be canceled without leaking post-revoke events!"
        );

        watch_srv.abort();
        let _ = sd_tx.send(true);
    }
}
