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

pub(super) struct WatcherDropGuard {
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

mod auth;
mod cluster;
mod curp;
mod kv;
mod lease;
mod lock_election;
mod maintenance;
mod watch;

#[cfg(test)]
mod tests;
