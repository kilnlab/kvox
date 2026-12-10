use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use futures::Stream;
use retcd_consensus::ProposeId;
use retcd_mvcc::{
    AlarmAction, AlarmType, CommandResult, DeleteRangeCmd, DeleteRangeOutput, KeyRange, MvccError,
    PutCmd, PutOutput, RangeCmd, RangeOutput, StateMachineCommand, TxnCmd, TxnOpResult, TxnOutput,
};
use retcd_proto::curppb;
use retcd_proto::curppb::curp_server::Curp;
use retcd_proto::etcdserverpb;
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
        NodeError::NoLeader => Status::unavailable("etcdserver: no leader"),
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
        let req = request.into_inner();
        let serializable = req.serializable;
        let keys_only = req.keys_only;

        if !serializable && !self.node.is_leader() {
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_kv_client(ch);
            return client.range(req).await;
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
        let req = request.into_inner();
        if !self.node.is_leader() {
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_kv_client(ch);
            return client.put(req).await;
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
        let req = request.into_inner();
        if !self.node.is_leader() {
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_kv_client(ch);
            return client.delete_range(req).await;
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
        let req = request.into_inner();
        if !self.node.is_leader() {
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_kv_client(ch);
            return client.txn(req).await;
        }
        self.node
            .metrics
            .kv_txn_total
            .fetch_add(1, Ordering::Relaxed);
        let txn_cmd = TxnCmd::from_proto(req);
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
        let req = request.into_inner();
        if !self.node.is_leader() {
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_kv_client(ch);
            return client.compact(req).await;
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
        let mut req = request.into_inner();
        if !self.node.is_leader() {
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_lease_client(ch);
            return client.lease_grant(req).await;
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
        let req = request.into_inner();
        if !self.node.is_leader() {
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_lease_client(ch);
            return client.lease_revoke(req).await;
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
        let req = request.into_inner();
        if !self.node.is_leader() {
            let ch = self.node.leader_channel().await.map_err(Self::map_err)?;
            let mut client = Self::forward_lease_client(ch);
            return client.lease_time_to_live(req).await;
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
            return client.alarm(req).await;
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
            is_learner: false,
            storage_version: "3.7.0".into(),
            db_size_quota: self.node.cfg.effective_quota_bytes().unwrap_or(0),
            downgrade_info: None,
        }))
    }

    async fn defragment(
        &self,
        _request: Request<etcdserverpb::DefragmentRequest>,
    ) -> Result<Response<etcdserverpb::DefragmentResponse>, Status> {
        let _ = self.node.defragment().await.map_err(Self::map_err)?;
        let cur_rev = self.node.mvcc.current_revision();
        Ok(Response::new(etcdserverpb::DefragmentResponse {
            header: Some(self.header(cur_rev)),
        }))
    }

    async fn hash(
        &self,
        _request: Request<etcdserverpb::HashRequest>,
    ) -> Result<Response<etcdserverpb::HashResponse>, Status> {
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
        _request: Request<etcdserverpb::SnapshotRequest>,
    ) -> Result<Response<Self::SnapshotStream>, Status> {
        let data = self.node.mvcc.snapshot_bytes();
        let cur_rev = self.node.mvcc.current_revision();
        let resp = etcdserverpb::SnapshotResponse {
            header: Some(self.header(cur_rev)),
            remaining_bytes: 0,
            blob: data,
            version: ETCD_COMPAT_VERSION.into(),
        };
        Ok(Response::new(Box::pin(tokio_stream::once(Ok(resp)))))
    }

    async fn move_leader(
        &self,
        _request: Request<etcdserverpb::MoveLeaderRequest>,
    ) -> Result<Response<etcdserverpb::MoveLeaderResponse>, Status> {
        Err(Status::unimplemented(
            "move_leader not supported in static cluster",
        ))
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
        _request: Request<etcdserverpb::MemberAddRequest>,
    ) -> Result<Response<etcdserverpb::MemberAddResponse>, Status> {
        Err(Status::unimplemented("dynamic membership out of scope"))
    }

    async fn member_remove(
        &self,
        _request: Request<etcdserverpb::MemberRemoveRequest>,
    ) -> Result<Response<etcdserverpb::MemberRemoveResponse>, Status> {
        Err(Status::unimplemented("dynamic membership out of scope"))
    }

    async fn member_update(
        &self,
        _request: Request<etcdserverpb::MemberUpdateRequest>,
    ) -> Result<Response<etcdserverpb::MemberUpdateResponse>, Status> {
        Err(Status::unimplemented("dynamic membership out of scope"))
    }

    async fn member_list(
        &self,
        _request: Request<etcdserverpb::MemberListRequest>,
    ) -> Result<Response<etcdserverpb::MemberListResponse>, Status> {
        let cur_rev = self.node.mvcc.current_revision();
        let members = self
            .node
            .cfg
            .peers
            .iter()
            .map(|p| etcdserverpb::Member {
                id: p.id,
                name: p.name.clone(),
                peer_ur_ls: vec![format!("http://{}", p.peer_addr)],
                client_ur_ls: vec![format!("http://{}", p.client_addr)],
                is_learner: false,
            })
            .collect();
        Ok(Response::new(etcdserverpb::MemberListResponse {
            header: Some(self.header(cur_rev)),
            members,
        }))
    }

    async fn member_promote(
        &self,
        _request: Request<etcdserverpb::MemberPromoteRequest>,
    ) -> Result<Response<etcdserverpb::MemberPromoteResponse>, Status> {
        Err(Status::unimplemented("dynamic membership out of scope"))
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
            .cfg
            .peers
            .iter()
            .map(|p| curppb::ClusterMember {
                id: p.id,
                name: p.name.clone(),
                client_addr: p.client_addr.to_string(),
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
