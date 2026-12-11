//! High-performance Rust client for `kvox` (and wire-compatible `etcd v3`),
//! supporting both standard etcd v3 gRPC and CURP 1-RTT Fast Path.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures::stream::{FuturesUnordered, StreamExt};
use kvox_proto::curppb;
use kvox_proto::curppb::curp_client::CurpClient;
use kvox_proto::etcdserverpb;
use kvox_proto::etcdserverpb::kv_client::KvClient;
use kvox_proto::etcdserverpb::lease_client::LeaseClient;
use kvox_proto::etcdserverpb::maintenance_client::MaintenanceClient;
use thiserror::Error;
use tonic::transport::{Channel, Endpoint};

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("transport error: {0}")]
    Transport(#[from] tonic::transport::Error),

    #[error("rpc status error: {0}")]
    Status(Box<tonic::Status>),

    #[error("no endpoints configured")]
    NoEndpoints,

    #[error("curp proposal failed: {0}")]
    Curp(String),
}

impl From<tonic::Status> for ClientError {
    fn from(status: tonic::Status) -> Self {
        Self::Status(Box::new(status))
    }
}

pub type Result<T> = std::result::Result<T, ClientError>;

/// Exact CURP 1-RTT fast-path superquorum size over `total_voters` total voting members
/// (`Q_R = floor(N/2) + 1`, `T_rec = floor(Q_R/2) + 1`, `Q_F = N - Q_R + T_rec`).
#[inline]
pub const fn curp_fast_quorum(total_voters: usize) -> usize {
    if total_voters <= 1 {
        return 1;
    }
    let raft_quorum = total_voters / 2 + 1;
    let rec = raft_quorum / 2 + 1;
    total_voters - raft_quorum + rec
}

/// Client supporting both standard etcd v3 gRPC and native CURP 1-RTT Fast Path.
pub struct KvoxClient {
    client_id: u64,
    seq: AtomicU64,
    endpoints: Vec<String>,
    channels: Vec<Channel>,
    /// Total voting members discovered from `FetchCluster` (NEVER shrunk to reachable subset!).
    total_voters: AtomicUsize,
    /// Optional per-endpoint simulated one-way WAN network latency (ms) for reproducible
    /// geo-distributed benchmarks (e.g. client colocated with node 0: `[0, 20, 20]` ms
    /// one-way = 40ms RTT to remote nodes!).
    endpoint_one_way_ms: Vec<u64>,
}

impl KvoxClient {
    pub async fn connect(endpoints: Vec<String>, client_id: u64) -> Result<Self> {
        let delays = vec![0u64; endpoints.len()];
        Self::connect_with_wan_delays(endpoints, client_id, delays).await
    }

    pub async fn connect_with_wan_delays(
        endpoints: Vec<String>,
        client_id: u64,
        endpoint_one_way_ms: Vec<u64>,
    ) -> Result<Self> {
        if endpoints.is_empty() {
            return Err(ClientError::NoEndpoints);
        }
        let mut channels = Vec::with_capacity(endpoints.len());
        for ep in &endpoints {
            let uri = if ep.starts_with("http://") || ep.starts_with("https://") {
                ep.clone()
            } else {
                format!("http://{ep}")
            };
            let ch = Endpoint::from_shared(uri)?
                .tcp_nodelay(true)
                .initial_connection_window_size(16 * 1024 * 1024)
                .initial_stream_window_size(4 * 1024 * 1024)
                .connect()
                .await?;
            channels.push(ch);
        }
        let mut total_voters = channels.len();
        for ch in &channels {
            let mut cc = CurpClient::new(ch.clone());
            if let Ok(Ok(resp)) = tokio::time::timeout(
                Duration::from_secs(2),
                cc.fetch_cluster(curppb::FetchClusterRequest {}),
            )
            .await
            {
                let v = resp.into_inner().members.len();
                if v > 0 {
                    total_voters = total_voters.max(v);
                    break;
                }
            }
        }
        Ok(Self {
            client_id,
            seq: AtomicU64::new(1),
            endpoints,
            channels,
            total_voters: AtomicUsize::new(total_voters),
            endpoint_one_way_ms,
        })
    }

    pub fn endpoints(&self) -> &[String] {
        &self.endpoints
    }

    fn delay_for(&self, idx: usize) -> u64 {
        self.endpoint_one_way_ms.get(idx).copied().unwrap_or(0)
    }

    /// Standard etcd v3 `Put` against endpoint `ep_idx` (simulates full WAN RTT if configured).
    pub async fn put_on(
        &self,
        ep_idx: usize,
        key: Bytes,
        value: Bytes,
    ) -> Result<etcdserverpb::PutResponse> {
        let delay = self.delay_for(ep_idx);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        let mut kv = KvClient::new(self.channels[ep_idx % self.channels.len()].clone());
        let resp = kv
            .put(etcdserverpb::PutRequest {
                key,
                value,
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            })
            .await?
            .into_inner();
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        Ok(resp)
    }

    /// Standard etcd v3 linearizable `Range` against endpoint `ep_idx`.
    pub async fn get_on(
        &self,
        ep_idx: usize,
        key: Bytes,
        serializable: bool,
    ) -> Result<etcdserverpb::RangeResponse> {
        let delay = self.delay_for(ep_idx);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        let mut kv = KvClient::new(self.channels[ep_idx % self.channels.len()].clone());
        let resp = kv
            .range(etcdserverpb::RangeRequest {
                key,
                serializable,
                ..Default::default()
            })
            .await?
            .into_inner();
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        Ok(resp)
    }

    /// Fetches `Maintenance.Status` from endpoint `ep_idx`.
    pub async fn status_on(&self, ep_idx: usize) -> Result<etcdserverpb::StatusResponse> {
        let mut m = MaintenanceClient::new(self.channels[ep_idx % self.channels.len()].clone());
        Ok(m.status(etcdserverpb::StatusRequest {}).await?.into_inner())
    }

    /// Grants a Lease via endpoint `ep_idx`.
    pub async fn lease_grant(
        &self,
        ep_idx: usize,
        ttl: i64,
    ) -> Result<etcdserverpb::LeaseGrantResponse> {
        let mut l = LeaseClient::new(self.channels[ep_idx % self.channels.len()].clone());
        Ok(
            l.lease_grant(etcdserverpb::LeaseGrantRequest { ttl, id: 0 })
                .await?
                .into_inner(),
        )
    }

    /// **CURP 1-RTT Fast Path `Put`**:
    /// Broadcasts `Curp.Propose` to ALL cluster replicas in parallel.
    ///
    /// - For a 3-node cluster ($N=3, f=1$), fast quorum is **Leader + 1 Witness**
    ///   (2 replicas in the same term, both conflict-free).
    /// - Returns in **1 RTT** (overlapping leader and witness WAL `F_FULLFSYNC` in parallel!)
    ///   without waiting for Raft's leader->follower `AppendEntries` round-trip.
    /// - On key conflict (or term mismatch), seamlessly falls back to `Curp.WaitSynced`
    ///   on the leader (Raft slow path).
    pub async fn curp_put(
        &self,
        key: Bytes,
        value: Bytes,
    ) -> Result<(bool, Option<etcdserverpb::PutResponse>)> {
        let seq_num = self.seq.fetch_add(1, Ordering::Relaxed);
        let req = curppb::CurpProposeRequest {
            client_id: self.client_id,
            seq_num,
            cmd: Some(curppb::curp_propose_request::Cmd::Put(
                etcdserverpb::PutRequest {
                    key,
                    value,
                    lease: 0,
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                },
            )),
        };

        // Safety Invariant: compute CURP fast_quorum strictly over total cluster voting
        // members (discovered via FetchCluster), NEVER the currently reachable subset!
        let total_voters = self
            .total_voters
            .load(Ordering::Acquire)
            .max(self.channels.len());
        let fast_quorum = curp_fast_quorum(total_voters);

        let mut futs = FuturesUnordered::new();
        for (idx, ch) in self.channels.iter().enumerate() {
            let mut client = CurpClient::new(ch.clone());
            let r = req.clone();
            let one_way = self.delay_for(idx);
            futs.push(async move {
                if one_way > 0 {
                    tokio::time::sleep(Duration::from_millis(one_way)).await;
                }
                let res = client.propose(r).await;
                if one_way > 0 {
                    tokio::time::sleep(Duration::from_millis(one_way)).await;
                }
                (idx, res)
            });
        }

        let mut leader_idx: Option<usize> = None;
        let mut leader_node_id: Option<u64> = None;
        let mut leader_term: Option<u64> = None;
        let mut leader_fast_ok = false;
        let mut leader_put_resp: Option<etcdserverpb::PutResponse> = None;
        let mut witness_ok_by_node: HashMap<u64, u64> = HashMap::new();
        let mut saw_conflict = false;

        while let Some((idx, res)) = futs.next().await {
            let Ok(resp) = res else {
                continue;
            };
            let body = resp.into_inner();
            if body.conflict {
                saw_conflict = true;
            }
            if body.is_leader {
                leader_idx = Some(idx);
                leader_node_id = Some(body.node_id);
                leader_term = Some(body.term);
                leader_fast_ok = body.fast_ok && !body.conflict;
                if let Some(curppb::curp_propose_response::Result::Put(pr)) = body.result {
                    leader_put_resp = Some(pr);
                }
            } else if body.fast_ok && !body.conflict && body.node_id != 0 {
                witness_ok_by_node.insert(body.node_id, body.term);
            }

            // Check if 1-RTT fast-path commit condition is already satisfied!
            if leader_fast_ok && !saw_conflict {
                if let Some(lt) = leader_term {
                    let matching_witnesses = witness_ok_by_node
                        .iter()
                        .filter(|(&nid, &t)| t == lt && Some(nid) != leader_node_id)
                        .count();
                    if 1 + matching_witnesses >= fast_quorum {
                        return Ok((true, leader_put_resp));
                    }
                }
            }
        }

        // Slow-path fallback: wait for Raft `after_sync` commit on the leader!
        let lidx = leader_idx.unwrap_or(0);
        let one_way = self.delay_for(lidx);
        if one_way > 0 {
            tokio::time::sleep(Duration::from_millis(one_way)).await;
        }
        let mut client = CurpClient::new(self.channels[lidx].clone());
        let synced = client
            .wait_synced(curppb::CurpWaitSyncedRequest {
                client_id: self.client_id,
                seq_num,
            })
            .await?
            .into_inner();
        if one_way > 0 {
            tokio::time::sleep(Duration::from_millis(one_way)).await;
        }
        if !synced.committed {
            return Err(ClientError::Curp(synced.error));
        }
        let put_resp = match synced.result {
            Some(curppb::curp_wait_synced_response::Result::Put(pr)) => Some(pr),
            _ => leader_put_resp,
        };
        Ok((false, put_resp))
    }
}
