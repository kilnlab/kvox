//! Near-zero-downtime blue/green live migration (`kvoxutl mirror`) from stock Go `etcd`
//! (or any etcd v3-compatible cluster) into a live target `kvox` cluster:
//!
//! 1. **Consistent Initial Sync**: pins `snap_rev` via `Maintenance.Status`, maps active leases,
//!    and streams paginated `KV.Range` batches at `revision = snap_rev` into target `kvox` in
//!    O(page_size) RAM (handling multi-MiB values cleanly). Optionally migrates Auth/RBAC.
//! 2. **Live Incremental `Watch` Tail**: opens a `Watch` stream from `snap_rev + 1` over `[0x00, +inf)`
//!    with automatic reconnect, replaying every `Put` and `Delete` in strict revision order while
//!    reporting live `lag_revisions` and sync rate (`events/s`).
//! 3. **Cutover & Full Verification (`--verify`)**: drains remaining events to `lag_revisions == 0`
//!    upon `SIGINT`/`SIGTERM` (or `--stop-after-idle-ms`), then optionally performs a streaming
//!    bidirectional sorted full-KV byte-for-byte + SHA-256 verification between source and target.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use kvox_proto::etcdserverpb;
use kvox_proto::etcdserverpb::kv_client::KvClient;
use kvox_proto::etcdserverpb::lease_client::LeaseClient;
use kvox_proto::etcdserverpb::maintenance_client::MaintenanceClient;
use kvox_proto::etcdserverpb::watch_client::WatchClient;
use kvox_proto::mvccpb;
use parking_lot::RwLock as SyncRwLock;
use rustc_hash::{FxHashMap, FxHashSet};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch as tokio_watch, RwLock as AsyncRwLock};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::transport::Channel;

use crate::config::TlsConfig;
use crate::migrate::{
    authenticate_if_needed, collect_active_leases, collect_source_auth, connect_first_healthy,
    import_auth_online, with_auth, MAX_MIGRATE_MSG_BYTES,
};
use crate::tls::install_crypto_provider;

const DEFAULT_MIRROR_PAGE_SIZE: i64 = 500;
const MIRROR_TXN_MAX_OPS: usize = 64;
const MIRROR_TXN_MAX_BYTES: usize = 2 * 1024 * 1024;
const LARGE_PUT_THRESHOLD: usize = 1024 * 1024;
const MAX_COMPACTION_RESYNCS: u32 = 5;
const CUTOVER_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for `kvoxutl mirror`.
#[derive(Debug, Clone)]
pub struct MirrorOptions {
    pub from_endpoints: Vec<String>,
    pub from_tls: TlsConfig,
    pub from_user: Option<String>,
    pub to_endpoints: Vec<String>,
    pub to_tls: TlsConfig,
    pub to_user: Option<String>,
    pub include_auth: bool,
    pub verify: bool,
    pub page_size: i64,
    pub report_interval_ms: u64,
    /// When `> 0`, automatically stops cleanly after catching up to `lag_revisions == 0`
    /// and observing no new events for this duration (useful for automated blue/green cutovers).
    /// When `0`, runs continuously until `shutdown` (`SIGINT`/`SIGTERM`) fires.
    pub stop_after_idle_ms: u64,
}

/// Summary report emitted when `kvoxutl mirror` completes cutover.
#[derive(Debug, Clone)]
pub struct MirrorReport {
    pub source_endpoint: String,
    pub target_endpoint: String,
    pub source_version: String,
    pub snap_revision: i64,
    pub last_synced_revision: i64,
    pub target_revision: i64,
    pub lag_revisions: i64,
    pub compaction_resyncs: u32,
    pub initial_keys_synced: u64,
    pub initial_leases_mapped: usize,
    pub incremental_puts: u64,
    pub incremental_deletes: u64,
    pub auth_migrated: bool,
    pub auth_notes: Vec<String>,
    pub verified: bool,
    pub verified_key_count: u64,
    pub verified_sha256_hex: String,
}

#[derive(Debug, Clone)]
enum TargetMutation {
    Put {
        key: Bytes,
        value: Bytes,
        lease: i64,
    },
    Delete {
        key: Bytes,
    },
}

#[derive(Debug, Clone)]
struct MappedLease {
    target_id: i64,
    ttl: i64,
    last_renewed: Instant,
}

struct LeaseKeeperShared {
    leases: SyncRwLock<FxHashMap<i64, MappedLease>>,
    src: AsyncRwLock<(Channel, Option<String>)>,
    dst: AsyncRwLock<(Channel, Option<String>)>,
}

struct ClusterSession {
    endpoints: Vec<String>,
    tls: TlsConfig,
    user: Option<String>,
    next_start: usize,
    endpoint: String,
    channel: Channel,
    token: Option<String>,
}

impl ClusterSession {
    async fn connect(
        endpoints: Vec<String>,
        tls: TlsConfig,
        user: Option<String>,
    ) -> Result<Self, String> {
        let (endpoint, channel) = connect_first_healthy(&endpoints, &tls).await?;
        let token = authenticate_if_needed(channel.clone(), user.as_deref()).await?;
        Ok(Self {
            endpoints,
            tls,
            user,
            next_start: 0,
            endpoint,
            channel,
            token,
        })
    }

    async fn refresh(&mut self) -> Result<(), String> {
        if self.endpoints.is_empty() {
            return Err("no endpoints configured".to_string());
        }
        self.next_start = (self.next_start + 1) % self.endpoints.len();
        let mut rotated = Vec::with_capacity(self.endpoints.len());
        for i in 0..self.endpoints.len() {
            rotated.push(self.endpoints[(self.next_start + i) % self.endpoints.len()].clone());
        }
        let (ep, ch) = connect_first_healthy(&rotated, &self.tls).await?;
        let tok = authenticate_if_needed(ch.clone(), self.user.as_deref()).await?;
        self.endpoint = ep;
        self.channel = ch;
        self.token = tok;
        Ok(())
    }

    fn kv_client(&self) -> KvClient<Channel> {
        KvClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
            .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES)
    }

    fn lease_client(&self) -> LeaseClient<Channel> {
        LeaseClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
            .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES)
    }

    fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }
}

fn is_compacted_status(st: &tonic::Status) -> bool {
    st.code() == tonic::Code::OutOfRange || st.message().to_ascii_lowercase().contains("compacted")
}

fn renewal_interval_for_ttl(ttl: i64) -> Duration {
    let ms = ((ttl.max(1) as u64) * 1000 / 3).clamp(300, 10_000);
    Duration::from_millis(ms)
}

async fn sync_shared_conn(slot: &AsyncRwLock<(Channel, Option<String>)>, session: &ClusterSession) {
    let mut guard = slot.write().await;
    *guard = (session.channel.clone(), session.token.clone());
}

fn spawn_lease_keeper(
    shared: Arc<LeaseKeeperShared>,
    mut stop_rx: tokio_watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_millis(250));
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                _ = iv.tick() => {
                    let now = Instant::now();
                    let due: Vec<(i64, i64)> = {
                        let map = shared.leases.read();
                        map.iter()
                            .filter(|(_, m)| now.duration_since(m.last_renewed) >= renewal_interval_for_ttl(m.ttl))
                            .map(|(&src_id, m)| (src_id, m.target_id))
                            .collect()
                    };
                    if due.is_empty() {
                        continue;
                    }
                    let (src_ch, src_tok) = shared.src.read().await.clone();
                    let (dst_ch, dst_tok) = shared.dst.read().await.clone();
                    let mut src_lc = LeaseClient::new(src_ch)
                        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
                        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
                    let mut dst_lc = LeaseClient::new(dst_ch)
                        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
                        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);

                    for (src_id, target_id) in due {
                        if *stop_rx.borrow() {
                            return;
                        }
                        match src_lc
                            .lease_time_to_live(with_auth(
                                etcdserverpb::LeaseTimeToLiveRequest {
                                    id: src_id,
                                    keys: false,
                                },
                                src_tok.as_deref(),
                            ))
                            .await
                        {
                            Ok(resp) => {
                                let src_ttl = resp.into_inner().ttl;
                                if src_ttl <= 0 {
                                    // Lease expired or revoked on source; stop renewing on target.
                                    let _ = dst_lc
                                        .lease_revoke(with_auth(
                                            etcdserverpb::LeaseRevokeRequest { id: target_id },
                                            dst_tok.as_deref(),
                                        ))
                                        .await;
                                    shared.leases.write().remove(&src_id);
                                } else {
                                    let (tx, rx) = mpsc::channel::<etcdserverpb::LeaseKeepAliveRequest>(1);
                                    let _ = tx.send(etcdserverpb::LeaseKeepAliveRequest { id: target_id }).await;
                                    drop(tx);
                                    if let Ok(stream_resp) = dst_lc
                                        .lease_keep_alive(with_auth(
                                            ReceiverStream::new(rx),
                                            dst_tok.as_deref(),
                                        ))
                                        .await
                                    {
                                        let mut stream = stream_resp.into_inner();
                                        if let Some(Ok(ka_resp)) = stream.next().await {
                                            if ka_resp.ttl > 0 {
                                                if let Some(entry) = shared.leases.write().get_mut(&src_id) {
                                                    entry.last_renewed = Instant::now();
                                                    entry.ttl = ka_resp.ttl.min(src_ttl).max(1);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Err(st) if st.code() == tonic::Code::NotFound => {
                                let _ = dst_lc
                                    .lease_revoke(with_auth(
                                        etcdserverpb::LeaseRevokeRequest { id: target_id },
                                        dst_tok.as_deref(),
                                    ))
                                    .await;
                                shared.leases.write().remove(&src_id);
                            }
                            Err(_) => {
                                // Transient network/auth error on source: keep renewing target
                                // lease best-effort until the main loop reconnects/re-auths!
                                let (tx, rx) = mpsc::channel::<etcdserverpb::LeaseKeepAliveRequest>(1);
                                let _ = tx.send(etcdserverpb::LeaseKeepAliveRequest { id: target_id }).await;
                                drop(tx);
                                if let Ok(stream_resp) = dst_lc
                                    .lease_keep_alive(with_auth(
                                        ReceiverStream::new(rx),
                                        dst_tok.as_deref(),
                                    ))
                                    .await
                                {
                                    let mut stream = stream_resp.into_inner();
                                    if let Some(Ok(ka_resp)) = stream.next().await {
                                        if ka_resp.ttl > 0 {
                                            if let Some(entry) = shared.leases.write().get_mut(&src_id) {
                                                entry.last_renewed = Instant::now();
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}

async fn map_active_leases_to_target(
    src_session: &mut ClusterSession,
    dst_session: &mut ClusterSession,
    lease_shared: &Arc<LeaseKeeperShared>,
) -> Result<usize, String> {
    let active_leases =
        collect_active_leases(src_session.channel.clone(), src_session.token()).await;
    let mut mapped_count = 0usize;
    let mut dst_lease = dst_session.lease_client();
    for (src_id, remaining_ttl) in active_leases {
        if remaining_ttl <= 0 {
            continue;
        }
        if lease_shared.leases.read().contains_key(&src_id) {
            mapped_count += 1;
            continue;
        }
        let grant_res = dst_lease
            .lease_grant(with_auth(
                etcdserverpb::LeaseGrantRequest {
                    ttl: remaining_ttl.max(1),
                    id: 0,
                },
                dst_session.token(),
            ))
            .await;
        let resp = match grant_res {
            Ok(r) => r.into_inner(),
            Err(_) => {
                dst_session.refresh().await?;
                sync_shared_conn(&lease_shared.dst, dst_session).await;
                dst_lease = dst_session.lease_client();
                dst_lease
                    .lease_grant(with_auth(
                        etcdserverpb::LeaseGrantRequest {
                            ttl: remaining_ttl.max(1),
                            id: 0,
                        },
                        dst_session.token(),
                    ))
                    .await
                    .map_err(|e| {
                        format!("target LeaseGrant failed for source lease {src_id}: {e}")
                    })?
                    .into_inner()
            }
        };
        lease_shared.leases.write().insert(
            src_id,
            MappedLease {
                target_id: resp.id,
                ttl: remaining_ttl.max(1),
                last_renewed: Instant::now(),
            },
        );
        mapped_count += 1;
    }
    Ok(mapped_count)
}

async fn query_cluster_status(
    session: &mut ClusterSession,
    shared_slot: &AsyncRwLock<(Channel, Option<String>)>,
    label: &str,
) -> Result<etcdserverpb::StatusResponse, String> {
    let mut maint = MaintenanceClient::new(session.channel.clone())
        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
    match maint
        .status(with_auth(etcdserverpb::StatusRequest {}, session.token()))
        .await
    {
        Ok(resp) => Ok(resp.into_inner()),
        Err(_) => {
            session.refresh().await?;
            sync_shared_conn(shared_slot, session).await;
            let mut maint2 = MaintenanceClient::new(session.channel.clone())
                .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
                .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
            maint2
                .status(with_auth(etcdserverpb::StatusRequest {}, session.token()))
                .await
                .map(tonic::Response::into_inner)
                .map_err(|e| {
                    format!(
                        "{label} Maintenance.Status failed on '{}': {e}",
                        session.endpoint
                    )
                })
        }
    }
}

async fn apply_mutations_with_retry(
    dst_session: &mut ClusterSession,
    lease_shared: &Arc<LeaseKeeperShared>,
    mutations: &[TargetMutation],
) -> Result<(), String> {
    let mut dst_kv = dst_session.kv_client();
    if let Err(err) = apply_target_mutations(&mut dst_kv, mutations, dst_session.token()).await {
        eprintln!("[mirror] target write error ({err}); refreshing target connection/token...");
        dst_session.refresh().await?;
        sync_shared_conn(&lease_shared.dst, dst_session).await;
        let mut dst_kv2 = dst_session.kv_client();
        apply_target_mutations(&mut dst_kv2, mutations, dst_session.token()).await?;
    }
    Ok(())
}

/// Streams a full point-in-time sync from `src_session` into `dst_session` in O(page_size) RAM.
/// When `prune_stale` is true (used after source compaction), also deletes any keys present on
/// target that do not exist in source at the anchored `snap_rev`.
async fn perform_full_sync(
    src_session: &mut ClusterSession,
    dst_session: &mut ClusterSession,
    lease_shared: &Arc<LeaseKeeperShared>,
    page_size: i64,
    prune_stale: bool,
) -> Result<(i64, String, u64, usize), String> {
    for attempt in 0..=MAX_COMPACTION_RESYNCS {
        let status_resp = query_cluster_status(src_session, &lease_shared.src, "source").await?;
        let snap_rev = status_resp.header.as_ref().map_or(1, |h| h.revision).max(1);
        let source_version = status_resp.version;
        let leases_mapped =
            map_active_leases_to_target(src_session, dst_session, lease_shared).await?;

        let mut keys_synced = 0u64;
        let mut start_key = vec![0u8];
        let range_end = vec![0u8];
        let mut compacted_mid_scan = false;

        loop {
            let req = etcdserverpb::RangeRequest {
                key: Bytes::from(start_key.clone()),
                range_end: Bytes::from(range_end.clone()),
                limit: page_size,
                revision: snap_rev,
                sort_order: etcdserverpb::range_request::SortOrder::Ascend as i32,
                sort_target: etcdserverpb::range_request::SortTarget::Key as i32,
                ..Default::default()
            };
            let range_res = src_session
                .kv_client()
                .range(with_auth(req.clone(), src_session.token()))
                .await;
            let resp = match range_res {
                Ok(r) => r.into_inner(),
                Err(st) if is_compacted_status(&st) => {
                    compacted_mid_scan = true;
                    break;
                }
                Err(_) => {
                    src_session.refresh().await?;
                    sync_shared_conn(&lease_shared.src, src_session).await;
                    match src_session
                        .kv_client()
                        .range(with_auth(req, src_session.token()))
                        .await
                    {
                        Ok(r) => r.into_inner(),
                        Err(st) if is_compacted_status(&st) => {
                            compacted_mid_scan = true;
                            break;
                        }
                        Err(e) => return Err(format!("mirror initial Range failed: {e}")),
                    }
                }
            };

            if resp.kvs.is_empty() {
                break;
            }
            let mut last_key: Option<Bytes> = None;
            let mut mutations = Vec::with_capacity(resp.kvs.len());
            for kv in resp.kvs {
                last_key = Some(kv.key.clone());
                let target_lease = if kv.lease != 0 {
                    lease_shared
                        .leases
                        .read()
                        .get(&kv.lease)
                        .map_or(0, |m| m.target_id)
                } else {
                    0
                };
                mutations.push(TargetMutation::Put {
                    key: kv.key,
                    value: kv.value,
                    lease: target_lease,
                });
            }
            apply_mutations_with_retry(dst_session, lease_shared, &mutations).await?;
            keys_synced += mutations.len() as u64;

            if !resp.more {
                break;
            }
            let Some(lk) = last_key else {
                break;
            };
            let mut next = Vec::with_capacity(lk.len() + 1);
            next.extend_from_slice(&lk);
            next.push(0u8);
            start_key = next;
        }

        if compacted_mid_scan {
            if attempt < MAX_COMPACTION_RESYNCS {
                eprintln!(
                    "[mirror] source compacted during full sync at snap_rev={snap_rev}; retrying fresh snapshot ({}/{})...",
                    attempt + 1,
                    MAX_COMPACTION_RESYNCS
                );
                continue;
            }
            return Err(format!(
                "source compacted repeatedly during full sync after {MAX_COMPACTION_RESYNCS} retries"
            ));
        }

        if prune_stale {
            prune_stale_target_keys(src_session, dst_session, lease_shared, snap_rev, page_size)
                .await?;
        }
        return Ok((snap_rev, source_version, keys_synced, leases_mapped));
    }
    Err("source compacted repeatedly during full sync".to_string())
}

/// Streaming O(page_size)-RAM merge diff deleting any key on target absent from source at `snap_rev`.
async fn prune_stale_target_keys(
    src_session: &mut ClusterSession,
    dst_session: &mut ClusterSession,
    lease_shared: &Arc<LeaseKeeperShared>,
    snap_rev: i64,
    page_size: i64,
) -> Result<(), String> {
    let dst_rev = query_source_revision(dst_session.channel.clone(), dst_session.token())
        .await?
        .max(1);
    let mut src_scan = PaginatedKvScanner::with_rev(
        src_session.channel.clone(),
        src_session.token(),
        snap_rev,
        page_size,
        true,
    );
    let mut dst_scan = PaginatedKvScanner::with_rev(
        dst_session.channel.clone(),
        dst_session.token(),
        dst_rev,
        page_size,
        true,
    );

    let mut cur_src = src_scan.next_kv().await?;
    let mut cur_dst = dst_scan.next_kv().await?;
    let mut deletions: Vec<TargetMutation> = Vec::new();

    loop {
        match (&cur_src, &cur_dst) {
            (_, None) => break,
            (None, Some((dk, _))) => {
                deletions.push(TargetMutation::Delete { key: dk.clone() });
                cur_dst = dst_scan.next_kv().await?;
            }
            (Some((sk, _)), Some((dk, _))) => match dk.as_ref().cmp(sk.as_ref()) {
                std::cmp::Ordering::Less => {
                    deletions.push(TargetMutation::Delete { key: dk.clone() });
                    cur_dst = dst_scan.next_kv().await?;
                }
                std::cmp::Ordering::Equal => {
                    cur_src = src_scan.next_kv().await?;
                    cur_dst = dst_scan.next_kv().await?;
                }
                std::cmp::Ordering::Greater => {
                    cur_src = src_scan.next_kv().await?;
                }
            },
        }
        if deletions.len() >= MIRROR_TXN_MAX_OPS {
            apply_mutations_with_retry(dst_session, lease_shared, &deletions).await?;
            deletions.clear();
        }
    }
    if !deletions.is_empty() {
        apply_mutations_with_retry(dst_session, lease_shared, &deletions).await?;
    }
    Ok(())
}

/// Executes full-sync + live incremental Watch mirror + background lease renewal +
/// automatic compaction recovery + strict `lag_revisions == 0` cutover + optional `--verify`.
pub async fn run_mirror(
    opts: MirrorOptions,
    mut shutdown: tokio_watch::Receiver<bool>,
) -> Result<MirrorReport, String> {
    if opts.from_endpoints.is_empty() {
        return Err("--from-endpoints cannot be empty".to_string());
    }
    if opts.to_endpoints.is_empty() {
        return Err("--to-endpoints cannot be empty".to_string());
    }
    install_crypto_provider();

    let page_size = if opts.page_size > 0 {
        opts.page_size
    } else {
        DEFAULT_MIRROR_PAGE_SIZE
    };
    let report_interval = Duration::from_millis(opts.report_interval_ms.max(200));

    // 1. Connect & authenticate to source and target clusters.
    let mut src_session = ClusterSession::connect(
        opts.from_endpoints.clone(),
        opts.from_tls.clone(),
        opts.from_user.clone(),
    )
    .await?;
    let mut dst_session = ClusterSession::connect(
        opts.to_endpoints.clone(),
        opts.to_tls.clone(),
        opts.to_user.clone(),
    )
    .await?;

    let lease_shared = Arc::new(LeaseKeeperShared {
        leases: SyncRwLock::new(FxHashMap::default()),
        src: AsyncRwLock::new((src_session.channel.clone(), src_session.token.clone())),
        dst: AsyncRwLock::new((dst_session.channel.clone(), dst_session.token.clone())),
    });

    // Spawn background target lease renewal task so mapped leases never expire while mirroring!
    let (keeper_stop_tx, keeper_stop_rx) = tokio_watch::channel(false);
    let keeper_handle = spawn_lease_keeper(Arc::clone(&lease_shared), keeper_stop_rx);

    let run_result = run_mirror_inner(
        &opts,
        &mut shutdown,
        &mut src_session,
        &mut dst_session,
        &lease_shared,
        page_size,
        report_interval,
    )
    .await;

    let _ = keeper_stop_tx.send(true);
    let _ = keeper_handle.await;
    run_result
}

async fn run_mirror_inner(
    opts: &MirrorOptions,
    shutdown: &mut tokio_watch::Receiver<bool>,
    src_session: &mut ClusterSession,
    dst_session: &mut ClusterSession,
    lease_shared: &Arc<LeaseKeeperShared>,
    page_size: i64,
    report_interval: Duration,
) -> Result<MirrorReport, String> {
    // 2. Collect optional Auth/RBAC state (imported AFTER initial KV sync so target writes
    //    don't block if Auth wasn't enabled on target yet).
    let (source_auth_enabled, exported_auth, auth_notes) = collect_source_auth(
        src_session.channel.clone(),
        src_session.token(),
        opts.from_user.as_deref(),
        opts.include_auth,
    )
    .await?;

    // 3. Phase 1: Paginated full initial KV sync at `revision = snap_rev` in O(page_size) RAM.
    let phase1_t0 = Instant::now();
    let (snap_rev, source_version, initial_keys_synced, initial_leases_mapped) =
        perform_full_sync(src_session, dst_session, lease_shared, page_size, false).await?;

    // Import Auth/RBAC if requested or active on source; refresh target token if Auth enabled.
    let mut auth_migrated = false;
    if let Some(ref auth_state) = exported_auth {
        import_auth_online(
            dst_session.channel.clone(),
            auth_state,
            opts.from_user.as_deref(),
            dst_session.token(),
        )
        .await?;
        auth_migrated = true;
        if source_auth_enabled {
            let auth_cred = opts.to_user.as_deref().or(opts.from_user.as_deref());
            if let Some(cred) = auth_cred {
                dst_session.user = Some(cred.to_string());
                if let Ok(Some(new_tok)) =
                    authenticate_if_needed(dst_session.channel.clone(), Some(cred)).await
                {
                    dst_session.token = Some(new_tok);
                    sync_shared_conn(&lease_shared.dst, dst_session).await;
                }
            }
        }
    }

    eprintln!(
        "[mirror] phase 1 initial sync complete: snap_rev={snap_rev}, keys={initial_keys_synced}, leases={initial_leases_mapped}, auth_migrated={auth_migrated} ({:.2}s); starting live Watch from rev {}",
        phase1_t0.elapsed().as_secs_f64(),
        snap_rev + 1
    );

    // 4. Phase 2: Continuous incremental Watch streaming from `snap_rev + 1` until cutover.
    let mut last_synced_rev = snap_rev;
    let mut source_latest_rev = snap_rev;
    let mut incremental_puts = 0u64;
    let mut incremental_deletes = 0u64;
    let mut compaction_resyncs = 0u32;
    let mut events_in_window = 0u64;
    let mut last_report = Instant::now();
    let mut last_activity = Instant::now();
    let mut caught_up_once = false;
    let mut cutover_requested = *shutdown.borrow();

    let stop_idle = if opts.stop_after_idle_ms > 0 {
        Some(Duration::from_millis(opts.stop_after_idle_ms))
    } else {
        None
    };

    'reconnect: loop {
        if *shutdown.borrow() {
            cutover_requested = true;
        }
        if cutover_requested {
            // Check if already caught up to source's latest revision before opening a new stream.
            if let Ok(st) = query_cluster_status(src_session, &lease_shared.src, "source").await {
                let cur_rev = st.header.map_or(0, |h| h.revision);
                source_latest_rev = source_latest_rev.max(cur_rev);
                if last_synced_rev >= source_latest_rev {
                    break 'reconnect;
                }
            }
        }

        let mut watch_client = WatchClient::new(src_session.channel.clone())
            .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
            .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
        let (wreq_tx, wreq_rx) = mpsc::channel::<etcdserverpb::WatchRequest>(32);
        let create_req = etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::from_static(&[0]),
                    range_end: Bytes::from_static(&[0]),
                    start_revision: last_synced_rev + 1,
                    progress_notify: true,
                    ..Default::default()
                },
            )),
        };
        if wreq_tx.send(create_req).await.is_err() {
            return Err("failed to initialize watch request channel".into());
        }

        let mut watch_stream = match watch_client
            .watch(with_auth(ReceiverStream::new(wreq_rx), src_session.token()))
            .await
        {
            Ok(resp) => resp.into_inner(),
            Err(e) => {
                if cutover_requested || *shutdown.borrow() {
                    break 'reconnect;
                }
                eprintln!("[mirror] watch connect failed ({e}); reconnecting in 300ms...");
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break 'reconnect;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(300)) => {}
                }
                if src_session.refresh().await.is_ok() {
                    sync_shared_conn(&lease_shared.src, src_session).await;
                }
                continue 'reconnect;
            }
        };

        let mut tick = tokio::time::interval(Duration::from_millis(200));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut cutover_deadline: Option<Instant> = if cutover_requested {
            Some(Instant::now() + CUTOVER_DRAIN_TIMEOUT)
        } else {
            None
        };
        let mut requested_initial_progress = false;

        loop {
            tokio::select! {
                _ = shutdown.changed(), if !cutover_requested => {
                    if *shutdown.borrow() {
                        cutover_requested = true;
                        cutover_deadline = Some(Instant::now() + CUTOVER_DRAIN_TIMEOUT);
                        let _ = wreq_tx.send(etcdserverpb::WatchRequest {
                            request_union: Some(etcdserverpb::watch_request::RequestUnion::ProgressRequest(
                                etcdserverpb::WatchProgressRequest {},
                            )),
                        }).await;
                    }
                }

                _ = tick.tick() => {
                    if !requested_initial_progress {
                        requested_initial_progress = true;
                        let _ = wreq_tx.send(etcdserverpb::WatchRequest {
                            request_union: Some(etcdserverpb::watch_request::RequestUnion::ProgressRequest(
                                etcdserverpb::WatchProgressRequest {},
                            )),
                        }).await;
                    }
                    if let Ok(st) = query_cluster_status(src_session, &lease_shared.src, "source").await {
                        let cur_rev = st.header.map_or(0, |h| h.revision);
                        source_latest_rev = source_latest_rev.max(cur_rev);
                    }
                    let lag = source_latest_rev.saturating_sub(last_synced_rev);
                    if lag == 0 {
                        caught_up_once = true;
                    }

                    if last_report.elapsed() >= report_interval {
                        let secs = last_report.elapsed().as_secs_f64().max(0.001);
                        let rate = events_in_window as f64 / secs;
                        eprintln!(
                            "[mirror] synced_rev={last_synced_rev} source_rev={source_latest_rev} lag_revisions={lag} rate={rate:.1} events/s (puts={incremental_puts}, deletes={incremental_deletes})"
                        );
                        events_in_window = 0;
                        last_report = Instant::now();
                    }

                    if cutover_requested {
                        if lag == 0 || cutover_deadline.is_some_and(|dl| Instant::now() >= dl) {
                            break 'reconnect;
                        }
                    } else if let Some(idle_dur) = stop_idle {
                        if caught_up_once && lag == 0 && last_activity.elapsed() >= idle_dur {
                            if let Ok(st) = query_cluster_status(src_session, &lease_shared.src, "source").await {
                                let cur_rev = st.header.map_or(0, |h| h.revision);
                                source_latest_rev = source_latest_rev.max(cur_rev);
                                if last_synced_rev >= source_latest_rev {
                                    break 'reconnect;
                                }
                            }
                        }
                    }
                }

                maybe_msg = watch_stream.next() => {
                    match maybe_msg {
                        Some(Ok(resp)) => {
                            let hdr_rev = resp.header.as_ref().map_or(0, |h| h.revision);
                            if hdr_rev > source_latest_rev {
                                source_latest_rev = hdr_rev;
                            }
                            if resp.canceled {
                                if resp.compact_revision > 0 {
                                    if compaction_resyncs >= MAX_COMPACTION_RESYNCS {
                                        return Err(format!(
                                            "source cluster compacted past mirror revision {} (compact_revision={}) after {} resyncs",
                                            last_synced_rev + 1,
                                            resp.compact_revision,
                                            compaction_resyncs
                                        ));
                                    }
                                    compaction_resyncs += 1;
                                    eprintln!(
                                        "[mirror] source compacted past rev {} (compact_revision={}); starting automatic resync #{compaction_resyncs}...",
                                        last_synced_rev + 1,
                                        resp.compact_revision
                                    );
                                    let (new_snap_rev, _, resynced_keys, _) = perform_full_sync(
                                        src_session,
                                        dst_session,
                                        lease_shared,
                                        page_size,
                                        true,
                                    )
                                    .await?;
                                    last_synced_rev = new_snap_rev;
                                    source_latest_rev = source_latest_rev.max(new_snap_rev);
                                    last_activity = Instant::now();
                                    eprintln!(
                                        "[mirror] compaction resync #{compaction_resyncs} complete: new_snap_rev={new_snap_rev}, keys={resynced_keys}; resuming Watch from rev {}",
                                        new_snap_rev + 1
                                    );
                                    continue 'reconnect;
                                }
                                eprintln!(
                                    "[mirror] watch canceled ({}); reconnecting from rev {}...",
                                    resp.cancel_reason,
                                    last_synced_rev + 1
                                );
                                if src_session.refresh().await.is_ok() {
                                    sync_shared_conn(&lease_shared.src, src_session).await;
                                }
                                break;
                            }

                            if !resp.events.is_empty() {
                                let mut mutations = Vec::with_capacity(resp.events.len());
                                let mut max_ev_rev = last_synced_rev;
                                for ev in resp.events {
                                    let Some(kv) = ev.kv else { continue };
                                    if kv.mod_revision > max_ev_rev {
                                        max_ev_rev = kv.mod_revision;
                                    }
                                    if ev.r#type == mvccpb::event::EventType::Delete as i32 {
                                        mutations.push(TargetMutation::Delete { key: kv.key });
                                        incremental_deletes += 1;
                                    } else {
                                        let target_lease = resolve_target_lease(
                                            kv.lease,
                                            lease_shared,
                                            src_session,
                                            dst_session,
                                        )
                                        .await;
                                        mutations.push(TargetMutation::Put {
                                            key: kv.key,
                                            value: kv.value,
                                            lease: target_lease,
                                        });
                                        incremental_puts += 1;
                                    }
                                }
                                let n_ev = mutations.len() as u64;
                                apply_mutations_with_retry(dst_session, lease_shared, &mutations).await?;
                                last_synced_rev = last_synced_rev.max(max_ev_rev);
                                events_in_window += n_ev;
                                last_activity = Instant::now();
                            } else if !resp.created && hdr_rev > last_synced_rev {
                                // Empty non-create response is an explicit progress notification
                                // proving all revisions <= hdr_rev have been delivered!
                                last_synced_rev = hdr_rev;
                                caught_up_once = true;
                                if cutover_requested && last_synced_rev >= source_latest_rev {
                                    break 'reconnect;
                                }
                            }
                        }
                        Some(Err(st)) => {
                            if cutover_requested || *shutdown.borrow() {
                                break 'reconnect;
                            }
                            eprintln!(
                                "[mirror] watch stream error ({st}); refreshing source and reconnecting from rev {}...",
                                last_synced_rev + 1
                            );
                            tokio::select! {
                                _ = shutdown.changed() => {
                                    if *shutdown.borrow() {
                                        break 'reconnect;
                                    }
                                }
                                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                            }
                            if src_session.refresh().await.is_ok() {
                                sync_shared_conn(&lease_shared.src, src_session).await;
                            }
                            break;
                        }
                        None => {
                            if cutover_requested || *shutdown.borrow() {
                                break 'reconnect;
                            }
                            eprintln!(
                                "[mirror] watch stream closed; refreshing source and reconnecting from rev {}...",
                                last_synced_rev + 1
                            );
                            tokio::select! {
                                _ = shutdown.changed() => {
                                    if *shutdown.borrow() {
                                        break 'reconnect;
                                    }
                                }
                                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                            }
                            if src_session.refresh().await.is_ok() {
                                sync_shared_conn(&lease_shared.src, src_session).await;
                            }
                            break;
                        }
                    }
                }
            }
        }
    }

    // 5. Strict cutover barrier: confirm `lag_revisions == 0` against source's authoritative revision!
    let final_src_status = query_cluster_status(src_session, &lease_shared.src, "source")
        .await
        .map_err(|e| {
            format!("cutover failed: unable to confirm source revision (lag unknown): {e}")
        })?;
    let final_src_rev = final_src_status
        .header
        .map_or(source_latest_rev, |h| h.revision)
        .max(source_latest_rev);
    let final_lag = final_src_rev.saturating_sub(last_synced_rev);
    if final_lag > 0 {
        return Err(format!(
            "cutover incomplete: target lags source by {final_lag} revisions (synced_rev={last_synced_rev}, source_rev={final_src_rev}); quiesce source writes or extend cutover window before switching traffic"
        ));
    }

    let target_revision = query_cluster_status(dst_session, &lease_shared.dst, "target")
        .await
        .ok()
        .and_then(|s| s.header.map(|h| h.revision))
        .unwrap_or(0);

    eprintln!(
        "[mirror] cutover sync complete: synced_rev={last_synced_rev} source_rev={final_src_rev} target_rev={target_revision} lag_revisions=0 compaction_resyncs={compaction_resyncs} (initial_keys={initial_keys_synced}, inc_puts={incremental_puts}, inc_deletes={incremental_deletes})"
    );
    if target_revision != last_synced_rev {
        eprintln!(
            "[mirror] note: online mirror assigns target MVCC revision {target_revision} (source={last_synced_rev}); for Kubernetes control planes, restart kube-apiserver watch caches on cutover or use offline `kvoxutl migrate --out` + `kvoxutl snapshot restore` to preserve exact resourceVersion numbers"
        );
    }

    // 6. Phase 3: Optional streaming bidirectional full-KV byte-exact verification (`--verify`).
    let (verified, verified_key_count, verified_sha256_hex) = if opts.verify {
        let (cnt, hex) = verify_clusters_identical(
            src_session.channel.clone(),
            src_session.token(),
            dst_session.channel.clone(),
            dst_session.token(),
            page_size,
        )
        .await?;
        eprintln!(
            "[mirror] verification PASSED: 100% byte-exact match across {cnt} keys (sha256={hex})"
        );
        (true, cnt, hex)
    } else {
        (false, 0, String::new())
    };

    Ok(MirrorReport {
        source_endpoint: src_session.endpoint.clone(),
        target_endpoint: dst_session.endpoint.clone(),
        source_version,
        snap_revision: snap_rev,
        last_synced_revision: last_synced_rev,
        target_revision,
        lag_revisions: 0,
        compaction_resyncs,
        initial_keys_synced,
        initial_leases_mapped,
        incremental_puts,
        incremental_deletes,
        auth_migrated,
        auth_notes,
        verified,
        verified_key_count,
        verified_sha256_hex,
    })
}

async fn query_source_revision(ch: Channel, token: Option<&str>) -> Result<i64, String> {
    let mut maint = MaintenanceClient::new(ch)
        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
    let resp = maint
        .status(with_auth(etcdserverpb::StatusRequest {}, token))
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    Ok(resp.header.map_or(0, |h| h.revision))
}

async fn resolve_target_lease(
    src_lease: i64,
    lease_shared: &Arc<LeaseKeeperShared>,
    src_session: &ClusterSession,
    dst_session: &mut ClusterSession,
) -> i64 {
    if src_lease == 0 {
        return 0;
    }
    if let Some(mapped) = lease_shared.leases.read().get(&src_lease) {
        return mapped.target_id;
    }
    let mut src_lc = src_session.lease_client();
    let ttl = match src_lc
        .lease_time_to_live(with_auth(
            etcdserverpb::LeaseTimeToLiveRequest {
                id: src_lease,
                keys: false,
            },
            src_session.token(),
        ))
        .await
    {
        Ok(r) => r.into_inner().ttl,
        Err(_) => return 0,
    };
    if ttl <= 0 {
        return 0;
    }
    let mut dst_lc = dst_session.lease_client();
    let grant_res = dst_lc
        .lease_grant(with_auth(
            etcdserverpb::LeaseGrantRequest {
                ttl: ttl.max(1),
                id: 0,
            },
            dst_session.token(),
        ))
        .await;
    let granted = match grant_res {
        Ok(r) => Ok(r),
        Err(_) => {
            if dst_session.refresh().await.is_ok() {
                sync_shared_conn(&lease_shared.dst, dst_session).await;
                dst_session
                    .lease_client()
                    .lease_grant(with_auth(
                        etcdserverpb::LeaseGrantRequest {
                            ttl: ttl.max(1),
                            id: 0,
                        },
                        dst_session.token(),
                    ))
                    .await
            } else {
                return 0;
            }
        }
    };
    match granted {
        Ok(r) => {
            let new_id = r.into_inner().id;
            lease_shared.leases.write().insert(
                src_lease,
                MappedLease {
                    target_id: new_id,
                    ttl: ttl.max(1),
                    last_renewed: Instant::now(),
                },
            );
            new_id
        }
        Err(_) => 0,
    }
}

/// Applies an ordered list of mutations to target `kvox`, batching non-duplicate small
/// operations into `Txn` requests and sending large (`> 1 MiB`) puts individually.
async fn apply_target_mutations(
    dst_kv: &mut KvClient<Channel>,
    mutations: &[TargetMutation],
    token: Option<&str>,
) -> Result<(), String> {
    let mut batch: Vec<etcdserverpb::RequestOp> = Vec::with_capacity(MIRROR_TXN_MAX_OPS);
    let mut batch_keys: FxHashSet<Bytes> = FxHashSet::default();
    let mut batch_bytes = 0usize;

    async fn flush(
        client: &mut KvClient<Channel>,
        ops: &mut Vec<etcdserverpb::RequestOp>,
        keys: &mut FxHashSet<Bytes>,
        bytes: &mut usize,
        tok: Option<&str>,
    ) -> Result<(), String> {
        if ops.is_empty() {
            return Ok(());
        }
        let taken = std::mem::take(ops);
        keys.clear();
        *bytes = 0;
        let txn = etcdserverpb::TxnRequest {
            compare: Vec::new(),
            success: taken,
            failure: Vec::new(),
        };
        client
            .txn(with_auth(txn, tok))
            .await
            .map_err(|e| format!("target Txn failed: {e}"))?;
        Ok(())
    }

    for m in mutations {
        match m {
            TargetMutation::Put { key, value, lease } => {
                let sz = key.len() + value.len() + 64;
                if sz > LARGE_PUT_THRESHOLD {
                    flush(dst_kv, &mut batch, &mut batch_keys, &mut batch_bytes, token).await?;
                    dst_kv
                        .put(with_auth(
                            etcdserverpb::PutRequest {
                                key: key.clone(),
                                value: value.clone(),
                                lease: *lease,
                                ..Default::default()
                            },
                            token,
                        ))
                        .await
                        .map_err(|e| format!("target large Put failed: {e}"))?;
                    continue;
                }
                if batch.len() >= MIRROR_TXN_MAX_OPS
                    || batch_bytes + sz > MIRROR_TXN_MAX_BYTES
                    || batch_keys.contains(key)
                {
                    flush(dst_kv, &mut batch, &mut batch_keys, &mut batch_bytes, token).await?;
                }
                batch_keys.insert(key.clone());
                batch_bytes += sz;
                batch.push(etcdserverpb::RequestOp {
                    request: Some(etcdserverpb::request_op::Request::RequestPut(
                        etcdserverpb::PutRequest {
                            key: key.clone(),
                            value: value.clone(),
                            lease: *lease,
                            ..Default::default()
                        },
                    )),
                });
            }
            TargetMutation::Delete { key } => {
                let sz = key.len() + 32;
                if batch.len() >= MIRROR_TXN_MAX_OPS
                    || batch_bytes + sz > MIRROR_TXN_MAX_BYTES
                    || batch_keys.contains(key)
                {
                    flush(dst_kv, &mut batch, &mut batch_keys, &mut batch_bytes, token).await?;
                }
                batch_keys.insert(key.clone());
                batch_bytes += sz;
                batch.push(etcdserverpb::RequestOp {
                    request: Some(etcdserverpb::request_op::Request::RequestDeleteRange(
                        etcdserverpb::DeleteRangeRequest {
                            key: key.clone(),
                            range_end: Bytes::new(),
                            prev_kv: false,
                        },
                    )),
                });
            }
        }
    }

    flush(dst_kv, &mut batch, &mut batch_keys, &mut batch_bytes, token).await
}

struct PaginatedKvScanner {
    client: KvClient<Channel>,
    token: Option<String>,
    pin_rev: i64,
    page_size: i64,
    keys_only: bool,
    next_key: Vec<u8>,
    done: bool,
    buf: std::collections::VecDeque<(Bytes, Bytes)>,
}

impl PaginatedKvScanner {
    async fn new(ch: Channel, token: Option<&str>, page_size: i64) -> Result<Self, String> {
        let rev = query_source_revision(ch.clone(), token).await?.max(1);
        Ok(Self::with_rev(ch, token, rev, page_size, false))
    }

    fn with_rev(
        ch: Channel,
        token: Option<&str>,
        pin_rev: i64,
        page_size: i64,
        keys_only: bool,
    ) -> Self {
        let client = KvClient::new(ch)
            .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
            .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
        Self {
            client,
            token: token.map(ToOwned::to_owned),
            pin_rev,
            page_size: page_size.max(1),
            keys_only,
            next_key: vec![0u8],
            done: false,
            buf: std::collections::VecDeque::new(),
        }
    }

    async fn next_kv(&mut self) -> Result<Option<(Bytes, Bytes)>, String> {
        if let Some(item) = self.buf.pop_front() {
            return Ok(Some(item));
        }
        if self.done {
            return Ok(None);
        }
        let req = etcdserverpb::RangeRequest {
            key: Bytes::from(self.next_key.clone()),
            range_end: Bytes::from_static(&[0]),
            limit: self.page_size,
            revision: self.pin_rev,
            sort_order: etcdserverpb::range_request::SortOrder::Ascend as i32,
            sort_target: etcdserverpb::range_request::SortTarget::Key as i32,
            keys_only: self.keys_only,
            ..Default::default()
        };
        let resp = self
            .client
            .range(with_auth(req, self.token.as_deref()))
            .await
            .map_err(|e| format!("verify Range failed: {e}"))?
            .into_inner();
        if resp.kvs.is_empty() {
            self.done = true;
            return Ok(None);
        }
        let mut last_key = Bytes::new();
        for kv in resp.kvs {
            last_key = kv.key.clone();
            self.buf.push_back((kv.key, kv.value));
        }
        if !resp.more {
            self.done = true;
        } else {
            let mut next = Vec::with_capacity(last_key.len() + 1);
            next.extend_from_slice(&last_key);
            next.push(0u8);
            self.next_key = next;
        }
        Ok(self.buf.pop_front())
    }
}

/// Streaming O(page_size) bidirectional byte-exact KV verification between source and target.
pub async fn verify_clusters_identical(
    src_ch: Channel,
    from_token: Option<&str>,
    dst_ch: Channel,
    to_token: Option<&str>,
    page_size: i64,
) -> Result<(u64, String), String> {
    let mut src = PaginatedKvScanner::new(src_ch, from_token, page_size).await?;
    let mut dst = PaginatedKvScanner::new(dst_ch, to_token, page_size).await?;

    let mut hasher = Sha256::new();
    let mut count = 0u64;

    loop {
        match (src.next_kv().await?, dst.next_kv().await?) {
            (None, None) => break,
            (Some((sk, _)), None) => {
                return Err(format!(
                    "verification mismatch after {count} keys: source has extra key '{}'",
                    String::from_utf8_lossy(&sk)
                ));
            }
            (None, Some((dk, _))) => {
                return Err(format!(
                    "verification mismatch after {count} keys: target has extra key '{}'",
                    String::from_utf8_lossy(&dk)
                ));
            }
            (Some((sk, sv)), Some((dk, dv))) => {
                if sk != dk {
                    return Err(format!(
                        "verification key mismatch at index {count}: source='{}' vs target='{}'",
                        String::from_utf8_lossy(&sk),
                        String::from_utf8_lossy(&dk)
                    ));
                }
                if sv != dv {
                    return Err(format!(
                        "verification value mismatch for key '{}': source_len={} vs target_len={}",
                        String::from_utf8_lossy(&sk),
                        sv.len(),
                        dv.len()
                    ));
                }
                hasher.update((sk.len() as u64).to_le_bytes());
                hasher.update(&sk);
                hasher.update((sv.len() as u64).to_le_bytes());
                hasher.update(&sv);
                count += 1;
            }
        }
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok((count, hex))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PeerSpec, ServerConfig};
    use kvox_mvcc::{DeleteRangeCmd, PutCmd, StateMachineCommand};
    use kvox_storage::SyncMode;
    use tokio::net::TcpListener;

    async fn start_single_node(
        dir: std::path::PathBuf,
        name: &str,
        sd_rx: tokio_watch::Receiver<bool>,
    ) -> (
        std::net::SocketAddr,
        std::sync::Arc<crate::KvoxNode>,
        tokio::task::JoinHandle<()>,
    ) {
        let p_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind p");
        let peer_addr = p_sock.local_addr().expect("p addr");
        drop(p_sock);
        let c_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind c");
        let client_addr = c_sock.local_addr().expect("c addr");
        drop(c_sock);

        let cfg = ServerConfig {
            node_id: 1,
            name: name.into(),
            cluster_id: 1,
            listen_client_addr: client_addr,
            listen_peer_addr: peer_addr,
            data_dir: dir,
            peers: vec![PeerSpec {
                id: 1,
                name: name.into(),
                peer_addr: peer_addr.into(),
                client_addr: client_addr.into(),
            }],
            wal_sync_mode: SyncMode::None,
            wal_segment_size: 4 * 1024 * 1024,
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            heartbeat_interval_ms: 30,
            snapshot_entries: 0,
            quota_backend_bytes: -1,
            ..ServerConfig::default()
        };
        let node = crate::KvoxNode::start(cfg, sd_rx.clone()).expect("start node");
        let srv_node = std::sync::Arc::clone(&node);
        let task = tokio::spawn(async move {
            let _ = crate::h2grpc::serve_h2_grpc(client_addr, srv_node, None, sd_rx).await;
        });
        for _ in 0..50 {
            if node.is_leader() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(node.is_leader());
        (client_addr, node, task)
    }

    #[tokio::test]
    async fn test_mirror_live_continuous_writes_deletes_large_obj_and_verify() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (sd_tx, sd_rx) = tokio_watch::channel(false);
        let (src_addr, src_node, src_task) =
            start_single_node(tmp.path().join("src"), "src", sd_rx.clone()).await;
        let (dst_addr, _dst_node, dst_task) =
            start_single_node(tmp.path().join("dst"), "dst", sd_rx.clone()).await;

        // Seed 40 initial keys including a 1.5 MiB large object and leased key.
        src_node
            .propose(StateMachineCommand::LeaseGrant { id: 77, ttl: 60 })
            .await
            .expect("lease");
        for i in 0..40u32 {
            let val = if i == 17 {
                Bytes::from(vec![b'X'; 1_500_000])
            } else {
                Bytes::from(format!("init-val-{i:03}"))
            };
            src_node
                .propose(StateMachineCommand::Put(PutCmd {
                    key: Bytes::from(format!("svc/k-{i:03}")),
                    value: val,
                    lease: if i == 5 { 77 } else { 0 },
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                }))
                .await
                .expect("seed put");
        }

        // Launch live mirror concurrently with ongoing mutations on source!
        let (mirror_sd_tx, mirror_sd_rx) = tokio_watch::channel(false);
        let mirror_handle = tokio::spawn(run_mirror(
            MirrorOptions {
                from_endpoints: vec![format!("http://{src_addr}")],
                from_tls: TlsConfig::default(),
                from_user: None,
                to_endpoints: vec![format!("http://{dst_addr}")],
                to_tls: TlsConfig::default(),
                to_user: None,
                include_auth: false,
                verify: true,
                page_size: 11,
                report_interval_ms: 500,
                stop_after_idle_ms: 0,
            },
            mirror_sd_rx,
        ));

        // Continuously write overwrites, new keys, duplicate updates, and deletes while mirroring!
        tokio::time::sleep(Duration::from_millis(80)).await;
        for i in 0..60u32 {
            src_node
                .propose(StateMachineCommand::Put(PutCmd {
                    key: Bytes::from(format!("svc/live-{:03}", i % 25)),
                    value: Bytes::from(format!("live-gen-{i}")),
                    lease: 0,
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                }))
                .await
                .expect("live put");
            if i % 7 == 0 {
                src_node
                    .propose(StateMachineCommand::DeleteRange(DeleteRangeCmd {
                        key: Bytes::from(format!("svc/k-{:03}", i % 15)),
                        range_end: Bytes::new(),
                        prev_kv: false,
                    }))
                    .await
                    .expect("live del");
            }
            if i % 10 == 0 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        }

        // Trigger graceful cutover + bidirectional `--verify`!
        let _ = mirror_sd_tx.send(true);
        let rep = mirror_handle
            .await
            .expect("join mirror")
            .expect("mirror ok");
        assert!(rep.verified);
        assert_eq!(rep.initial_keys_synced, 40);
        assert!(rep.incremental_puts > 0);
        assert!(rep.incremental_deletes > 0);
        assert!(rep.verified_key_count >= 50);
        assert_eq!(rep.verified_sha256_hex.len(), 64);

        let _ = sd_tx.send(true);
        let _ = src_task.await;
        let _ = dst_task.await;
    }

    #[tokio::test]
    async fn test_p1_mirror_renews_target_leases_and_recovers_from_compaction() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use tokio::net::TcpStream;

        let tmp = tempfile::tempdir().expect("tempdir");
        let (sd_tx, sd_rx) = tokio_watch::channel(false);
        let (src_addr, src_node, src_task) =
            start_single_node(tmp.path().join("src"), "src", sd_rx.clone()).await;
        let (dst_addr, dst_node, dst_task) =
            start_single_node(tmp.path().join("dst"), "dst", sd_rx.clone()).await;

        // Controllable TCP forwarder in front of `src_addr` so we can simulate a brief
        // network drop during which source advances + compacts past the watched revision.
        let fwd_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fwd");
        let fwd_addr = fwd_listener.local_addr().expect("fwd addr");
        let (drop_tx, drop_rx) = tokio_watch::channel(0u64);
        let paused = Arc::new(AtomicBool::new(false));
        let paused_srv = Arc::clone(&paused);
        let mut fwd_sd = sd_rx.clone();
        let fwd_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = fwd_sd.changed() => break,
                    accept_res = fwd_listener.accept() => {
                        let Ok((mut inbound, _)) = accept_res else { break };
                        if paused_srv.load(Ordering::Acquire) {
                            drop(inbound);
                            continue;
                        }
                        let mut my_drop = drop_rx.clone();
                        let _ = *my_drop.borrow_and_update();
                        tokio::spawn(async move {
                            let Ok(mut outbound) = TcpStream::connect(src_addr).await else { return };
                            tokio::select! {
                                _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                                _ = my_drop.changed() => {}
                            }
                        });
                    }
                }
            }
        });

        // Grant a short 2s lease on source and keep it alive continuously on source.
        src_node
            .propose(StateMachineCommand::LeaseGrant { id: 505, ttl: 2 })
            .await
            .expect("lease grant");
        src_node
            .propose(StateMachineCommand::Put(PutCmd {
                key: Bytes::from_static(b"leased/keepalive"),
                value: Bytes::from_static(b"must-survive"),
                lease: 505,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .await
            .expect("put leased");
        src_node
            .propose(StateMachineCommand::Put(PutCmd {
                key: Bytes::from_static(b"stale/to-delete"),
                value: Bytes::from_static(b"bye"),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .await
            .expect("put stale");

        // Keep source lease 505 alive in background so it never expires on source.
        let src_node_keep = Arc::clone(&src_node);
        let mut keep_sd = sd_rx.clone();
        let src_keep_task = tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_millis(400));
            loop {
                tokio::select! {
                    _ = keep_sd.changed() => break,
                    _ = iv.tick() => {
                        let _ = src_node_keep.lease_tracker.keep_alive(505);
                    }
                }
            }
        });

        let (mirror_sd_tx, mirror_sd_rx) = tokio_watch::channel(false);
        let mirror_handle = tokio::spawn(run_mirror(
            MirrorOptions {
                from_endpoints: vec![format!("http://{fwd_addr}")],
                from_tls: TlsConfig::default(),
                from_user: None,
                to_endpoints: vec![format!("http://{dst_addr}")],
                to_tls: TlsConfig::default(),
                to_user: None,
                include_auth: false,
                verify: true,
                page_size: 10,
                report_interval_ms: 500,
                stop_after_idle_ms: 0,
            },
            mirror_sd_rx,
        ));

        // Wait for Phase 1 initial sync + Watch establishment.
        tokio::time::sleep(Duration::from_millis(400)).await;

        // Pause forwarder & sever existing source TCP connections, then advance source
        // (including deleting `stale/to-delete`) and compact past mirror's last_synced_rev!
        paused.store(true, Ordering::Release);
        let _ = drop_tx.send(1);
        tokio::time::sleep(Duration::from_millis(100)).await;

        src_node
            .propose(StateMachineCommand::DeleteRange(DeleteRangeCmd {
                key: Bytes::from_static(b"stale/to-delete"),
                range_end: Bytes::new(),
                prev_kv: false,
            }))
            .await
            .expect("delete stale");
        for i in 0..5u32 {
            src_node
                .propose(StateMachineCommand::Put(PutCmd {
                    key: Bytes::from(format!("post-compact/k-{i}")),
                    value: Bytes::from(format!("v-{i}")),
                    lease: 0,
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                }))
                .await
                .expect("post-compact put");
        }
        let compact_target = src_node.mvcc.current_revision();
        src_node
            .propose(StateMachineCommand::Compact {
                revision: compact_target,
            })
            .await
            .expect("compact source");

        // Resume forwarder so mirror reconnects Watch and encounters `compact_revision > 0`.
        paused.store(false, Ordering::Release);

        // Wait beyond the 2-second lease TTL so target lease MUST have been actively renewed!
        tokio::time::sleep(Duration::from_millis(2600)).await;

        // Trigger cutover & verify 100% byte-exact match including leased key survival
        // and pruned `stale/to-delete`!
        let _ = mirror_sd_tx.send(true);
        let rep = mirror_handle
            .await
            .expect("join mirror")
            .expect("mirror should survive compaction and renew target leases");
        assert_eq!(rep.lag_revisions, 0);
        assert!(
            rep.compaction_resyncs >= 1,
            "expected at least 1 automatic compaction resync"
        );
        assert!(rep.verified);

        let dst_leased = dst_node
            .mvcc
            .range(&kvox_mvcc::RangeCmd {
                key: Bytes::from_static(b"leased/keepalive"),
                range_end: Bytes::new(),
                limit: 0,
                revision: 0,
                sort_order: 0,
                sort_target: 0,
                keys_only: false,
                count_only: false,
                min_mod_revision: 0,
                max_mod_revision: 0,
                min_create_revision: 0,
                max_create_revision: 0,
            })
            .expect("dst range");
        assert_eq!(
            dst_leased.kvs.len(),
            1,
            "mapped target lease must be kept alive in background and NOT expire"
        );
        assert_ne!(dst_leased.kvs[0].lease, 0);

        let _ = sd_tx.send(true);
        let _ = src_keep_task.await;
        let _ = fwd_task.await;
        let _ = src_task.await;
        let _ = dst_task.await;
    }

    #[tokio::test]
    async fn test_p1_mirror_cutover_rejects_nonzero_lag_when_source_unreachable() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::net::TcpStream;

        let tmp = tempfile::tempdir().expect("tempdir");
        let (sd_tx, sd_rx) = tokio_watch::channel(false);
        let (src_addr, src_node, src_task) =
            start_single_node(tmp.path().join("src"), "src", sd_rx.clone()).await;
        let (dst_addr, _dst_node, dst_task) =
            start_single_node(tmp.path().join("dst"), "dst", sd_rx.clone()).await;

        let fwd_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fwd");
        let fwd_addr = fwd_listener.local_addr().expect("fwd addr");
        let (drop_tx, drop_rx) = tokio_watch::channel(0u64);
        let paused = Arc::new(AtomicBool::new(false));
        let paused_srv = Arc::clone(&paused);
        let mut fwd_sd = sd_rx.clone();
        let fwd_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = fwd_sd.changed() => break,
                    accept_res = fwd_listener.accept() => {
                        let Ok((mut inbound, _)) = accept_res else { break };
                        if paused_srv.load(Ordering::Acquire) {
                            drop(inbound);
                            continue;
                        }
                        let mut my_drop = drop_rx.clone();
                        let _ = *my_drop.borrow_and_update();
                        tokio::spawn(async move {
                            let Ok(mut outbound) = TcpStream::connect(src_addr).await else { return };
                            tokio::select! {
                                _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                                _ = my_drop.changed() => {}
                            }
                        });
                    }
                }
            }
        });

        src_node
            .propose(StateMachineCommand::Put(PutCmd {
                key: Bytes::from_static(b"k/init"),
                value: Bytes::from_static(b"v0"),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .await
            .expect("seed");

        let (mirror_sd_tx, mirror_sd_rx) = tokio_watch::channel(false);
        let mirror_handle = tokio::spawn(run_mirror(
            MirrorOptions {
                from_endpoints: vec![format!("http://{fwd_addr}")],
                from_tls: TlsConfig::default(),
                from_user: None,
                to_endpoints: vec![format!("http://{dst_addr}")],
                to_tls: TlsConfig::default(),
                to_user: None,
                include_auth: false,
                verify: false,
                page_size: 10,
                report_interval_ms: 500,
                stop_after_idle_ms: 0,
            },
            mirror_sd_rx,
        ));

        tokio::time::sleep(Duration::from_millis(300)).await;

        // Partition source completely, write new keys on source, then request cutover:
        // mirror MUST refuse to claim success when it cannot confirm lag_revisions == 0!
        paused.store(true, Ordering::Release);
        let _ = drop_tx.send(1);
        src_node
            .propose(StateMachineCommand::Put(PutCmd {
                key: Bytes::from_static(b"k/unsynced"),
                value: Bytes::from_static(b"missed"),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .await
            .expect("unsynced put");
        let _ = mirror_sd_tx.send(true);

        let res = mirror_handle.await.expect("join");
        assert!(
            res.is_err(),
            "cutover MUST fail if lag_revisions == 0 cannot be confirmed"
        );

        let _ = sd_tx.send(true);
        let _ = fwd_task.await;
        let _ = src_task.await;
        let _ = dst_task.await;
    }
}
