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
use std::time::{Duration, Instant};

use bytes::Bytes;
use kvox_proto::etcdserverpb;
use kvox_proto::etcdserverpb::kv_client::KvClient;
use kvox_proto::etcdserverpb::lease_client::LeaseClient;
use kvox_proto::etcdserverpb::maintenance_client::MaintenanceClient;
use kvox_proto::etcdserverpb::watch_client::WatchClient;
use kvox_proto::mvccpb;
use rustc_hash::{FxHashMap, FxHashSet};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch as tokio_watch};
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

/// Executes full-sync + live incremental Watch mirror + optional bidirectional `--verify`.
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
    let (source_endpoint, mut src_ch) =
        connect_first_healthy(&opts.from_endpoints, &opts.from_tls).await?;
    let mut from_token = authenticate_if_needed(src_ch.clone(), opts.from_user.as_deref()).await?;

    let (target_endpoint, mut dst_ch) =
        connect_first_healthy(&opts.to_endpoints, &opts.to_tls).await?;
    let mut to_token = authenticate_if_needed(dst_ch.clone(), opts.to_user.as_deref()).await?;

    // 2. Anchor consistent snapshot revision on source.
    let mut src_maint = MaintenanceClient::new(src_ch.clone())
        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
    let status_resp = src_maint
        .status(with_auth(
            etcdserverpb::StatusRequest {},
            from_token.as_deref(),
        ))
        .await
        .map_err(|e| format!("source Maintenance.Status failed on '{source_endpoint}': {e}"))?
        .into_inner();
    let snap_rev = status_resp.header.as_ref().map_or(1, |h| h.revision).max(1);
    let source_version = status_resp.version;

    // 3. Map active leases from source -> target so leased keys preserve expiration behavior.
    let active_leases = collect_active_leases(src_ch.clone(), from_token.as_deref()).await;
    let mut lease_map: FxHashMap<i64, i64> = FxHashMap::default();
    let mut dst_lease = LeaseClient::new(dst_ch.clone())
        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
    for (src_id, remaining_ttl) in &active_leases {
        if *remaining_ttl > 0 {
            if let Ok(resp) = dst_lease
                .lease_grant(with_auth(
                    etcdserverpb::LeaseGrantRequest {
                        ttl: (*remaining_ttl).max(1),
                        id: 0,
                    },
                    to_token.as_deref(),
                ))
                .await
            {
                lease_map.insert(*src_id, resp.into_inner().id);
            }
        }
    }
    let initial_leases_mapped = lease_map.len();

    // 4. Collect optional Auth/RBAC state (imported AFTER initial KV sync so target writes
    //    don't block if Auth wasn't enabled on target yet).
    let (source_auth_enabled, exported_auth, auth_notes) = collect_source_auth(
        src_ch.clone(),
        from_token.as_deref(),
        opts.from_user.as_deref(),
        opts.include_auth,
    )
    .await?;

    // 5. Phase 1: Paginated full initial KV sync at `revision = snap_rev` in O(page_size) RAM.
    let mut src_kv = KvClient::new(src_ch.clone())
        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
    let mut dst_kv = KvClient::new(dst_ch.clone())
        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);

    let mut initial_keys_synced = 0u64;
    let mut start_key = vec![0u8];
    let range_end = vec![0u8];
    let phase1_t0 = Instant::now();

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
        let resp = src_kv
            .range(with_auth(req, from_token.as_deref()))
            .await
            .map_err(|e| format!("mirror initial Range failed: {e}"))?
            .into_inner();
        if resp.kvs.is_empty() {
            break;
        }
        let mut last_key: Option<Bytes> = None;
        let mut mutations = Vec::with_capacity(resp.kvs.len());
        for kv in resp.kvs {
            last_key = Some(kv.key.clone());
            let target_lease = if kv.lease != 0 {
                lease_map.get(&kv.lease).copied().unwrap_or(0)
            } else {
                0
            };
            mutations.push(TargetMutation::Put {
                key: kv.key,
                value: kv.value,
                lease: target_lease,
            });
        }
        apply_target_mutations(&mut dst_kv, &mutations, to_token.as_deref()).await?;
        initial_keys_synced += mutations.len() as u64;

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

    // Import Auth/RBAC if requested or active on source; refresh target token if Auth enabled.
    let mut auth_migrated = false;
    if let Some(ref auth_state) = exported_auth {
        import_auth_online(
            dst_ch.clone(),
            auth_state,
            opts.from_user.as_deref(),
            to_token.as_deref(),
        )
        .await?;
        auth_migrated = true;
        if source_auth_enabled {
            let auth_cred = opts.to_user.as_deref().or(opts.from_user.as_deref());
            if let Ok(Some(new_tok)) = authenticate_if_needed(dst_ch.clone(), auth_cred).await {
                to_token = Some(new_tok);
            }
        }
    }

    eprintln!(
        "[mirror] phase 1 initial sync complete: snap_rev={snap_rev}, keys={initial_keys_synced}, leases={initial_leases_mapped}, auth_migrated={auth_migrated} ({:.2}s); starting live Watch from rev {}",
        phase1_t0.elapsed().as_secs_f64(),
        snap_rev + 1
    );

    // 6. Phase 2: Continuous incremental Watch streaming from `snap_rev + 1` until cutover.
    let mut last_synced_rev = snap_rev;
    let mut source_latest_rev = snap_rev;
    let mut incremental_puts = 0u64;
    let mut incremental_deletes = 0u64;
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
        if cutover_requested {
            // Perform one quick catch-up check up to source's latest revision before exit.
            if let Ok(cur_rev) = query_source_revision(src_ch.clone(), from_token.as_deref()).await
            {
                source_latest_rev = source_latest_rev.max(cur_rev);
                if last_synced_rev >= source_latest_rev {
                    break 'reconnect;
                }
            } else {
                break 'reconnect;
            }
        }

        let mut watch_client = WatchClient::new(src_ch.clone())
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
            .watch(with_auth(
                ReceiverStream::new(wreq_rx),
                from_token.as_deref(),
            ))
            .await
        {
            Ok(resp) => resp.into_inner(),
            Err(e) => {
                if cutover_requested {
                    break 'reconnect;
                }
                eprintln!("[mirror] watch connect failed ({e}); reconnecting in 300ms...");
                tokio::time::sleep(Duration::from_millis(300)).await;
                if let Ok((_, new_src)) =
                    connect_first_healthy(&opts.from_endpoints, &opts.from_tls).await
                {
                    src_ch = new_src;
                    if let Ok(tok) =
                        authenticate_if_needed(src_ch.clone(), opts.from_user.as_deref()).await
                    {
                        from_token = tok;
                    }
                }
                continue 'reconnect;
            }
        };

        let mut tick = tokio::time::interval(Duration::from_millis(200));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut cutover_deadline: Option<Instant> = if cutover_requested {
            Some(Instant::now() + Duration::from_secs(2))
        } else {
            None
        };
        let mut requested_initial_progress = false;

        loop {
            tokio::select! {
                _ = shutdown.changed(), if !cutover_requested => {
                    if *shutdown.borrow() {
                        cutover_requested = true;
                        cutover_deadline = Some(Instant::now() + Duration::from_secs(2));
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
                    if let Ok(cur_rev) = query_source_revision(src_ch.clone(), from_token.as_deref()).await {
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
                            // One final progress barrier check to guarantee lag == 0.
                            if let Ok(cur_rev) = query_source_revision(src_ch.clone(), from_token.as_deref()).await {
                                source_latest_rev = source_latest_rev.max(cur_rev);
                                if last_synced_rev >= source_latest_rev {
                                    break 'reconnect;
                                }
                            } else {
                                break 'reconnect;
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
                                    return Err(format!(
                                        "source cluster compacted past mirror revision {} (compact_revision={}); re-run mirror",
                                        last_synced_rev + 1,
                                        resp.compact_revision
                                    ));
                                }
                                eprintln!(
                                    "[mirror] watch canceled ({}); reconnecting from rev {}...",
                                    resp.cancel_reason,
                                    last_synced_rev + 1
                                );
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
                                            &mut lease_map,
                                            &src_ch,
                                            from_token.as_deref(),
                                            &mut dst_lease,
                                            to_token.as_deref(),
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
                                if let Err(err) = apply_target_mutations(
                                    &mut dst_kv,
                                    &mutations,
                                    to_token.as_deref(),
                                ).await {
                                    // Refresh target channel once before failing.
                                    eprintln!("[mirror] target write error ({err}); reconnecting target...");
                                    let (_, new_dst) = connect_first_healthy(&opts.to_endpoints, &opts.to_tls).await?;
                                    dst_ch = new_dst;
                                    to_token = authenticate_if_needed(
                                        dst_ch.clone(),
                                        opts.to_user.as_deref().or(if auth_migrated { opts.from_user.as_deref() } else { None }),
                                    ).await?;
                                    dst_kv = KvClient::new(dst_ch.clone())
                                        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
                                        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
                                    dst_lease = LeaseClient::new(dst_ch.clone())
                                        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
                                        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
                                    apply_target_mutations(&mut dst_kv, &mutations, to_token.as_deref()).await?;
                                }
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
                            if cutover_requested {
                                break 'reconnect;
                            }
                            eprintln!(
                                "[mirror] watch stream error ({st}); reconnecting from rev {}...",
                                last_synced_rev + 1
                            );
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            break;
                        }
                        None => {
                            if cutover_requested {
                                break 'reconnect;
                            }
                            eprintln!(
                                "[mirror] watch stream closed; reconnecting from rev {}...",
                                last_synced_rev + 1
                            );
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            break;
                        }
                    }
                }
            }
        }
    }

    let final_lag = source_latest_rev.saturating_sub(last_synced_rev);
    eprintln!(
        "[mirror] cutover sync complete: synced_rev={last_synced_rev} source_rev={source_latest_rev} lag_revisions={final_lag} (initial_keys={initial_keys_synced}, inc_puts={incremental_puts}, inc_deletes={incremental_deletes})"
    );

    // 7. Phase 3: Optional streaming bidirectional full-KV byte-exact verification (`--verify`).
    let (verified, verified_key_count, verified_sha256_hex) = if opts.verify {
        let (cnt, hex) = verify_clusters_identical(
            src_ch,
            from_token.as_deref(),
            dst_ch,
            to_token.as_deref(),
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
        source_endpoint,
        target_endpoint,
        source_version,
        snap_revision: snap_rev,
        last_synced_revision: last_synced_rev,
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
    lease_map: &mut FxHashMap<i64, i64>,
    src_ch: &Channel,
    from_token: Option<&str>,
    dst_lease: &mut LeaseClient<Channel>,
    to_token: Option<&str>,
) -> i64 {
    if src_lease == 0 {
        return 0;
    }
    if let Some(&mapped) = lease_map.get(&src_lease) {
        return mapped;
    }
    let mut src_lc = LeaseClient::new(src_ch.clone())
        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
    let ttl = match src_lc
        .lease_time_to_live(with_auth(
            etcdserverpb::LeaseTimeToLiveRequest {
                id: src_lease,
                keys: false,
            },
            from_token,
        ))
        .await
    {
        Ok(r) => r.into_inner().ttl,
        Err(_) => return 0,
    };
    if ttl <= 0 {
        return 0;
    }
    match dst_lease
        .lease_grant(with_auth(
            etcdserverpb::LeaseGrantRequest {
                ttl: ttl.max(1),
                id: 0,
            },
            to_token,
        ))
        .await
    {
        Ok(r) => {
            let new_id = r.into_inner().id;
            lease_map.insert(src_lease, new_id);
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
    next_key: Vec<u8>,
    done: bool,
    buf: std::collections::VecDeque<(Bytes, Bytes)>,
}

impl PaginatedKvScanner {
    async fn new(ch: Channel, token: Option<&str>, page_size: i64) -> Result<Self, String> {
        let rev = query_source_revision(ch.clone(), token).await?.max(1);
        let client = KvClient::new(ch)
            .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
            .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
        Ok(Self {
            client,
            token: token.map(ToOwned::to_owned),
            pin_rev: rev,
            page_size: page_size.max(1),
            next_key: vec![0u8],
            done: false,
            buf: std::collections::VecDeque::new(),
        })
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
                peer_addr,
                client_addr,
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
}
