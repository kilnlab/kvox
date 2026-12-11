//! Zero-friction live migration tool (`kvoxutl migrate`) from stock Go `etcd` (or any
//! etcd v3-compatible cluster) into `kvox`'s `KSDB` v1 snapshot format or directly into a
//! live target `kvox` cluster.
//!
//! Guarantees a **100% consistent point-in-time export** even while the source `etcd` cluster
//! serves concurrent traffic:
//! 1. Queries `Maintenance.Status` on a healthy source endpoint to obtain `version`,
//!    `raft_index`, `raft_term`, and a pinned consistent `revision` (unless overridden via `--revision`).
//! 2. Collects active lease TTLs via `Lease.LeaseLeases` + `Lease.LeaseTimeToLive`.
//! 3. Scans the entire keyspace `[0x00, +inf)` in paginated `KV.Range` batches (`limit = page_size`,
//!    `sort_order = ASCEND`, `sort_target = KEY`) **strictly pinned to `revision = snap_rev`**,
//!    advancing the cursor to `last_key || 0x00` until `more == false`.
//! 4. Serializes all live KVs (preserving `create_revision`, `mod_revision`, `version`, `lease`)
//!    into an atomic SHA-256-protected `KSDB` v1 snapshot file ready for `kvoxutl snapshot restore`,
//!    and/or imports them directly into `--to-endpoints`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use kvox_mvcc::{
    hash_password_with_salt, AuthPermType, AuthPermission, AuthRole, AuthState, AuthUser,
    MvccStore, StoredKv,
};
use kvox_proto::authpb;
use kvox_proto::etcdserverpb;
use kvox_proto::etcdserverpb::auth_client::AuthClient;
use kvox_proto::etcdserverpb::kv_client::KvClient;
use kvox_proto::etcdserverpb::lease_client::LeaseClient;
use kvox_proto::etcdserverpb::maintenance_client::MaintenanceClient;
use rand::RngCore;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint};
use tonic::Request;

use crate::config::TlsConfig;
use crate::snapshot_io::{build_offline_snapshot_from_parts, OfflineSnapshotInfo};
use crate::tls::{build_tonic_client_tls, install_crypto_provider};

pub(crate) const MAX_MIGRATE_MSG_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_PAGE_SIZE: i64 = 1000;
const DIRECT_IMPORT_TXN_BATCH: usize = 64;
const DIRECT_IMPORT_TXN_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Configuration for `kvoxutl migrate`.
#[derive(Debug, Clone)]
pub struct MigrateOptions {
    pub from_endpoints: Vec<String>,
    pub from_tls: TlsConfig,
    pub from_user: Option<String>,
    pub page_size: i64,
    pub revision: i64,
    pub out_path: Option<PathBuf>,
    pub to_endpoints: Vec<String>,
    pub to_tls: TlsConfig,
    pub to_user: Option<String>,
    /// Explicitly export & migrate Users, Roles, and RBAC Permissions (also auto-enabled
    /// whenever the source cluster reports `AuthStatus.enabled == true`).
    pub include_auth: bool,
}

/// Summary report returned upon successful migration.
#[derive(Debug, Clone)]
pub struct MigrateSummary {
    pub source_endpoint: String,
    pub source_version: String,
    pub revision: i64,
    pub compact_revision: i64,
    pub key_count: u64,
    pub lease_count: usize,
    pub total_value_bytes: u64,
    pub pages_fetched: u64,
    pub kv_hash: u32,
    pub snapshot_info: Option<OfflineSnapshotInfo>,
    pub direct_imported_keys: u64,
    pub source_auth_enabled: bool,
    pub auth_migrated: bool,
    pub users_migrated: usize,
    pub roles_migrated: usize,
    pub permissions_migrated: usize,
    pub auth_notes: Vec<String>,
}

/// Parses a comma-separated list of endpoints into normalized `http://` or `https://` URIs.
pub fn parse_endpoints(raw: &str, default_tls: bool) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let trimmed = item.trim_end_matches('/');
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            out.push(trimmed.to_string());
        } else if default_tls {
            out.push(format!("https://{trimmed}"));
        } else {
            out.push(format!("http://{trimmed}"));
        }
    }
    if out.is_empty() {
        return Err("endpoints list cannot be empty".to_string());
    }
    Ok(out)
}

/// Executes an end-to-end consistent migration from a running etcd v3 cluster.
pub async fn run_migrate(opts: MigrateOptions) -> Result<MigrateSummary, String> {
    if opts.out_path.is_none() && opts.to_endpoints.is_empty() {
        return Err(
            "at least one of --out <snapshot.ksdb> or --to-endpoints must be specified".to_string(),
        );
    }
    if opts.from_endpoints.is_empty() {
        return Err("--from-endpoints cannot be empty".to_string());
    }
    install_crypto_provider();

    let page_size = if opts.page_size > 0 {
        opts.page_size
    } else {
        DEFAULT_PAGE_SIZE
    };

    // 1. Connect to the first reachable healthy source endpoint & fetch Status.
    let (source_endpoint, ch) = connect_first_healthy(&opts.from_endpoints, &opts.from_tls).await?;
    let from_token = authenticate_if_needed(ch.clone(), opts.from_user.as_deref()).await?;

    let mut maint = MaintenanceClient::new(ch.clone())
        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
    let status_resp = maint
        .status(with_auth(
            etcdserverpb::StatusRequest {},
            from_token.as_deref(),
        ))
        .await
        .map_err(|e| format!("source Maintenance.Status failed on '{source_endpoint}': {e}"))?
        .into_inner();

    let status_rev = status_resp.header.as_ref().map_or(1, |h| h.revision).max(1);
    let snap_rev = if opts.revision > 0 {
        opts.revision
    } else {
        status_rev
    };
    let compact_rev = if snap_rev > 1 { snap_rev } else { 0 };
    let source_version = status_resp.version;
    let raft_index = status_resp.raft_index.max(1);
    let raft_term = status_resp.raft_term.max(1);

    // 2. Best-effort collection of active leases (preserves leased key TTLs across restore).
    let active_leases = collect_active_leases(ch.clone(), from_token.as_deref()).await;

    // 2b. Inspect source Auth/RBAC status and export Users/Roles/Permissions when enabled
    // or explicitly requested via `--include-auth`.
    let (source_auth_enabled, exported_auth, auth_notes) = collect_source_auth(
        ch.clone(),
        from_token.as_deref(),
        opts.from_user.as_deref(),
        opts.include_auth,
    )
    .await?;

    // 3. Consistent paginated KV.Range scan over `[0x00, +inf)` pinned at `revision = snap_rev`.
    let mut kv_client = KvClient::new(ch)
        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);

    let mut all_kvs: Vec<StoredKv> = Vec::new();
    let mut start_key = vec![0u8];
    let range_end = vec![0u8];
    let mut pages_fetched = 0u64;
    let mut total_value_bytes = 0u64;

    loop {
        let req = etcdserverpb::RangeRequest {
            key: Bytes::from(start_key.clone()),
            range_end: Bytes::from(range_end.clone()),
            limit: page_size,
            revision: snap_rev,
            sort_order: etcdserverpb::range_request::SortOrder::Ascend as i32,
            sort_target: etcdserverpb::range_request::SortTarget::Key as i32,
            serializable: false,
            keys_only: false,
            count_only: false,
            min_mod_revision: 0,
            max_mod_revision: 0,
            min_create_revision: 0,
            max_create_revision: 0,
        };
        let resp = kv_client
            .range(with_auth(req, from_token.as_deref()))
            .await
            .map_err(|e| format!("paginated Range failed at page {}: {e}", pages_fetched + 1))?
            .into_inner();
        pages_fetched += 1;

        if resp.kvs.is_empty() {
            break;
        }
        for pb in resp.kvs {
            total_value_bytes += pb.value.len() as u64;
            all_kvs.push(StoredKv {
                key: pb.key,
                value: pb.value,
                create_revision: pb.create_revision,
                mod_revision: pb.mod_revision,
                version: pb.version,
                lease: pb.lease,
            });
        }
        if !resp.more {
            break;
        }
        // Advance strictly past the last key received: `last_key || 0x00` is the exact
        // immediate lexicographical successor in byte order.
        let Some(last) = all_kvs.last() else {
            break;
        };
        let mut next = Vec::with_capacity(last.key.len() + 1);
        next.extend_from_slice(&last.key);
        next.push(0u8);
        start_key = next;
    }

    // 4. Build portable MVCP + KSDB v1 snapshot (including Auth/RBAC state if exported)
    // and compute exact KV hash.
    let (mvcp_bytes, kv_hash) = MvccStore::build_portable_snapshot_from_kvs_with_auth(
        snap_rev,
        compact_rev,
        &all_kvs,
        &active_leases,
        exported_auth.as_ref(),
    )
    .map_err(|e| format!("failed to build portable MVCP payload: {e}"))?;

    let snapshot_info = if let Some(ref out_path) = opts.out_path {
        let offline = build_offline_snapshot_from_parts(
            &mvcp_bytes,
            snap_rev,
            compact_rev,
            raft_index,
            raft_term,
            kv_hash,
            all_kvs.len() as u64,
        );
        write_snapshot_atomic(out_path, &offline.body, &offline.sha256)?;
        let info = crate::snapshot_io::inspect_offline_snapshot(out_path)?;
        Some(info)
    } else {
        None
    };

    // 5. Optional direct online import into a live target cluster (`--to-endpoints`).
    let direct_imported_keys = if !opts.to_endpoints.is_empty() {
        let (_target_ep, target_ch) =
            connect_first_healthy(&opts.to_endpoints, &opts.to_tls).await?;
        let to_token = authenticate_if_needed(target_ch.clone(), opts.to_user.as_deref()).await?;
        let imported = import_kvs_online(target_ch.clone(), &all_kvs, to_token.as_deref()).await?;
        if let Some(ref auth_state) = exported_auth {
            import_auth_online(
                target_ch,
                auth_state,
                opts.from_user.as_deref(),
                to_token.as_deref(),
            )
            .await?;
        }
        imported
    } else {
        0
    };

    let (auth_migrated, users_migrated, roles_migrated, permissions_migrated) = match exported_auth
    {
        Some(ref a) => {
            let perms: usize = a.roles.values().map(|r| r.permissions.len()).sum();
            (true, a.users.len(), a.roles.len(), perms)
        }
        None => (false, 0, 0, 0),
    };

    Ok(MigrateSummary {
        source_endpoint,
        source_version,
        revision: snap_rev,
        compact_revision: compact_rev,
        key_count: all_kvs.len() as u64,
        lease_count: active_leases.len(),
        total_value_bytes,
        pages_fetched,
        kv_hash,
        snapshot_info,
        direct_imported_keys,
        source_auth_enabled,
        auth_migrated,
        users_migrated,
        roles_migrated,
        permissions_migrated,
        auth_notes,
    })
}

pub(crate) async fn connect_first_healthy(
    endpoints: &[String],
    tls_cfg: &TlsConfig,
) -> Result<(String, Channel), String> {
    let mut last_err = String::new();
    for raw_ep in endpoints {
        let domain = extract_host(raw_ep);
        let mut ep = match Endpoint::from_shared(raw_ep.clone()) {
            Ok(e) => e
                .tcp_nodelay(true)
                .connect_timeout(Duration::from_secs(5))
                .initial_connection_window_size(16 * 1024 * 1024)
                .initial_stream_window_size(4 * 1024 * 1024),
            Err(e) => {
                last_err = format!("invalid endpoint '{raw_ep}': {e}");
                continue;
            }
        };
        if raw_ep.starts_with("https://") || tls_cfg.is_configured() {
            if let Some(client_tls) = build_tonic_client_tls(tls_cfg, &domain)? {
                ep = ep
                    .tls_config(client_tls)
                    .map_err(|e| format!("TLS config error for '{raw_ep}': {e}"))?;
            }
        }
        match ep.connect().await {
            Ok(ch) => return Ok((raw_ep.clone(), ch)),
            Err(e) => {
                last_err = format!("failed to connect to '{raw_ep}': {e}");
            }
        }
    }
    Err(format!(
        "could not connect to any endpoint ({}): {last_err}",
        endpoints.join(", ")
    ))
}

pub(crate) async fn authenticate_if_needed(
    ch: Channel,
    user_pass: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(spec) = user_pass else {
        return Ok(None);
    };
    let (name, password) = spec
        .split_once(':')
        .ok_or_else(|| "expected --user in 'username:password' format".to_string())?;
    let mut auth = AuthClient::new(ch);
    let resp = auth
        .authenticate(etcdserverpb::AuthenticateRequest {
            name: name.to_string(),
            password: password.to_string(),
        })
        .await
        .map_err(|e| format!("Authenticate failed for user '{name}': {e}"))?
        .into_inner();
    Ok(Some(resp.token))
}

pub(crate) async fn collect_active_leases(ch: Channel, token: Option<&str>) -> Vec<(i64, i64)> {
    let mut lease_client = LeaseClient::new(ch)
        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);
    let Ok(list_resp) = lease_client
        .lease_leases(with_auth(etcdserverpb::LeaseLeasesRequest {}, token))
        .await
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ls in list_resp.into_inner().leases {
        if let Ok(ttl_resp) = lease_client
            .lease_time_to_live(with_auth(
                etcdserverpb::LeaseTimeToLiveRequest {
                    id: ls.id,
                    keys: false,
                },
                token,
            ))
            .await
        {
            let info = ttl_resp.into_inner();
            if info.ttl > 0 {
                out.push((ls.id, info.ttl));
            }
        }
    }
    out
}

pub(crate) async fn collect_source_auth(
    ch: Channel,
    token: Option<&str>,
    from_user_pass: Option<&str>,
    include_auth: bool,
) -> Result<(bool, Option<AuthState>, Vec<String>), String> {
    let mut auth_client = AuthClient::new(ch)
        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);

    let status = match auth_client
        .auth_status(with_auth(etcdserverpb::AuthStatusRequest {}, token))
        .await
    {
        Ok(r) => r.into_inner(),
        Err(e) => {
            if include_auth {
                return Err(format!("source Auth.AuthStatus failed: {e}"));
            }
            return Ok((false, None, Vec::new()));
        }
    };

    let source_enabled = status.enabled;
    if !source_enabled && !include_auth {
        return Ok((false, None, Vec::new()));
    }

    let role_list = auth_client
        .role_list(with_auth(etcdserverpb::AuthRoleListRequest {}, token))
        .await
        .map_err(|e| format!("source Auth.RoleList failed: {e}"))?
        .into_inner()
        .roles;

    let mut roles: BTreeMap<String, AuthRole> = BTreeMap::new();
    for rname in role_list {
        let perms = auth_client
            .role_get(with_auth(
                etcdserverpb::AuthRoleGetRequest {
                    role: rname.clone(),
                },
                token,
            ))
            .await
            .map_err(|e| format!("source Auth.RoleGet('{rname}') failed: {e}"))?
            .into_inner()
            .perm;
        let mut converted = Vec::with_capacity(perms.len());
        for p in perms {
            if let Ok(pt) = AuthPermType::from_i32(p.perm_type) {
                converted.push(AuthPermission {
                    perm_type: pt,
                    key: p.key,
                    range_end: p.range_end,
                });
            }
        }
        roles.insert(
            rname.clone(),
            AuthRole {
                name: rname,
                permissions: converted,
            },
        );
    }

    let user_list = auth_client
        .user_list(with_auth(etcdserverpb::AuthUserListRequest {}, token))
        .await
        .map_err(|e| format!("source Auth.UserList failed: {e}"))?
        .into_inner()
        .users;

    let known_cred = from_user_pass.and_then(|s| s.split_once(':'));
    let mut users: BTreeMap<String, AuthUser> = BTreeMap::new();
    let mut no_pw_users: Vec<String> = Vec::new();

    for uname in user_list {
        let uroles = auth_client
            .user_get(with_auth(
                etcdserverpb::AuthUserGetRequest {
                    name: uname.clone(),
                },
                token,
            ))
            .await
            .map_err(|e| format!("source Auth.UserGet('{uname}') failed: {e}"))?
            .into_inner()
            .roles;
        let role_set: BTreeSet<String> = uroles.into_iter().collect();
        let (hashed_password, no_password) = match known_cred {
            Some((k_user, k_pw)) if k_user == uname => {
                let mut salt = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut salt);
                (hash_password_with_salt(k_pw, salt), false)
            }
            _ => {
                no_pw_users.push(uname.clone());
                (String::new(), true)
            }
        };
        users.insert(
            uname.clone(),
            AuthUser {
                name: uname,
                hashed_password,
                no_password,
                roles: role_set,
                password_gen: 1,
            },
        );
    }

    let mut signing_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut signing_key);

    let mut notes = Vec::new();
    if !no_pw_users.is_empty() {
        notes.push(format!(
            "etcd v3 gRPC does not export password hashes; users [{}] migrated with --no-password (ready immediately for mTLS CN RBAC; run `etcdctl user passwd <user>` for password login)",
            no_pw_users.join(", ")
        ));
    }

    let state = AuthState {
        enabled: source_enabled,
        auth_revision: status.auth_revision.max(1),
        signing_key,
        users,
        roles,
    };
    Ok((source_enabled, Some(state), notes))
}

pub(crate) async fn import_auth_online(
    ch: Channel,
    auth_state: &AuthState,
    from_user_pass: Option<&str>,
    to_token: Option<&str>,
) -> Result<(), String> {
    let mut auth_client = AuthClient::new(ch)
        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);

    // 1. Create roles and grant all key/range permissions.
    for role in auth_state.roles.values() {
        let _ = auth_client
            .role_add(with_auth(
                etcdserverpb::AuthRoleAddRequest {
                    name: role.name.clone(),
                },
                to_token,
            ))
            .await;
        if role.name == "root" {
            // Built-in `root` role implicitly holds superuser privileges; Go etcd's RoleGet("root")
            // returns a synthetic empty-key entry that RoleGrantPermission rejects.
            continue;
        }
        for perm in &role.permissions {
            let key = if perm.key.is_empty() && perm.range_end.as_ref() == b"\0" {
                Bytes::from_static(b"\0")
            } else if perm.key.is_empty() {
                continue;
            } else {
                perm.key.clone()
            };
            auth_client
                .role_grant_permission(with_auth(
                    etcdserverpb::AuthRoleGrantPermissionRequest {
                        name: role.name.clone(),
                        perm: Some(authpb::Permission {
                            perm_type: perm.perm_type as i32,
                            key,
                            range_end: perm.range_end.clone(),
                        }),
                    },
                    to_token,
                ))
                .await
                .map_err(|e| format!("target RoleGrantPermission('{}') failed: {e}", role.name))?;
        }
    }

    // 2. Create users and grant their role bindings.
    let known_cred = from_user_pass.and_then(|s| s.split_once(':'));
    for user in auth_state.users.values() {
        let (password, no_password) = match known_cred {
            Some((ku, kp)) if ku == user.name => (kp.to_string(), false),
            _ => (String::new(), true),
        };
        let _ = auth_client
            .user_add(with_auth(
                etcdserverpb::AuthUserAddRequest {
                    name: user.name.clone(),
                    password,
                    options: Some(authpb::UserAddOptions { no_password }),
                    hashed_password: String::new(),
                },
                to_token,
            ))
            .await;
        for rname in &user.roles {
            auth_client
                .user_grant_role(with_auth(
                    etcdserverpb::AuthUserGrantRoleRequest {
                        user: user.name.clone(),
                        role: rname.clone(),
                    },
                    to_token,
                ))
                .await
                .map_err(|e| {
                    format!(
                        "target UserGrantRole('{}', '{}') failed: {e}",
                        user.name, rname
                    )
                })?;
        }
    }

    // 3. Enable Auth on target if source had Auth enabled and root user+role exist.
    if auth_state.enabled
        && auth_state
            .users
            .get("root")
            .is_some_and(|u| u.roles.contains("root"))
    {
        auth_client
            .auth_enable(with_auth(etcdserverpb::AuthEnableRequest {}, to_token))
            .await
            .map_err(|e| format!("target AuthEnable failed: {e}"))?;
    }
    Ok(())
}

async fn import_kvs_online(
    ch: Channel,
    kvs: &[StoredKv],
    token: Option<&str>,
) -> Result<u64, String> {
    let mut kv_client = KvClient::new(ch)
        .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES)
        .max_encoding_message_size(MAX_MIGRATE_MSG_BYTES);

    let mut imported = 0u64;
    let mut batch: Vec<etcdserverpb::RequestOp> = Vec::with_capacity(DIRECT_IMPORT_TXN_BATCH);
    let mut batch_bytes = 0usize;

    let flush_batch = |client: &mut KvClient<Channel>,
                       ops: &mut Vec<etcdserverpb::RequestOp>,
                       tok: Option<&str>| {
        let taken = std::mem::take(ops);
        let count = taken.len() as u64;
        let mut c = client.clone();
        let tok_owned = tok.map(ToOwned::to_owned);
        async move {
            if taken.is_empty() {
                return Ok(0u64);
            }
            let txn = etcdserverpb::TxnRequest {
                compare: Vec::new(),
                success: taken,
                failure: Vec::new(),
            };
            c.txn(with_auth(txn, tok_owned.as_deref()))
                .await
                .map_err(|e| format!("target cluster Txn import failed: {e}"))?;
            Ok::<u64, String>(count)
        }
    };

    for kv in kvs {
        let sz = kv.key.len() + kv.value.len() + 64;
        if sz > DIRECT_IMPORT_TXN_MAX_BYTES {
            imported += flush_batch(&mut kv_client, &mut batch, token).await?;
            batch_bytes = 0;
            let req = etcdserverpb::PutRequest {
                key: kv.key.clone(),
                value: kv.value.clone(),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            };
            kv_client
                .put(with_auth(req, token))
                .await
                .map_err(|e| format!("target cluster large Put import failed: {e}"))?;
            imported += 1;
            continue;
        }
        if batch.len() >= DIRECT_IMPORT_TXN_BATCH || batch_bytes + sz > DIRECT_IMPORT_TXN_MAX_BYTES
        {
            imported += flush_batch(&mut kv_client, &mut batch, token).await?;
            batch_bytes = 0;
        }
        batch.push(etcdserverpb::RequestOp {
            request: Some(etcdserverpb::request_op::Request::RequestPut(
                etcdserverpb::PutRequest {
                    key: kv.key.clone(),
                    value: kv.value.clone(),
                    lease: 0,
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                },
            )),
        });
        batch_bytes += sz;
    }
    imported += flush_batch(&mut kv_client, &mut batch, token).await?;
    Ok(imported)
}

fn write_snapshot_atomic(out_path: &Path, body: &[u8], sha256: &[u8; 32]) -> Result<(), String> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create parent directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        out_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("snapshot"),
        std::process::id()
    );
    let tmp_path = out_path.with_file_name(tmp_name);
    {
        let mut f = File::create(&tmp_path).map_err(|e| {
            format!(
                "failed to create temp snapshot '{}': {e}",
                tmp_path.display()
            )
        })?;
        f.write_all(body)
            .and_then(|()| f.write_all(sha256))
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("failed to write snapshot '{}': {e}", tmp_path.display()))?;
    }
    fs::rename(&tmp_path, out_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to rename '{}' -> '{}': {e}",
            tmp_path.display(),
            out_path.display()
        )
    })?;
    Ok(())
}

pub(crate) fn with_auth<T>(msg: T, token: Option<&str>) -> Request<T> {
    let mut req = Request::new(msg);
    if let Some(tok) = token {
        if let Ok(val) = MetadataValue::try_from(tok) {
            req.metadata_mut().insert("token", val);
        }
    }
    req
}

fn extract_host(uri: &str) -> String {
    let stripped = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .unwrap_or(uri);
    let host_port = stripped.split('/').next().unwrap_or(stripped);
    if let Some(bracket_end) = host_port.find(']') {
        host_port[1..bracket_end].to_string()
    } else {
        host_port
            .split(':')
            .next()
            .unwrap_or("localhost")
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PeerSpec, ServerConfig, DEFAULT_TLS_RELOAD_INTERVAL_SECS};
    use crate::snapshot_io::restore_offline_snapshot;
    use kvox_mvcc::{PutCmd, RangeCmd, StateMachineCommand};
    use kvox_storage::SyncMode;
    use std::net::SocketAddr;
    use tokio::net::TcpListener;
    use tokio::sync::watch;

    #[tokio::test]
    async fn test_paginated_migrate_to_ksdb_and_restore_roundtrip() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // Allocate ephemeral ports for a live single-node source server.
        let p_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind p");
        let peer_addr = p_sock.local_addr().expect("p addr");
        drop(p_sock);
        let c_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind c");
        let client_addr = c_sock.local_addr().expect("c addr");
        drop(c_sock);

        let cfg = ServerConfig {
            node_id: 1,
            name: "src-node".into(),
            cluster_id: 1,
            listen_client_addr: client_addr,
            listen_peer_addr: peer_addr,
            metrics_addr: None,
            data_dir: tmp.path().join("src-data"),
            peers: vec![PeerSpec {
                id: 1,
                name: "src-node".into(),
                peer_addr,
                client_addr,
            }],
            wal_sync_mode: SyncMode::None,
            wal_segment_size: 4 * 1024 * 1024,
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            heartbeat_interval_ms: 30,
            snapshot_entries: 0,
            lease_read_enabled: true,
            peer_latency_ms: 0,
            quota_backend_bytes: -1,
            cold_cache_bytes: 1024 * 1024,
            cold_segment_bytes: 1024 * 1024,
            snapshot_rate_bytes_per_sec: 0,
            watch_progress_notify_interval_secs: 10,
            initial_cluster_state_existing: false,
            client_tls: TlsConfig::default(),
            peer_tls: TlsConfig::default(),
            tls_reload_interval_secs: DEFAULT_TLS_RELOAD_INTERVAL_SECS,
            ..ServerConfig::default()
        };

        let (sd_tx, sd_rx) = watch::channel(false);
        let node = crate::KvoxNode::start(cfg, sd_rx.clone()).expect("start src node");
        let srv_node = std::sync::Arc::clone(&node);
        let srv_sd = sd_rx.clone();
        let srv_task = tokio::spawn(async move {
            let _ = crate::h2grpc::serve_h2_grpc(client_addr, srv_node, None, srv_sd).await;
        });

        // Wait for single-node election.
        for _ in 0..50 {
            if node.is_leader() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(node.is_leader(), "source node must elect itself leader");

        // Write 55 keys (plus an overwrite and a large >4KiB value) so pagination with page_size=13
        // spans 5 pages!
        for i in 0..55u32 {
            let val = if i == 42 {
                "L".repeat(8192)
            } else {
                format!("value-{i:03}")
            };
            node.propose(StateMachineCommand::Put(PutCmd {
                key: Bytes::from(format!("app/key-{i:03}")),
                value: Bytes::from(val),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .await
            .expect("put");
        }
        node.propose(StateMachineCommand::Put(PutCmd {
            key: Bytes::from_static(b"app/key-005"),
            value: Bytes::from_static(b"value-005-updated"),
            lease: 0,
            prev_kv: false,
            ignore_value: false,
            ignore_lease: false,
        }))
        .await
        .expect("overwrite");

        let out_snap = tmp.path().join("migrated.ksdb");
        let summary = run_migrate(MigrateOptions {
            from_endpoints: vec![format!("http://{client_addr}")],
            from_tls: TlsConfig::default(),
            from_user: None,
            page_size: 13,
            revision: 0,
            out_path: Some(out_snap.clone()),
            to_endpoints: Vec::new(),
            to_tls: TlsConfig::default(),
            to_user: None,
            include_auth: false,
        })
        .await
        .expect("migrate");

        assert_eq!(summary.key_count, 55);
        assert_eq!(summary.pages_fetched, 5);
        assert!(out_snap.exists());

        // Restore migrated KSDB snapshot into a fresh node data_dir and verify 100% match!
        let restored_dir = tmp.path().join("restored-node1");
        let peers = vec![PeerSpec {
            id: 1,
            name: "restored-1".into(),
            peer_addr: "127.0.0.1:29101".parse::<SocketAddr>().expect("addr"),
            client_addr: "127.0.0.1:29201".parse::<SocketAddr>().expect("addr"),
        }];
        let info = restore_offline_snapshot(
            &out_snap,
            &restored_dir,
            1,
            "restored-1".into(),
            &peers,
            false,
            false,
            SyncMode::None,
        )
        .expect("restore");
        assert_eq!(info.key_count, 55);
        assert_eq!(info.kv_hash, summary.kv_hash);

        let cold = std::sync::Arc::new(
            kvox_storage::DiskColdLog::open(kvox_storage::ColdLogConfig::new(
                restored_dir.join("cold"),
                SyncMode::None,
            ))
            .expect("open cold"),
        );
        let restored_mvcc = MvccStore::with_cold_backend(cold, kvox_mvcc::MvccConfig::default());
        let ss = kvox_storage::SnapshotStore::open(restored_dir.join("snap"), SyncMode::None)
            .expect("ss");
        let (base, _) = ss.load_latest_chain().expect("chain").expect("some");
        let (_, _, app) = kvox_consensus::decode_snapshot_envelope_v2(&base.data);
        restored_mvcc.restore_snapshot(&app).expect("restore mvcc");

        let all = restored_mvcc
            .range(&RangeCmd {
                key: Bytes::from_static(&[0]),
                range_end: Bytes::from_static(&[0]),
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
            .expect("range all");
        assert_eq!(all.count, 55);
        assert_eq!(all.kvs.len(), 55);
        let k5 = all
            .kvs
            .iter()
            .find(|kv| kv.key.as_ref() == b"app/key-005")
            .expect("key 005");
        assert_eq!(k5.value.as_ref(), b"value-005-updated");
        let k42 = all
            .kvs
            .iter()
            .find(|kv| kv.key.as_ref() == b"app/key-042")
            .expect("key 042");
        assert_eq!(k42.value.len(), 8192);

        let _ = sd_tx.send(true);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_migrate_with_auth_rbac_preserves_users_roles_and_permissions() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let p_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind p");
        let peer_addr = p_sock.local_addr().expect("p addr");
        drop(p_sock);
        let c_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind c");
        let client_addr = c_sock.local_addr().expect("c addr");
        drop(c_sock);

        let cfg = ServerConfig {
            node_id: 1,
            name: "auth-mig-src".into(),
            cluster_id: 1,
            listen_client_addr: client_addr,
            listen_peer_addr: peer_addr,
            metrics_addr: None,
            data_dir: tmp.path().join("src-data"),
            peers: vec![PeerSpec {
                id: 1,
                name: "auth-mig-src".into(),
                peer_addr,
                client_addr,
            }],
            wal_sync_mode: SyncMode::None,
            wal_segment_size: 4 * 1024 * 1024,
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            heartbeat_interval_ms: 30,
            snapshot_entries: 0,
            lease_read_enabled: true,
            peer_latency_ms: 0,
            quota_backend_bytes: -1,
            cold_cache_bytes: 1024 * 1024,
            cold_segment_bytes: 1024 * 1024,
            snapshot_rate_bytes_per_sec: 0,
            watch_progress_notify_interval_secs: 10,
            initial_cluster_state_existing: false,
            client_tls: TlsConfig::default(),
            peer_tls: TlsConfig::default(),
            tls_reload_interval_secs: DEFAULT_TLS_RELOAD_INTERVAL_SECS,
            ..ServerConfig::default()
        };

        let (sd_tx, sd_rx) = watch::channel(false);
        let node = crate::KvoxNode::start(cfg, sd_rx.clone()).expect("start src");
        let srv_node = std::sync::Arc::clone(&node);
        let srv_sd = sd_rx.clone();
        let srv_task = tokio::spawn(async move {
            let _ = crate::h2grpc::serve_h2_grpc(client_addr, srv_node, None, srv_sd).await;
        });
        for _ in 0..50 {
            if node.is_leader() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(node.is_leader());

        let ch = Endpoint::from_shared(format!("http://{client_addr}"))
            .expect("ep")
            .connect()
            .await
            .expect("connect");
        let mut auth = AuthClient::new(ch.clone());
        let mut kv = KvClient::new(ch);

        kv.put(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"app/cfg"),
            value: Bytes::from_static(b"hello-auth"),
            ..Default::default()
        })
        .await
        .expect("put");

        // Configure Auth + RBAC on source cluster
        auth.user_add(etcdserverpb::AuthUserAddRequest {
            name: "root".into(),
            password: "root-pw".into(),
            ..Default::default()
        })
        .await
        .expect("root user");
        auth.role_add(etcdserverpb::AuthRoleAddRequest {
            name: "root".into(),
        })
        .await
        .expect("root role");
        auth.user_grant_role(etcdserverpb::AuthUserGrantRoleRequest {
            user: "root".into(),
            role: "root".into(),
        })
        .await
        .expect("grant root");
        auth.role_add(etcdserverpb::AuthRoleAddRequest {
            name: "app-rw".into(),
        })
        .await
        .expect("app-rw role");
        auth.role_grant_permission(etcdserverpb::AuthRoleGrantPermissionRequest {
            name: "app-rw".into(),
            perm: Some(authpb::Permission {
                perm_type: authpb::permission::Type::Readwrite as i32,
                key: Bytes::from_static(b"app/"),
                range_end: Bytes::from_static(b"app0"),
            }),
        })
        .await
        .expect("grant perm");
        auth.user_add(etcdserverpb::AuthUserAddRequest {
            name: "alice".into(),
            password: "alice-pw".into(),
            ..Default::default()
        })
        .await
        .expect("alice");
        auth.user_grant_role(etcdserverpb::AuthUserGrantRoleRequest {
            user: "alice".into(),
            role: "app-rw".into(),
        })
        .await
        .expect("grant alice");
        auth.auth_enable(etcdserverpb::AuthEnableRequest {})
            .await
            .expect("enable");

        let out_snap = tmp.path().join("auth-migrated.ksdb");
        let summary = run_migrate(MigrateOptions {
            from_endpoints: vec![format!("http://{client_addr}")],
            from_tls: TlsConfig::default(),
            from_user: Some("root:root-pw".into()),
            page_size: 100,
            revision: 0,
            out_path: Some(out_snap.clone()),
            to_endpoints: Vec::new(),
            to_tls: TlsConfig::default(),
            to_user: None,
            include_auth: true,
        })
        .await
        .expect("migrate with auth");

        assert!(summary.source_auth_enabled);
        assert!(summary.auth_migrated);
        assert_eq!(summary.users_migrated, 2);
        assert_eq!(summary.roles_migrated, 2);
        assert_eq!(summary.permissions_migrated, 1);

        // Restore KSDB snapshot and verify Auth/RBAC rules survived identically!
        let restored_dir = tmp.path().join("restored-auth");
        let peers = vec![PeerSpec {
            id: 1,
            name: "r1".into(),
            peer_addr: "127.0.0.1:29301".parse::<SocketAddr>().expect("addr"),
            client_addr: "127.0.0.1:29401".parse::<SocketAddr>().expect("addr"),
        }];
        restore_offline_snapshot(
            &out_snap,
            &restored_dir,
            1,
            "r1".into(),
            &peers,
            false,
            false,
            SyncMode::None,
        )
        .expect("restore");

        let cold = std::sync::Arc::new(
            kvox_storage::DiskColdLog::open(kvox_storage::ColdLogConfig::new(
                restored_dir.join("cold"),
                SyncMode::None,
            ))
            .expect("open cold"),
        );
        let restored_mvcc = MvccStore::with_cold_backend(cold, kvox_mvcc::MvccConfig::default());
        let ss = kvox_storage::SnapshotStore::open(restored_dir.join("snap"), SyncMode::None)
            .expect("ss");
        let (base, _) = ss.load_latest_chain().expect("chain").expect("some");
        let (_, _, app) = kvox_consensus::decode_snapshot_envelope_v2(&base.data);
        restored_mvcc.restore_snapshot(&app).expect("restore mvcc");

        assert!(restored_mvcc.is_auth_enabled());
        // root password preserved from `--user root:root-pw`!
        assert!(restored_mvcc
            .auth_authenticate("root", "root-pw", 1000)
            .is_ok());
        // alice preserved for mTLS CN RBAC with exact prefix permissions!
        assert!(restored_mvcc.auth_verify_cert_cn("alice").is_ok());
        assert!(restored_mvcc.auth_is_range_permitted("alice", b"app/x", b"", true));
        assert!(!restored_mvcc.auth_is_range_permitted("alice", b"secret/x", b"", false));

        let _ = sd_tx.send(true);
        let _ = srv_task.await;
    }
}
