//! `kvoxutl`: offline administration, disaster-recovery, and live Go `etcd` migration utility
//! for `kvox` snapshots (`KSDB` v1, compatible with `etcdctl snapshot save`).

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use kvox_server::config::{parse_node_id, ServerConfig, TlsConfig};
use kvox_server::inspect::{
    inspect_data_dir, run_cluster_defrag, verify_data_dir, ClusterDefragOptions,
};
use kvox_server::migrate::{parse_endpoints, resolve_credentials, run_migrate, MigrateOptions};
use kvox_server::mirror::{run_mirror, MirrorOptions};
use kvox_server::snapshot_io::{
    inspect_offline_snapshot_with_encryption, restore_offline_snapshot_with_encryption,
};
use kvox_storage::{EncryptionProvider, SyncMode};
use tokio::sync::watch as tokio_watch;

fn prompt_password_stdin(user: &str) -> Result<String, String> {
    eprint!("Password for '{user}': ");
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read password for '{user}': {e}"))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn env_non_empty(keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Ok(v) = std::env::var(key) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

#[derive(Debug, Parser)]
#[command(
    name = "kvoxutl",
    version,
    about = "Offline administration, disaster-recovery, and etcd migration utility for kvox"
)]
struct Cli {
    #[command(subcommand)]
    command: TopCmd,
}

#[derive(Debug, Subcommand)]
enum TopCmd {
    /// Inspect or restore offline cluster snapshots created by `etcdctl snapshot save` or `kvoxutl migrate`.
    Snapshot {
        #[command(subcommand)]
        action: SnapshotCmd,
    },

    /// Export a consistent point-in-time snapshot from a running Go `etcd` (or etcd v3) cluster
    /// into `kvox`'s `KSDB` snapshot format and/or import directly into a live target cluster.
    Migrate {
        /// Comma-separated source etcd v3 endpoints (e.g. `127.0.0.1:2379,127.0.0.1:22379`).
        #[arg(long)]
        from_endpoints: String,

        /// Trusted CA certificate file (PEM) for TLS/mTLS connection to source etcd.
        #[arg(long)]
        cacert: Option<PathBuf>,

        /// Client certificate file (PEM) for mTLS connection to source etcd.
        #[arg(long)]
        cert: Option<PathBuf>,

        /// Client private key file (PEM) for mTLS connection to source etcd.
        #[arg(long)]
        key: Option<PathBuf>,

        /// Optional username (or `username:password`, discouraged) for Auth-enabled source etcd.
        /// Prefer `--password-file`, `KVOX_PASSWORD`/`ETCDCTL_PASSWORD`, or interactive prompt.
        #[arg(long)]
        user: Option<String>,

        /// File containing password for `--user` (avoids leaking password in process argv).
        #[arg(long)]
        password_file: Option<PathBuf>,

        /// Output path for the exported `KSDB` v1 snapshot file (ready for `kvoxutl snapshot restore`).
        #[arg(long)]
        out: Option<PathBuf>,

        /// Optional comma-separated target `kvox` endpoints for direct online KV import.
        #[arg(long)]
        to_endpoints: Option<String>,

        /// Trusted CA certificate file (PEM) for TLS/mTLS connection to target cluster (`--to-endpoints`).
        #[arg(long)]
        to_cacert: Option<PathBuf>,

        /// Client certificate file (PEM) for mTLS connection to target cluster (`--to-endpoints`).
        #[arg(long)]
        to_cert: Option<PathBuf>,

        /// Client private key file (PEM) for mTLS connection to target cluster (`--to-endpoints`).
        #[arg(long)]
        to_key: Option<PathBuf>,

        /// Optional username (or `username:password`, discouraged) for Auth-enabled target cluster.
        /// Prefer `--to-password-file`, `KVOX_TO_PASSWORD`, or interactive prompt.
        #[arg(long)]
        to_user: Option<String>,

        /// File containing password for `--to-user` (avoids leaking password in process argv).
        #[arg(long)]
        to_password_file: Option<PathBuf>,

        /// Maximum keys fetched per paginated `KV.Range` RPC (default: 1000).
        #[arg(long, default_value_t = 1000)]
        page_size: i64,

        /// Optional explicit MVCC revision to pin the consistent export at (0 = current revision from Status).
        #[arg(long, default_value_t = 0)]
        revision: i64,

        /// Export and migrate Auth/RBAC Users, Roles, and Permissions (auto-enabled when source Auth is enabled).
        #[arg(long, default_value_t = false)]
        include_auth: bool,

        /// Optional YAML `EncryptionConfiguration` to encrypt the exported `KSDB` v2 backup file.
        #[arg(long)]
        encryption_config: Option<PathBuf>,
    },

    /// Near-zero-downtime blue/green live migration: consistent paginated initial sync at
    /// `snap_rev` followed by continuous `Watch` streaming (`snap_rev + 1..`) and optional
    /// `--verify` bidirectional byte-exact verification.
    Mirror {
        /// Comma-separated source Go `etcd` (or etcd v3) endpoints.
        #[arg(long)]
        from_endpoints: String,

        /// Comma-separated target `kvox` cluster endpoints.
        #[arg(long)]
        to_endpoints: String,

        /// Trusted CA certificate file (PEM) for TLS/mTLS connection to source cluster.
        #[arg(long)]
        cacert: Option<PathBuf>,

        /// Client certificate file (PEM) for mTLS connection to source cluster.
        #[arg(long)]
        cert: Option<PathBuf>,

        /// Client private key file (PEM) for mTLS connection to source cluster.
        #[arg(long)]
        key: Option<PathBuf>,

        /// Optional username (or `username:password`, discouraged) for Auth-enabled source cluster.
        /// Prefer `--password-file`, `KVOX_PASSWORD`/`ETCDCTL_PASSWORD`, or interactive prompt.
        #[arg(long)]
        user: Option<String>,

        /// File containing password for `--user` (avoids leaking password in process argv).
        #[arg(long)]
        password_file: Option<PathBuf>,

        /// Trusted CA certificate file (PEM) for TLS/mTLS connection to target cluster.
        #[arg(long)]
        to_cacert: Option<PathBuf>,

        /// Client certificate file (PEM) for mTLS connection to target cluster.
        #[arg(long)]
        to_cert: Option<PathBuf>,

        /// Client private key file (PEM) for mTLS connection to target cluster.
        #[arg(long)]
        to_key: Option<PathBuf>,

        /// Optional username (or `username:password`, discouraged) for Auth-enabled target cluster.
        /// Prefer `--to-password-file`, `KVOX_TO_PASSWORD`, or interactive prompt.
        #[arg(long)]
        to_user: Option<String>,

        /// File containing password for `--to-user` (avoids leaking password in process argv).
        #[arg(long)]
        to_password_file: Option<PathBuf>,

        /// Migrate Auth/RBAC Users, Roles, and Permissions alongside live KV mirroring.
        #[arg(long, default_value_t = false)]
        include_auth: bool,

        /// Perform full bidirectional byte-for-byte + SHA-256 verification on cutover.
        #[arg(long, default_value_t = false)]
        verify: bool,

        /// Maximum keys fetched per paginated `KV.Range` RPC during initial sync & verify.
        #[arg(long, default_value_t = 500)]
        page_size: i64,

        /// Progress logging interval in milliseconds (prints `lag_revisions` and sync rate).
        #[arg(long, default_value_t = 1000)]
        report_interval_ms: u64,

        /// Optional idle cutover timeout (ms): stop automatically once `lag_revisions == 0`
        /// for this duration (0 = run continuously until SIGINT/SIGTERM).
        #[arg(long, default_value_t = 0)]
        stop_after_idle_ms: u64,
    },

    /// Offline read-only diagnostics: WAL/ColdLog/Snapshot revision ranges, CRC32C health,
    /// encryption KeyID distribution, and Top-N key prefix space usage report.
    Inspect {
        /// Node data directory (`<dir>/{wal,cold,snap}`) to inspect read-only.
        #[arg(long)]
        data_dir: PathBuf,

        /// Optional YAML `EncryptionConfiguration` to decrypt & inspect revision/prefix stats.
        #[arg(long)]
        encryption_config: Option<PathBuf>,

        /// Number of top key prefixes to include in the space usage report (default: 10).
        #[arg(long, default_value_t = 10)]
        top: usize,

        /// Number of leading `/`-separated path segments used to group prefixes (default: 2).
        #[arg(long, default_value_t = 2)]
        prefix_depth: usize,

        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Offline full-disk CRC32C / AES-256-GCM AEAD / snapshot-chain integrity verifier.
    /// Exits 0 if 100% healthy, non-zero on any corruption or decryption failure.
    Verify {
        /// Node data directory (`<dir>/{wal,cold,snap}`) to verify read-only.
        #[arg(long)]
        data_dir: PathBuf,

        /// Optional YAML `EncryptionConfiguration` required to authenticate encrypted files.
        #[arg(long)]
        encryption_config: Option<PathBuf>,

        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Quorum-safe online defragmentation (`--cluster` strictly defragments Followers first,
    /// Leader last, aborting immediately on any single-node failure).
    Defrag {
        /// Comma-separated cluster endpoints (e.g. `127.0.0.1:2379,127.0.0.1:22379`).
        #[arg(long)]
        endpoints: String,

        /// Discover all cluster members via `MemberList` and orchestrate Followers-first, Leader-last.
        #[arg(long, default_value_t = false)]
        cluster: bool,

        /// Trusted CA certificate file (PEM) for TLS/mTLS connection.
        #[arg(long)]
        cacert: Option<PathBuf>,

        /// Client certificate file (PEM) for mTLS connection.
        #[arg(long)]
        cert: Option<PathBuf>,

        /// Client private key file (PEM) for mTLS connection.
        #[arg(long)]
        key: Option<PathBuf>,

        /// Optional username (or `username:password`, discouraged) for Auth-enabled clusters.
        #[arg(long)]
        user: Option<String>,

        /// File containing password for `--user`.
        #[arg(long)]
        password_file: Option<PathBuf>,

        /// Per-member RPC timeout in seconds (default: 30).
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,

        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SnapshotCmd {
    /// Verify SHA-256 checksum (and optional AES-256-GCM AEAD) and display metadata of an offline snapshot file.
    Status {
        /// Path to the snapshot file saved by `etcdctl snapshot save`.
        file: PathBuf,

        /// Optional YAML `EncryptionConfiguration` to authenticate encrypted `KSDB` v2 chunks.
        #[arg(long)]
        encryption_config: Option<PathBuf>,
    },

    /// Restore an offline snapshot into a fresh node data directory for disaster recovery.
    Restore {
        /// Path to the snapshot file saved by `etcdctl snapshot save`.
        file: PathBuf,

        /// Numeric node ID for this restored member (decimal or 0x-prefixed hex).
        #[arg(long)]
        id: String,

        /// Human-readable member name (defaults to `node-<id>`).
        #[arg(long)]
        name: Option<String>,

        /// Target data directory for the restored node (must not exist or must be empty).
        #[arg(long)]
        data_dir: PathBuf,

        /// New cluster peer list: `id=peer_host:port|client_host:port,...`
        #[arg(long)]
        peers: String,

        /// WAL/cold/snapshot fsync durability mode: `full`, `fsync`, or `none`.
        #[arg(long, default_value = "full")]
        wal_sync_mode: SyncMode,

        /// Record `https://` peer URLs in restored cluster metadata (for peer TLS/mTLS clusters).
        #[arg(long, default_value_t = false)]
        peer_tls: bool,

        /// Record `https://` client URLs in restored cluster metadata (for client TLS/mTLS clusters).
        #[arg(long, default_value_t = false)]
        client_tls: bool,

        /// Optional YAML `EncryptionConfiguration` (required to decrypt `KSDB` v2 backups and encrypt restored data_dir).
        #[arg(long)]
        encryption_config: Option<PathBuf>,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        TopCmd::Snapshot { action } => match action {
            SnapshotCmd::Status {
                file,
                encryption_config,
            } => {
                let enc = match encryption_config {
                    Some(p) => Some(EncryptionProvider::from_file(p)?),
                    None => None,
                };
                let info = inspect_offline_snapshot_with_encryption(&file, enc.as_deref())?;
                if info.encrypted {
                    println!(
                        "hash={:08x}, revision={}, compact_revision={}, total_keys={}, total_size={}, encrypted=true, key_id={}, sha256={}",
                        info.kv_hash,
                        info.revision,
                        info.compact_revision,
                        info.key_count,
                        info.total_size,
                        info.key_id.as_deref().unwrap_or("unknown"),
                        info.sha256_hex
                    );
                } else {
                    println!(
                        "hash={:08x}, revision={}, compact_revision={}, total_keys={}, total_size={}, sha256={}",
                        info.kv_hash,
                        info.revision,
                        info.compact_revision,
                        info.key_count,
                        info.total_size,
                        info.sha256_hex
                    );
                }
            }
            SnapshotCmd::Restore {
                file,
                id,
                name,
                data_dir,
                peers,
                wal_sync_mode,
                peer_tls,
                client_tls,
                encryption_config,
            } => {
                let node_id = parse_node_id(&id)?;
                let member_name = name.unwrap_or_else(|| format!("kvox-{node_id}"));
                let peer_specs = ServerConfig::parse_peers(&peers)?;
                let enc = match encryption_config {
                    Some(p) => Some(EncryptionProvider::from_file(p)?),
                    None => None,
                };
                let info = restore_offline_snapshot_with_encryption(
                    &file,
                    &data_dir,
                    node_id,
                    member_name,
                    &peer_specs,
                    peer_tls,
                    client_tls,
                    wal_sync_mode,
                    enc,
                )?;
                println!(
                    "restored snapshot '{}' into '{}' (node_id={}, revision={}, compact_revision={}, keys={}, hash={:08x})",
                    file.display(),
                    data_dir.display(),
                    node_id,
                    info.revision,
                    info.compact_revision,
                    info.key_count,
                    info.kv_hash
                );
            }
        },
        TopCmd::Migrate {
            from_endpoints,
            cacert,
            cert,
            key,
            user,
            password_file,
            out,
            to_endpoints,
            to_cacert,
            to_cert,
            to_key,
            to_user,
            to_password_file,
            page_size,
            revision,
            include_auth,
            encryption_config,
        } => {
            let enc = match encryption_config {
                Some(p) => Some(EncryptionProvider::from_file(p)?),
                None => None,
            };
            let env_user = env_non_empty(&["KVOX_USER", "ETCDCTL_USER"]);
            let env_pw = env_non_empty(&["KVOX_PASSWORD", "ETCDCTL_PASSWORD"]);
            let resolved_user = resolve_credentials(
                user.as_deref(),
                password_file.as_deref(),
                env_user.as_deref(),
                env_pw.as_deref(),
                "user",
                prompt_password_stdin,
            )?;
            let env_to_user = env_non_empty(&["KVOX_TO_USER"]);
            let env_to_pw = env_non_empty(&["KVOX_TO_PASSWORD"]);
            let resolved_to_user = resolve_credentials(
                to_user.as_deref(),
                to_password_file.as_deref(),
                env_to_user.as_deref(),
                env_to_pw.as_deref(),
                "to-user",
                prompt_password_stdin,
            )?;

            let from_tls = TlsConfig {
                cert_file: cert,
                key_file: key,
                trusted_ca_file: cacert,
                client_cert_auth: false,
            };
            let to_tls = TlsConfig {
                cert_file: to_cert,
                key_file: to_key,
                trusted_ca_file: to_cacert,
                client_cert_auth: false,
            };
            let from_eps = parse_endpoints(&from_endpoints, from_tls.is_configured())?;
            let to_eps = match to_endpoints {
                Some(raw) => parse_endpoints(&raw, to_tls.is_configured())?,
                None => Vec::new(),
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let summary = rt.block_on(run_migrate(MigrateOptions {
                from_endpoints: from_eps,
                from_tls,
                from_user: resolved_user,
                page_size,
                revision,
                out_path: out.clone(),
                to_endpoints: to_eps,
                to_tls,
                to_user: resolved_to_user,
                include_auth,
                encryption: enc,
            }))?;
            println!(
                "migrated from {} (version={}, revision={}, compact_revision={}, keys={}, leases={}, pages={}, value_bytes={}, hash={:08x})",
                summary.source_endpoint,
                summary.source_version,
                summary.revision,
                summary.compact_revision,
                summary.key_count,
                summary.lease_count,
                summary.pages_fetched,
                summary.total_value_bytes,
                summary.kv_hash
            );
            if summary.auth_migrated {
                println!(
                    "migrated Auth/RBAC (source_auth_enabled={}, users={}, roles={}, permissions={})",
                    summary.source_auth_enabled,
                    summary.users_migrated,
                    summary.roles_migrated,
                    summary.permissions_migrated
                );
                for note in &summary.auth_notes {
                    println!("note: {note}");
                }
            }
            if let (Some(path), Some(info)) = (out, summary.snapshot_info) {
                println!(
                    "wrote KSDB snapshot '{}' (size={} bytes, sha256={})",
                    path.display(),
                    info.total_size,
                    info.sha256_hex
                );
            }
            if summary.direct_imported_keys > 0 {
                println!(
                    "imported {} keys directly into target cluster",
                    summary.direct_imported_keys
                );
            }
        }
        TopCmd::Mirror {
            from_endpoints,
            to_endpoints,
            cacert,
            cert,
            key,
            user,
            password_file,
            to_cacert,
            to_cert,
            to_key,
            to_user,
            to_password_file,
            include_auth,
            verify,
            page_size,
            report_interval_ms,
            stop_after_idle_ms,
        } => {
            let env_user = env_non_empty(&["KVOX_USER", "ETCDCTL_USER"]);
            let env_pw = env_non_empty(&["KVOX_PASSWORD", "ETCDCTL_PASSWORD"]);
            let resolved_user = resolve_credentials(
                user.as_deref(),
                password_file.as_deref(),
                env_user.as_deref(),
                env_pw.as_deref(),
                "user",
                prompt_password_stdin,
            )?;
            let env_to_user = env_non_empty(&["KVOX_TO_USER"]);
            let env_to_pw = env_non_empty(&["KVOX_TO_PASSWORD"]);
            let resolved_to_user = resolve_credentials(
                to_user.as_deref(),
                to_password_file.as_deref(),
                env_to_user.as_deref(),
                env_to_pw.as_deref(),
                "to-user",
                prompt_password_stdin,
            )?;

            let from_tls = TlsConfig {
                cert_file: cert,
                key_file: key,
                trusted_ca_file: cacert,
                client_cert_auth: false,
            };
            let to_tls = TlsConfig {
                cert_file: to_cert,
                key_file: to_key,
                trusted_ca_file: to_cacert,
                client_cert_auth: false,
            };
            let from_eps = parse_endpoints(&from_endpoints, from_tls.is_configured())?;
            let to_eps = parse_endpoints(&to_endpoints, to_tls.is_configured())?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            let report = rt.block_on(async move {
                let (sd_tx, sd_rx) = tokio_watch::channel(false);
                tokio::spawn(async move {
                    let ctrl_c = tokio::signal::ctrl_c();
                    #[cfg(unix)]
                    {
                        use tokio::signal::unix::{signal, SignalKind};
                        if let Ok(mut term) = signal(SignalKind::terminate()) {
                            tokio::select! {
                                _ = ctrl_c => {}
                                _ = term.recv() => {}
                            }
                        } else {
                            let _ = ctrl_c.await;
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = ctrl_c.await;
                    }
                    let _ = sd_tx.send(true);
                });

                run_mirror(
                    MirrorOptions {
                        from_endpoints: from_eps,
                        from_tls,
                        from_user: resolved_user,
                        to_endpoints: to_eps,
                        to_tls,
                        to_user: resolved_to_user,
                        include_auth,
                        verify,
                        page_size,
                        report_interval_ms,
                        stop_after_idle_ms,
                    },
                    sd_rx,
                )
                .await
            })?;
            println!(
                "mirror completed: from={} (version={}) -> to={} snap_rev={} synced_rev={} target_rev={} lag_revisions={} compaction_resyncs={} initial_keys={} leases={} inc_puts={} inc_deletes={} auth_migrated={}",
                report.source_endpoint,
                report.source_version,
                report.target_endpoint,
                report.snap_revision,
                report.last_synced_revision,
                report.target_revision,
                report.lag_revisions,
                report.compaction_resyncs,
                report.initial_keys_synced,
                report.initial_leases_mapped,
                report.incremental_puts,
                report.incremental_deletes,
                report.auth_migrated
            );
            for note in &report.auth_notes {
                println!("note: {note}");
            }
            if report.verified {
                println!(
                    "verified=OK keys={} sha256={}",
                    report.verified_key_count, report.verified_sha256_hex
                );
            }
        }
        TopCmd::Inspect {
            data_dir,
            encryption_config,
            top,
            prefix_depth,
            json,
        } => {
            let enc = match encryption_config {
                Some(p) => Some(EncryptionProvider::from_file(p)?),
                None => None,
            };
            let report = inspect_data_dir(&data_dir, enc, top, prefix_depth)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("Data directory: {}", report.data_dir);
                println!(
                    "WAL:      segments={} bytes={} valid_frames={} (plain={} enc={}) crc_errors={} raft_index={:?}..={:?} term={:?}",
                    report.wal_segments,
                    report.wal_total_bytes,
                    report.wal_valid_frames,
                    report.wal_plaintext_frames,
                    report.wal_encrypted_frames,
                    report.wal_crc_errors,
                    report.wal_min_raft_index,
                    report.wal_max_raft_index,
                    report.wal_hard_state_term
                );
                println!(
                    "ColdLog:  segments={} bytes={} records={} (plain={} enc={}) errors={}",
                    report.cold_segments,
                    report.cold_total_bytes,
                    report.cold_total_records,
                    report.cold_plaintext_records,
                    report.cold_encrypted_records,
                    report.cold_errors
                );
                println!("Snapshots ({}):", report.snapshots.len());
                for s in &report.snapshots {
                    println!(
                        "  - {} kind={} v{} base={} last_idx={} term={} size={} enc={} key_id={} crc_ok={}{}",
                        s.file,
                        s.kind,
                        s.version,
                        s.base_index,
                        s.last_index,
                        s.last_term,
                        s.size_bytes,
                        s.encrypted,
                        s.key_id.as_deref().unwrap_or("none"),
                        s.crc_ok,
                        s.error
                            .as_deref()
                            .map(|e| format!(" err={e}"))
                            .unwrap_or_default()
                    );
                }
                if !report.key_id_distribution.is_empty() {
                    println!("KeyID distribution:");
                    for (kid, cnt) in &report.key_id_distribution {
                        println!("  - {kid}: {cnt} items");
                    }
                }
                if let (Some(comp), Some(cur)) =
                    (report.revision_min_compacted, report.revision_current)
                {
                    println!(
                        "MVCC:     revision_range={}..={} live_keys={} live_bytes={} hash={}",
                        comp,
                        cur,
                        report.live_key_count.unwrap_or(0),
                        report.live_total_bytes.unwrap_or(0),
                        report
                            .mvcc_hash
                            .map(|h| format!("{h:08x}"))
                            .unwrap_or_else(|| "n/a".into())
                    );
                }
                if let Some(ref note) = report.mvcc_note {
                    println!("Note:     {note}");
                }
                if !report.top_prefixes.is_empty() {
                    println!("Top key prefixes by live size:");
                    for p in &report.top_prefixes {
                        println!(
                            "  - {:<32} keys={:<8} bytes={:<12} ({:.1}%)",
                            p.prefix, p.key_count, p.total_bytes, p.pct_bytes
                        );
                    }
                }
            }
        }
        TopCmd::Verify {
            data_dir,
            encryption_config,
            json,
        } => {
            let enc = match encryption_config {
                Some(p) => Some(EncryptionProvider::from_file(p)?),
                None => None,
            };
            let report = verify_data_dir(&data_dir, enc)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "verify {}: healthy={} wal_segs={} wal_frames={} cold_segs={} cold_records={} snapshots={} rev={:?} keys={:?} hash={}",
                    report.data_dir,
                    report.healthy,
                    report.wal_segments_checked,
                    report.wal_frames_verified,
                    report.cold_segments_checked,
                    report.cold_records_verified,
                    report.snapshots_verified,
                    report.replay_revision,
                    report.replay_key_count,
                    report
                        .replay_hash
                        .map(|h| format!("{h:08x}"))
                        .unwrap_or_else(|| "n/a".into())
                );
                for err in &report.errors {
                    eprintln!("ERROR: {err}");
                }
            }
            if !report.healthy {
                std::process::exit(1);
            }
        }
        TopCmd::Defrag {
            endpoints,
            cluster,
            cacert,
            cert,
            key,
            user,
            password_file,
            timeout_secs,
            json,
        } => {
            let env_user = env_non_empty(&["KVOX_USER", "ETCDCTL_USER"]);
            let env_pw = env_non_empty(&["KVOX_PASSWORD", "ETCDCTL_PASSWORD"]);
            let resolved_user = resolve_credentials(
                user.as_deref(),
                password_file.as_deref(),
                env_user.as_deref(),
                env_pw.as_deref(),
                "user",
                prompt_password_stdin,
            )?;
            let tls = TlsConfig {
                cert_file: cert,
                key_file: key,
                trusted_ca_file: cacert,
                client_cert_auth: false,
            };
            let eps = parse_endpoints(&endpoints, tls.is_configured())?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let report = rt.block_on(run_cluster_defrag(ClusterDefragOptions {
                endpoints: eps,
                cluster,
                tls,
                user: resolved_user,
                timeout: Duration::from_secs(timeout_secs.max(1)),
            }))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for r in &report.results {
                    println!(
                        "defragmented {:<8} {} (id={:x}) db_size: {} -> {} (in_use={}) in {}ms",
                        r.role,
                        r.endpoint,
                        r.member_id,
                        r.db_size_before,
                        r.db_size_after,
                        r.db_size_in_use_after,
                        r.elapsed_ms
                    );
                }
            }
        }
    }
    Ok(())
}
