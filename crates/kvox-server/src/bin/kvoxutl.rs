//! `kvoxutl`: offline administration, disaster-recovery, and live Go `etcd` migration utility
//! for `kvox` snapshots (`KSDB` v1, compatible with `etcdctl snapshot save`).

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use kvox_server::config::{parse_node_id, ServerConfig, TlsConfig};
use kvox_server::migrate::{parse_endpoints, run_migrate, MigrateOptions};
use kvox_server::mirror::{run_mirror, MirrorOptions};
use kvox_server::snapshot_io::{inspect_offline_snapshot, restore_offline_snapshot};
use kvox_storage::SyncMode;
use tokio::sync::watch as tokio_watch;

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

        /// Optional `username:password` credentials for Auth-enabled source etcd.
        #[arg(long)]
        user: Option<String>,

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

        /// Optional `username:password` credentials for Auth-enabled target cluster.
        #[arg(long)]
        to_user: Option<String>,

        /// Maximum keys fetched per paginated `KV.Range` RPC (default: 1000).
        #[arg(long, default_value_t = 1000)]
        page_size: i64,

        /// Optional explicit MVCC revision to pin the consistent export at (0 = current revision from Status).
        #[arg(long, default_value_t = 0)]
        revision: i64,

        /// Export and migrate Auth/RBAC Users, Roles, and Permissions (auto-enabled when source Auth is enabled).
        #[arg(long, default_value_t = false)]
        include_auth: bool,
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

        /// Optional `username:password` credentials for Auth-enabled source cluster.
        #[arg(long)]
        user: Option<String>,

        /// Trusted CA certificate file (PEM) for TLS/mTLS connection to target cluster.
        #[arg(long)]
        to_cacert: Option<PathBuf>,

        /// Client certificate file (PEM) for mTLS connection to target cluster.
        #[arg(long)]
        to_cert: Option<PathBuf>,

        /// Client private key file (PEM) for mTLS connection to target cluster.
        #[arg(long)]
        to_key: Option<PathBuf>,

        /// Optional `username:password` credentials for Auth-enabled target cluster.
        #[arg(long)]
        to_user: Option<String>,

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
}

#[derive(Debug, Subcommand)]
enum SnapshotCmd {
    /// Verify SHA-256 checksum and display metadata of an offline snapshot file.
    Status {
        /// Path to the snapshot file saved by `etcdctl snapshot save`.
        file: PathBuf,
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
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        TopCmd::Snapshot { action } => match action {
            SnapshotCmd::Status { file } => {
                let info = inspect_offline_snapshot(&file)?;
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
            SnapshotCmd::Restore {
                file,
                id,
                name,
                data_dir,
                peers,
                wal_sync_mode,
                peer_tls,
                client_tls,
            } => {
                let node_id = parse_node_id(&id)?;
                let member_name = name.unwrap_or_else(|| format!("kvox-{node_id}"));
                let peer_specs = ServerConfig::parse_peers(&peers)?;
                let info = restore_offline_snapshot(
                    &file,
                    &data_dir,
                    node_id,
                    member_name,
                    &peer_specs,
                    peer_tls,
                    client_tls,
                    wal_sync_mode,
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
            out,
            to_endpoints,
            to_cacert,
            to_cert,
            to_key,
            to_user,
            page_size,
            revision,
            include_auth,
        } => {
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
                from_user: user,
                page_size,
                revision,
                out_path: out.clone(),
                to_endpoints: to_eps,
                to_tls,
                to_user,
                include_auth,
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
            to_cacert,
            to_cert,
            to_key,
            to_user,
            include_auth,
            verify,
            page_size,
            report_interval_ms,
            stop_after_idle_ms,
        } => {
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
                        from_user: user,
                        to_endpoints: to_eps,
                        to_tls,
                        to_user,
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
                "mirror completed: from={} (version={}) -> to={} snap_rev={} synced_rev={} initial_keys={} leases={} inc_puts={} inc_deletes={} auth_migrated={}",
                report.source_endpoint,
                report.source_version,
                report.target_endpoint,
                report.snap_revision,
                report.last_synced_revision,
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
    }
    Ok(())
}
