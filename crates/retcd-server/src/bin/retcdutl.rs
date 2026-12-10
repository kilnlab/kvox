//! `retcdutl`: offline administration & disaster-recovery utility for `retcd` snapshots
//! (compatible with files exported by `etcdctl snapshot save`).

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use retcd_server::config::{parse_node_id, ServerConfig};
use retcd_server::snapshot_io::{inspect_offline_snapshot, restore_offline_snapshot};
use retcd_storage::SyncMode;

#[derive(Debug, Parser)]
#[command(
    name = "retcdutl",
    version,
    about = "Offline administration & disaster-recovery utility for retcd"
)]
struct Cli {
    #[command(subcommand)]
    command: TopCmd,
}

#[derive(Debug, Subcommand)]
enum TopCmd {
    /// Inspect or restore offline cluster snapshots created by `etcdctl snapshot save`.
    Snapshot {
        #[command(subcommand)]
        action: SnapshotCmd,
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
                let member_name = name.unwrap_or_else(|| format!("retcd-{node_id}"));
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
    }
    Ok(())
}
