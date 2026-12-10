use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;
use retcd_server::{run_server, ServerConfig};
use retcd_storage::SyncMode;
use tokio::sync::watch;

#[derive(Debug, Parser)]
#[command(
    name = "retcd",
    about = "High-performance etcd v3 wire-compatible distributed KV store"
)]
struct Args {
    /// Unique numeric node ID in the cluster (1, 2, 3, ...).
    #[arg(long, default_value_t = 1)]
    id: u64,

    /// Human-readable member name.
    #[arg(long)]
    name: Option<String>,

    /// Numeric cluster ID returned in etcd ResponseHeader.
    #[arg(long, default_value_t = 1)]
    cluster_id: u64,

    /// Client gRPC listen address.
    #[arg(long, default_value = "127.0.0.1:2379")]
    listen_client_addr: SocketAddr,

    /// Internal peer Raft binary TCP listen address.
    #[arg(long, default_value = "127.0.0.1:2380")]
    listen_peer_addr: SocketAddr,

    /// Optional HTTP address for Prometheus `/metrics` and `/health`.
    #[arg(long)]
    metrics_addr: Option<SocketAddr>,

    /// Data directory for WAL segments and snapshots.
    #[arg(long, default_value = "./retcd-data")]
    data_dir: PathBuf,

    /// Static cluster peers in `id=peer_addr|client_addr,...` format.
    #[arg(long)]
    peers: Option<String>,

    /// WAL durability barrier mode: `full` (F_FULLFSYNC on macOS), `fsync`, or `none`.
    #[arg(long, default_value = "full")]
    wal_sync_mode: SyncMode,

    /// WAL segment preallocation size in MiB.
    #[arg(long, default_value_t = 64)]
    wal_segment_mib: u64,

    /// Minimum Raft election timeout in milliseconds.
    #[arg(long, default_value_t = 300)]
    election_timeout_min_ms: u64,

    /// Maximum Raft election timeout in milliseconds.
    #[arg(long, default_value_t = 600)]
    election_timeout_max_ms: u64,

    /// Raft heartbeat interval in milliseconds.
    #[arg(long, default_value_t = 50)]
    heartbeat_interval_ms: u64,

    /// Trigger background snapshot & WAL purge every N applied Raft entries (0 disables).
    #[arg(long, default_value_t = 100_000)]
    snapshot_entries: u64,

    /// Enable 0-RTT monotonic-clock LeaseRead on the leader.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    lease_read: bool,

    /// Artificial one-way latency injected on peer TCP links (ms) for WAN benchmarks.
    #[arg(long, default_value_t = 0)]
    peer_latency_ms: u64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let peers_str = args.peers.unwrap_or_else(|| {
        format!(
            "{}={}|{}",
            args.id, args.listen_peer_addr, args.listen_client_addr
        )
    });
    let peers = ServerConfig::parse_peers(&peers_str)
        .map_err(|e| anyhow::anyhow!("invalid --peers: {e}"))?;

    let cfg = ServerConfig {
        node_id: args.id,
        name: args.name.unwrap_or_else(|| format!("retcd-{}", args.id)),
        cluster_id: args.cluster_id,
        listen_client_addr: args.listen_client_addr,
        listen_peer_addr: args.listen_peer_addr,
        metrics_addr: args.metrics_addr,
        data_dir: args.data_dir,
        peers,
        wal_sync_mode: args.wal_sync_mode,
        wal_segment_size: args.wal_segment_mib * 1024 * 1024,
        election_timeout_min_ms: args.election_timeout_min_ms,
        election_timeout_max_ms: args.election_timeout_max_ms,
        heartbeat_interval_ms: args.heartbeat_interval_ms,
        snapshot_entries: args.snapshot_entries,
        lease_read_enabled: args.lease_read,
        peer_latency_ms: args.peer_latency_ms,
    };

    let (sd_tx, sd_rx) = watch::channel(false);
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
        tracing::info!("received shutdown signal, draining gracefully");
        let _ = sd_tx.send(true);
    });

    run_server(cfg, sd_rx)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}
