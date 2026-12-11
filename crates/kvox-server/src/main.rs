use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args as ClapArgs, Parser, Subcommand};
use kvox_server::config::TlsConfig;
use kvox_server::proxy::parse_wan_delays;
use kvox_server::{run_proxy, run_server, ProxyConfig, ServerConfig};
use kvox_storage::SyncMode;
use tokio::sync::watch;

/// High-performance mimalloc global allocator with aggressive OS page return
/// (`MADV_FREE_REUSABLE` on macOS Darwin), ensuring RSS immediately drops after
/// MVCC Compaction & cold-tier spilling instead of lingering in system heap arenas.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "kvox",
    version,
    about = "High-performance etcd v3 wire-compatible distributed KV store and CURP 1-RTT accelerator proxy"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<KvoxSubcommand>,

    #[command(flatten)]
    server: ServerArgs,
}

#[derive(Debug, Subcommand)]
enum KvoxSubcommand {
    /// Run a transparent etcd v3 gRPC accelerator proxy using CURP 1-RTT Fast Path.
    Proxy(ProxyArgs),
}

#[derive(Debug, ClapArgs)]
struct ProxyArgs {
    /// Local etcd v3 gRPC listen address for unmodified clients (`etcdctl`, `clientv3`, `kube-apiserver`).
    #[arg(long, default_value = "127.0.0.1:23790")]
    listen_addr: SocketAddr,

    /// Comma-separated backend `kvox` cluster client endpoints (e.g. `127.0.0.1:2379,127.0.0.1:22379,127.0.0.1:32379`).
    #[arg(long)]
    endpoints: String,

    /// Optional HTTP address for Prometheus `/metrics` and `/health`.
    #[arg(long)]
    metrics_addr: Option<SocketAddr>,

    /// Periodic interval (ms) to refresh backend cluster membership and leadership via `Curp.FetchCluster`.
    #[arg(long, default_value_t = 2_000)]
    topology_refresh_ms: u64,

    /// Path to inbound client TLS server certificate file (PEM).
    #[arg(long)]
    cert_file: Option<PathBuf>,

    /// Path to inbound client TLS server private key file (PEM).
    #[arg(long)]
    key_file: Option<PathBuf>,

    /// Path to inbound client TLS trusted CA certificate file (PEM) for mTLS.
    #[arg(long)]
    trusted_ca_file: Option<PathBuf>,

    /// Enable client certificate authentication (mTLS) on the proxy listen port.
    #[arg(long, default_value_t = false)]
    client_cert_auth: bool,

    /// Path to backend cluster trusted CA certificate file (PEM) for outbound TLS/mTLS.
    #[arg(long)]
    backend_cacert: Option<PathBuf>,

    /// Path to backend client certificate file (PEM) for outbound mTLS to `kvox` nodes.
    #[arg(long)]
    backend_cert: Option<PathBuf>,

    /// Path to backend client private key file (PEM) for outbound mTLS to `kvox` nodes.
    #[arg(long)]
    backend_key: Option<PathBuf>,

    /// Periodic interval (seconds) to check inbound TLS cert/key/CA files for zero-downtime hot reload.
    #[arg(long, default_value_t = kvox_server::config::DEFAULT_TLS_RELOAD_INTERVAL_SECS)]
    tls_reload_interval_secs: u64,

    /// Optional comma-separated simulated per-node one-way WAN latencies (ms), e.g. `20,20,20` (40ms RTT).
    #[arg(long)]
    wan_one_way_ms: Option<String>,

    /// Bypass CURP 1-RTT Fast Path and forward writes over standard 2-RTT Raft (for A/B WAN benchmarks).
    #[arg(long, default_value_t = false)]
    disable_curp: bool,
}

#[derive(Debug, ClapArgs)]
struct ServerArgs {
    /// Unique numeric node ID in the cluster (decimal or `0x`-prefixed hex, e.g. 1, 2, 3, 0x4).
    #[arg(long, default_value = "1", value_parser = kvox_server::config::parse_node_id)]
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

    /// Data directory for WAL segments, cold ValueLog, and snapshots.
    #[arg(long, default_value = "./kvox-data")]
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

    /// Trigger staggered background incremental snapshot & WAL purge every N applied Raft entries (0 disables).
    #[arg(long, default_value_t = 25_000)]
    snapshot_entries: u64,

    /// Enable 0-RTT monotonic-clock LeaseRead on the leader.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    lease_read: bool,

    /// Artificial one-way latency injected on peer TCP links (ms) for WAN benchmarks.
    #[arg(long, default_value_t = 0)]
    peer_latency_ms: u64,

    /// Backend storage space quota in bytes (default 2 GiB; 0 uses default; <0 disables).
    #[arg(long, default_value_t = 2 * 1024 * 1024 * 1024)]
    quota_backend_bytes: i64,

    /// Bounded LRU cache budget in MiB for cold ValueLog reads.
    #[arg(long, default_value_t = 4)]
    cold_cache_mib: usize,

    /// Cold ValueLog segment size in MiB.
    #[arg(long, default_value_t = 16)]
    cold_segment_mib: u32,

    /// Rate limit in MiB/s for background snapshot writes (0 disables).
    #[arg(long, default_value_t = 16)]
    snapshot_rate_mib: u64,

    /// Periodic interval (seconds) for Watch streams created with `progress_notify = true`.
    #[arg(long, default_value_t = 10)]
    watch_progress_notify_interval_secs: u64,

    /// Cluster bootstrap state: `new` (initial cluster) or `existing` (joining an existing cluster as learner/member).
    #[arg(long, default_value = "new")]
    initial_cluster_state: String,

    /// Path to the client server TLS certificate file (PEM).
    #[arg(long)]
    cert_file: Option<PathBuf>,

    /// Path to the client server TLS private key file (PEM).
    #[arg(long)]
    key_file: Option<PathBuf>,

    /// Path to the client server TLS trusted CA certificate file (PEM) for mTLS.
    #[arg(long)]
    trusted_ca_file: Option<PathBuf>,

    /// Enable client certificate authentication (mTLS) on the client gRPC port.
    #[arg(long, default_value_t = false)]
    client_cert_auth: bool,

    /// Path to the peer server/client TLS certificate file (PEM).
    #[arg(long)]
    peer_cert_file: Option<PathBuf>,

    /// Path to the peer server/client TLS private key file (PEM).
    #[arg(long)]
    peer_key_file: Option<PathBuf>,

    /// Path to the peer TLS trusted CA certificate file (PEM).
    #[arg(long)]
    peer_trusted_ca_file: Option<PathBuf>,

    /// Enable peer certificate authentication (mTLS) on internal Raft peer transport.
    #[arg(long, default_value_t = false)]
    peer_client_cert_auth: bool,

    /// Periodic interval (seconds) to check TLS cert/key/CA files for zero-downtime hot reload (0 = SIGHUP only).
    #[arg(long, default_value_t = kvox_server::config::DEFAULT_TLS_RELOAD_INTERVAL_SECS)]
    tls_reload_interval_secs: u64,
}

fn spawn_shutdown_signal() -> watch::Receiver<bool> {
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
    sd_rx
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let sd_rx = spawn_shutdown_signal();

    if let Some(KvoxSubcommand::Proxy(p)) = cli.command {
        let endpoints: Vec<String> = p
            .endpoints
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let wan_one_way_ms =
            parse_wan_delays(p.wan_one_way_ms.as_deref()).map_err(|e| anyhow::anyhow!("{e}"))?;
        let pcfg = ProxyConfig {
            listen_addr: p.listen_addr,
            endpoints,
            client_tls: TlsConfig {
                cert_file: p.cert_file,
                key_file: p.key_file,
                trusted_ca_file: p.trusted_ca_file,
                client_cert_auth: p.client_cert_auth,
            },
            backend_tls: TlsConfig {
                cert_file: p.backend_cert,
                key_file: p.backend_key,
                trusted_ca_file: p.backend_cacert,
                client_cert_auth: false,
            },
            metrics_addr: p.metrics_addr,
            topology_refresh_ms: p.topology_refresh_ms,
            tls_reload_interval_secs: p.tls_reload_interval_secs,
            wan_one_way_ms,
            disable_curp: p.disable_curp,
        };
        run_proxy(pcfg, sd_rx)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        return Ok(());
    }

    let args = cli.server;
    let peers_str = args.peers.unwrap_or_else(|| {
        format!(
            "{}={}|{}",
            args.id, args.listen_peer_addr, args.listen_client_addr
        )
    });
    let peers = ServerConfig::parse_peers(&peers_str)
        .map_err(|e| anyhow::anyhow!("invalid --peers: {e}"))?;

    let initial_cluster_state_existing =
        match args.initial_cluster_state.to_ascii_lowercase().as_str() {
            "new" => false,
            "existing" => true,
            other => anyhow::bail!(
                "invalid --initial-cluster-state '{other}', expected 'new' or 'existing'"
            ),
        };

    let cfg = ServerConfig {
        node_id: args.id,
        name: args.name.unwrap_or_else(|| format!("kvox-{}", args.id)),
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
        quota_backend_bytes: args.quota_backend_bytes,
        cold_cache_bytes: args.cold_cache_mib * 1024 * 1024,
        cold_segment_bytes: args.cold_segment_mib * 1024 * 1024,
        snapshot_rate_bytes_per_sec: args.snapshot_rate_mib * 1024 * 1024,
        watch_progress_notify_interval_secs: args.watch_progress_notify_interval_secs,
        initial_cluster_state_existing,
        client_tls: TlsConfig {
            cert_file: args.cert_file,
            key_file: args.key_file,
            trusted_ca_file: args.trusted_ca_file,
            client_cert_auth: args.client_cert_auth,
        },
        peer_tls: TlsConfig {
            cert_file: args.peer_cert_file,
            key_file: args.peer_key_file,
            trusted_ca_file: args.peer_trusted_ca_file,
            client_cert_auth: args.peer_client_cert_auth,
        },
        tls_reload_interval_secs: args.tls_reload_interval_secs,
    };

    run_server(cfg, sd_rx)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}
