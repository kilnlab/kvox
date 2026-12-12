use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args as ClapArgs, Parser, Subcommand};
use kvox_server::config::{
    normalize_url_with_scheme, parse_all_url_socket_addrs, parse_auto_compaction_retention,
    parse_first_url_socket_addr, parse_initial_cluster, parse_node_id, stable_hash_id,
    AutoCompactionMode, EtcdYamlConfig, PeerEndpoint, TlsConfig,
    DEFAULT_GRACEFUL_TRANSFER_TIMEOUT_MS, DEFAULT_MAX_REQUEST_BYTES, DEFAULT_MAX_WATCHERS_GLOBAL,
    DEFAULT_MAX_WATCHERS_PER_STREAM, DEFAULT_QUOTA_BACKEND_BYTES, DEFAULT_SNAPSHOT_BYTES,
    DEFAULT_TLS_RELOAD_INTERVAL_SECS,
};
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
    Proxy(Box<ProxyArgs>),
    /// Built-in distroless-compatible HTTP health probe (no curl/sh required).
    Healthcheck {
        /// Optional explicit HTTP probe URL (defaults to trying 127.0.0.1:9091/health then 127.0.0.1:2379/livez).
        #[arg(long)]
        url: Option<String>,
    },
    /// Built-in distroless-compatible sleep utility for Kubernetes `preStop` lifecycle hooks.
    Sleep {
        /// Seconds to sleep before exiting 0.
        seconds: u64,
    },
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
    #[arg(long, default_value_t = DEFAULT_TLS_RELOAD_INTERVAL_SECS)]
    tls_reload_interval_secs: u64,

    /// Optional comma-separated simulated per-node one-way WAN latencies (ms), e.g. `20,20,20` (40ms RTT).
    #[arg(long)]
    wan_one_way_ms: Option<String>,

    /// Opt-in CURP 1-RTT Fast Path in `kvox proxy` (default: false — forwards standard 2-RTT Raft
    /// unless `--enable-curp` is explicitly enabled and backend nodes run with `--enable-curp`).
    #[arg(long, default_value_t = false)]
    enable_curp: bool,

    /// Explicitly bypass CURP 1-RTT Fast Path and forward writes over standard 2-RTT Raft
    /// (overrides `--enable-curp` for A/B WAN benchmarks).
    #[arg(long, default_value_t = false)]
    disable_curp: bool,
}

#[derive(Debug, ClapArgs)]
struct ServerArgs {
    /// Path to a native etcd-compatible YAML configuration file (`etcd.conf.yml`).
    #[arg(long)]
    config_file: Option<PathBuf>,

    /// Unique numeric node ID in the cluster (decimal, `0x`-hex, or `auto` to derive `ordinal + 1` from StatefulSet `--name` / `POD_NAME`).
    #[arg(long)]
    id: Option<String>,

    /// Human-readable member name (native etcd `--name` / `ETCD_NAME`).
    #[arg(long)]
    name: Option<String>,

    /// Numeric cluster ID returned in etcd ResponseHeader.
    #[arg(long)]
    cluster_id: Option<u64>,

    /// Client gRPC listen address (`kvox` native format, e.g. `127.0.0.1:2379`).
    #[arg(long)]
    listen_client_addr: Option<SocketAddr>,

    /// Native etcd client listen URLs (e.g. `http://127.0.0.1:2379`).
    #[arg(long)]
    listen_client_urls: Option<String>,

    /// Native etcd advertised client URLs (e.g. `http://127.0.0.1:2379`).
    #[arg(long)]
    advertise_client_urls: Option<String>,

    /// Internal peer Raft binary TCP listen address (`kvox` native format, e.g. `127.0.0.1:2380`).
    #[arg(long)]
    listen_peer_addr: Option<SocketAddr>,

    /// Native etcd peer listen URLs (e.g. `http://127.0.0.1:2380`).
    #[arg(long)]
    listen_peer_urls: Option<String>,

    /// Native etcd initial advertised peer URLs (e.g. `http://127.0.0.1:2380`).
    #[arg(long)]
    initial_advertise_peer_urls: Option<String>,

    /// Optional HTTP address for Prometheus `/metrics`, `/livez`, `/readyz`, and `/health`.
    #[arg(long)]
    metrics_addr: Option<SocketAddr>,

    /// Native etcd metrics listen URLs (e.g. `http://127.0.0.1:2381`).
    #[arg(long)]
    listen_metrics_urls: Option<String>,

    /// Data directory for WAL segments, cold ValueLog, paged index, and snapshots.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Static cluster peers in `id=peer_addr|client_addr,...` format (`kvox` native format).
    #[arg(long)]
    peers: Option<String>,

    /// Native etcd initial cluster configuration (`name1=http://host1:2380,name2=http://host2:2380`).
    #[arg(long)]
    initial_cluster: Option<String>,

    /// Native etcd initial cluster token used to derive deterministic cluster & member IDs.
    #[arg(long)]
    initial_cluster_token: Option<String>,

    /// WAL durability barrier mode: `full` (F_FULLFSYNC on macOS), `fsync`, or `none`.
    #[arg(long)]
    wal_sync_mode: Option<SyncMode>,

    /// WAL segment preallocation size in MiB.
    #[arg(long)]
    wal_segment_mib: Option<u64>,

    /// Minimum Raft election timeout in milliseconds.
    #[arg(long)]
    election_timeout_min_ms: Option<u64>,

    /// Maximum Raft election timeout in milliseconds.
    #[arg(long)]
    election_timeout_max_ms: Option<u64>,

    /// Native etcd Raft election timeout in milliseconds (sets `[timeout, 2*timeout)`).
    #[arg(long)]
    election_timeout: Option<u64>,

    /// Raft heartbeat interval in milliseconds.
    #[arg(long)]
    heartbeat_interval_ms: Option<u64>,

    /// Native etcd Raft heartbeat interval in milliseconds.
    #[arg(long)]
    heartbeat_interval: Option<u64>,

    /// Trigger staggered background snapshot & WAL purge every N applied Raft entries (0 disables).
    #[arg(long)]
    snapshot_entries: Option<u64>,

    /// Native etcd alias for `--snapshot-entries`.
    #[arg(long)]
    snapshot_count: Option<u64>,

    /// Raft log byte threshold triggering snapshot & WAL compaction (default 64 MiB; 0 disables).
    #[arg(long)]
    snapshot_bytes: Option<u64>,

    /// Opt-in 0-RTT monotonic-clock LeaseRead on the leader (default: false; uses quorum Batched
    /// ReadIndex by default. Only enable when host monotonic clock drift is strictly bounded and
    /// unbounded VM live-migration/SIGSTOP pauses cannot occur).
    #[arg(long, action = clap::ArgAction::Set)]
    lease_read: Option<bool>,

    /// Opt-in CURP 1-RTT Fast Path (`Curp.Propose` / `Curp.WaitSynced`; default: false).
    #[arg(long, default_value_t = false)]
    enable_curp: bool,

    /// Reject membership changes that would lose active quorum (default: true).
    #[arg(long, action = clap::ArgAction::Set)]
    strict_reconfig_check: Option<bool>,

    /// Artificial one-way latency injected on peer TCP links (ms) for WAN benchmarks.
    #[arg(long)]
    peer_latency_ms: Option<u64>,

    /// Backend storage space quota in bytes (default 2 GiB; 0 uses default; <0 disables).
    #[arg(long, allow_hyphen_values = true)]
    quota_backend_bytes: Option<i64>,

    /// Adaptive RAM budget in bytes (`0` => auto 62% of cgroup/host physical RAM).
    #[arg(long)]
    memory_budget_bytes: Option<usize>,

    /// Minimum free filesystem space redline in bytes (`0` => auto `min(10%, 512 MiB)`).
    #[arg(long)]
    disk_min_free_bytes: Option<u64>,

    /// Maximum client gRPC request payload size in bytes (default 10 MiB; native etcd `--max-request-bytes`).
    #[arg(long)]
    max_request_bytes: Option<usize>,

    /// Multi-key non-streaming `Range` response byte fuse (`0` => auto).
    #[arg(long)]
    max_range_response_bytes: Option<usize>,

    /// Maximum concurrent client TCP connections (`0` => auto from `RLIMIT_NOFILE`).
    #[arg(long)]
    max_client_conns: Option<usize>,

    /// Maximum total active Watchers across the entire server.
    #[arg(long)]
    max_watchers_global: Option<usize>,

    /// Maximum active Watchers multiplexed on one HTTP/2 Watch stream.
    #[arg(long)]
    max_watchers_per_stream: Option<usize>,

    /// Server-side auto-compaction mode: `periodic` (default) or `revision`.
    #[arg(long)]
    auto_compaction_mode: Option<String>,

    /// Server-side auto-compaction retention (e.g. `1h`, `30m`, `5m` for periodic; `1000` for revision; `0` disables).
    #[arg(long)]
    auto_compaction_retention: Option<String>,

    /// Bounded LRU cache budget in MiB for cold ValueLog reads.
    #[arg(long)]
    cold_cache_mib: Option<usize>,

    /// Cold ValueLog segment size in MiB.
    #[arg(long)]
    cold_segment_mib: Option<u32>,

    /// Rate limit in MiB/s for background snapshot writes (0 disables).
    #[arg(long)]
    snapshot_rate_mib: Option<u64>,

    /// Periodic interval (seconds) for Watch streams created with `progress_notify = true`.
    #[arg(long)]
    watch_progress_notify_interval_secs: Option<u64>,

    /// Cluster bootstrap state: `new` (initial cluster) or `existing` (joining an existing cluster as learner/member).
    #[arg(long)]
    initial_cluster_state: Option<String>,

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
    #[arg(long)]
    tls_reload_interval_secs: Option<u64>,

    /// Maximum wait (ms) for automatic `MoveLeader` handoff on `SIGTERM`/`SIGINT` before draining.
    #[arg(long)]
    graceful_transfer_timeout_ms: Option<u64>,

    /// Path to YAML `EncryptionConfiguration` enabling pure-Rust AES-256-GCM Encryption-at-Rest
    /// across WAL, ColdLog, snapshots, and offline `KSDB` backups (hot-reloadable via SIGHUP).
    #[arg(long)]
    encryption_config: Option<PathBuf>,

    /// Path to structured JSONL security audit log (disabled by default; zero overhead when unset).
    #[arg(long)]
    audit_log_path: Option<PathBuf>,

    /// Maximum size in MiB of the security audit log before size-based rotation (default: 100 MiB).
    #[arg(long)]
    audit_log_max_mb: Option<u64>,

    /// Log level (`error`, `warn`, `info`, `debug`, `trace`; overridden by `RUST_LOG`).
    #[arg(long)]
    log_level: Option<String>,

    // ---- Common kubeadm / systemd etcd CLI compatibility flags ----
    /// Rejects `true` explicitly (etcd v2 API is not supported).
    #[arg(long, action = clap::ArgAction::Set)]
    enable_v2: Option<bool>,

    /// Rejects `true` explicitly (use `kvoxutl snapshot restore` for safe disaster recovery).
    #[arg(long, default_value_t = false)]
    force_new_cluster: bool,

    /// Rejects non-empty values explicitly (kvox uses rustls safe TLS 1.2/1.3 defaults).
    #[arg(long)]
    cipher_suites: Option<String>,

    /// Rejects `true` explicitly (provide explicit PEM certs via --cert-file/--key-file).
    #[arg(long, default_value_t = false)]
    auto_tls: bool,

    /// Rejects `true` explicitly (provide explicit PEM certs via --peer-cert-file/--peer-key-file).
    #[arg(long, default_value_t = false)]
    peer_auto_tls: bool,

    /// Accepted for drop-in kubeadm/systemd etcd compatibility (cosmetic/no-op).
    #[arg(long)]
    logger: Option<String>,

    /// Accepted for drop-in kubeadm/systemd etcd compatibility (cosmetic/no-op).
    #[arg(long)]
    log_outputs: Option<String>,

    /// Accepted for drop-in kubeadm/systemd etcd compatibility (`basic` or `extensive`).
    #[arg(long)]
    metrics: Option<String>,

    /// Accepted for drop-in kubeadm/systemd etcd compatibility (kvox always verifies WAL/cold CRC32C on startup).
    #[arg(long, action = clap::ArgAction::Set)]
    experimental_initial_corrupt_check: Option<bool>,

    /// Accepted for drop-in kubeadm/systemd etcd compatibility (mapped to `--watch-progress-notify-interval-secs`).
    #[arg(long)]
    experimental_watch_progress_notify_interval: Option<String>,

    /// Accepted for drop-in kubeadm/systemd etcd compatibility (cosmetic/no-op).
    #[arg(long)]
    max_snapshots: Option<u64>,

    /// Accepted for drop-in kubeadm/systemd etcd compatibility (cosmetic/no-op).
    #[arg(long)]
    max_wals: Option<u64>,

    /// Accepted for drop-in kubeadm/systemd etcd compatibility (cosmetic/no-op).
    #[arg(long, action = clap::ArgAction::Set)]
    enable_pprof: Option<bool>,

    /// Accepted for drop-in kubeadm/systemd etcd compatibility (cosmetic/no-op).
    #[arg(long, action = clap::ArgAction::Set)]
    initial_election_tick_advance: Option<bool>,

    /// Accepted for drop-in kubeadm/systemd etcd compatibility (cosmetic/no-op).
    #[arg(long)]
    grpc_keepalive_min_time: Option<String>,

    /// Accepted for drop-in kubeadm/systemd etcd compatibility (cosmetic/no-op).
    #[arg(long)]
    grpc_keepalive_interval: Option<String>,

    /// Accepted for drop-in kubeadm/systemd etcd compatibility (cosmetic/no-op).
    #[arg(long)]
    grpc_keepalive_timeout: Option<String>,
}

fn env_str(key: &str) -> Option<String> {
    std::env::var(key).ok().and_then(|v| {
        let t = v.trim().to_string();
        if t.is_empty() {
            None
        } else {
            Some(t)
        }
    })
}

fn env_parse<T: std::str::FromStr>(key: &str) -> anyhow::Result<Option<T>>
where
    T::Err: std::fmt::Display,
{
    match env_str(key) {
        Some(v) => v
            .parse::<T>()
            .map(Some)
            .map_err(|e| anyhow::anyhow!("invalid env {key}='{v}': {e}")),
        None => Ok(None),
    }
}

fn env_bool(key: &str) -> Option<bool> {
    env_str(key).and_then(|v| match v.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    })
}

fn split_urls(raw: &str, tls: bool) -> anyhow::Result<Vec<String>> {
    let mut out = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        out.push(normalize_url_with_scheme(item, tls).map_err(|e| anyhow::anyhow!("{e}"))?);
    }
    Ok(out)
}

fn resolve_server_config(args: ServerArgs) -> anyhow::Result<(ServerConfig, String)> {
    // 0. Fail-closed validation for unsupported security- or recovery-critical etcd CLI flags.
    if args.enable_v2 == Some(true) || env_bool("ETCD_ENABLE_V2") == Some(true) {
        anyhow::bail!("unsupported flag '--enable-v2=true': kvox supports etcd v3 API only");
    }
    if args.force_new_cluster || env_bool("ETCD_FORCE_NEW_CLUSTER") == Some(true) {
        anyhow::bail!(
            "unsupported flag '--force-new-cluster': use `kvoxutl snapshot restore` for safe disaster recovery"
        );
    }
    if args
        .cipher_suites
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || env_str("ETCD_CIPHER_SUITES").is_some()
    {
        anyhow::bail!(
            "unsupported security flag '--cipher-suites': kvox uses rustls safe TLS 1.2/1.3 defaults and refuses to silently ignore cipher-suite restrictions"
        );
    }
    if args.auto_tls || env_bool("ETCD_AUTO_TLS") == Some(true) {
        anyhow::bail!("unsupported security flag '--auto-tls': provide explicit PEM certs via --cert-file/--key-file");
    }
    if args.peer_auto_tls || env_bool("ETCD_PEER_AUTO_TLS") == Some(true) {
        anyhow::bail!("unsupported security flag '--peer-auto-tls': provide explicit PEM certs via --peer-cert-file/--peer-key-file");
    }

    // 1. Load optional YAML config file (lowest precedence below env & explicit CLI).
    let cfg_file = args
        .config_file
        .or_else(|| env_str("ETCD_CONFIG_FILE").map(PathBuf::from));
    let yaml = match cfg_file {
        Some(ref path) => EtcdYamlConfig::load(path).map_err(|e| anyhow::anyhow!("{e}"))?,
        None => EtcdYamlConfig::default(),
    };

    let log_level = args
        .log_level
        .or_else(|| env_str("ETCD_LOG_LEVEL"))
        .or(yaml.log_level)
        .unwrap_or_else(|| "info".to_string());

    // 2. TLS settings (CLI > ETCD_* env > YAML > default).
    let client_tls = TlsConfig {
        cert_file: args
            .cert_file
            .or_else(|| env_str("ETCD_CERT_FILE").map(PathBuf::from))
            .or(yaml.client_tls.cert_file),
        key_file: args
            .key_file
            .or_else(|| env_str("ETCD_KEY_FILE").map(PathBuf::from))
            .or(yaml.client_tls.key_file),
        trusted_ca_file: args
            .trusted_ca_file
            .or_else(|| env_str("ETCD_TRUSTED_CA_FILE").map(PathBuf::from))
            .or(yaml.client_tls.trusted_ca_file),
        client_cert_auth: args.client_cert_auth
            || env_bool("ETCD_CLIENT_CERT_AUTH").unwrap_or(yaml.client_tls.client_cert_auth),
    };
    let peer_tls = TlsConfig {
        cert_file: args
            .peer_cert_file
            .or_else(|| env_str("ETCD_PEER_CERT_FILE").map(PathBuf::from))
            .or(yaml.peer_tls.cert_file),
        key_file: args
            .peer_key_file
            .or_else(|| env_str("ETCD_PEER_KEY_FILE").map(PathBuf::from))
            .or(yaml.peer_tls.key_file),
        trusted_ca_file: args
            .peer_trusted_ca_file
            .or_else(|| env_str("ETCD_PEER_TRUSTED_CA_FILE").map(PathBuf::from))
            .or(yaml.peer_tls.trusted_ca_file),
        client_cert_auth: args.peer_client_cert_auth
            || env_bool("ETCD_PEER_CLIENT_CERT_AUTH").unwrap_or(yaml.peer_tls.client_cert_auth),
    };

    // 3. Listen & advertise addresses (supports both kvox SocketAddr and ALL comma-separated etcd URLs!).
    let listen_client_urls_raw = args
        .listen_client_urls
        .or_else(|| env_str("ETCD_LISTEN_CLIENT_URLS"))
        .or(yaml.listen_client_urls);
    let listen_client_addrs = if let Some(addr) = args.listen_client_addr {
        vec![addr]
    } else if let Some(ref urls) = listen_client_urls_raw {
        parse_all_url_socket_addrs(urls)
            .map_err(|e| anyhow::anyhow!("invalid --listen-client-urls: {e}"))?
    } else {
        vec![SocketAddr::from(([127, 0, 0, 1], 2379))]
    };
    let listen_client_addr = listen_client_addrs[0];

    let listen_peer_urls_raw = args
        .listen_peer_urls
        .or_else(|| env_str("ETCD_LISTEN_PEER_URLS"))
        .or(yaml.listen_peer_urls);
    let listen_peer_addrs = if let Some(addr) = args.listen_peer_addr {
        vec![addr]
    } else if let Some(ref urls) = listen_peer_urls_raw {
        parse_all_url_socket_addrs(urls)
            .map_err(|e| anyhow::anyhow!("invalid --listen-peer-urls: {e}"))?
    } else {
        vec![SocketAddr::from(([127, 0, 0, 1], 2380))]
    };
    let listen_peer_addr = listen_peer_addrs[0];

    let advertise_client_urls_raw = args
        .advertise_client_urls
        .or_else(|| env_str("ETCD_ADVERTISE_CLIENT_URLS"))
        .or(yaml.advertise_client_urls);
    let advertise_client_urls = match advertise_client_urls_raw {
        Some(ref raw) => split_urls(raw, client_tls.is_configured())?,
        None => Vec::new(),
    };
    let effective_self_client_addr = advertise_client_urls
        .first()
        .and_then(|u| parse_first_url_socket_addr(u).ok())
        .unwrap_or(listen_client_addr);

    let advertise_peer_urls_raw = args
        .initial_advertise_peer_urls
        .or_else(|| env_str("ETCD_INITIAL_ADVERTISE_PEER_URLS"))
        .or(yaml.initial_advertise_peer_urls);
    let advertise_peer_urls = match advertise_peer_urls_raw {
        Some(ref raw) => split_urls(raw, peer_tls.is_configured())?,
        None => Vec::new(),
    };
    let effective_self_peer_ep = advertise_peer_urls
        .first()
        .and_then(|u| PeerEndpoint::parse(u).ok())
        .unwrap_or_else(|| PeerEndpoint::from_socket_addr(listen_peer_addr));

    let listen_metrics_addrs = if let Some(addr) = args.metrics_addr {
        vec![addr]
    } else if let Some(ref urls) = args
        .listen_metrics_urls
        .or_else(|| env_str("ETCD_LISTEN_METRICS_URLS"))
        .or(yaml.listen_metrics_urls)
    {
        parse_all_url_socket_addrs(urls)
            .map_err(|e| anyhow::anyhow!("invalid --listen-metrics-urls: {e}"))?
    } else {
        Vec::new()
    };
    let metrics_addr = listen_metrics_addrs.first().copied();

    // 4. Cluster topology, member ID, name, and cluster ID.
    let name_opt = args
        .name
        .or_else(|| env_str("ETCD_NAME"))
        .or_else(|| env_str("POD_NAME"))
        .or(yaml.name);
    let explicit_id: Option<u64> = match args.id.as_deref() {
        Some(s) if s.eq_ignore_ascii_case("auto") => {
            let pod = name_opt
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("--id=auto requires --name or POD_NAME"))?;
            let ordinal: u64 = pod
                .rsplit_once('-')
                .and_then(|(_, n)| n.parse::<u64>().ok())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "--id=auto could not parse StatefulSet ordinal suffix from name '{pod}'"
                    )
                })?;
            Some(ordinal + 1)
        }
        Some(s) => Some(parse_node_id(s).map_err(|e| anyhow::anyhow!("{e}"))?),
        None => yaml.id,
    };
    let initial_cluster_token = args
        .initial_cluster_token
        .or_else(|| env_str("ETCD_INITIAL_CLUSTER_TOKEN"))
        .or(yaml.initial_cluster_token);
    let peers_raw = args.peers.or(yaml.peers);
    let initial_cluster_raw = args
        .initial_cluster
        .or_else(|| env_str("ETCD_INITIAL_CLUSTER"))
        .or(yaml.initial_cluster);

    let (node_id, name, peers) = if let Some(ref pspec) = peers_raw {
        let id = explicit_id.unwrap_or(1);
        let name = name_opt.unwrap_or_else(|| format!("kvox-{id}"));
        let peers = ServerConfig::parse_peers(pspec)
            .map_err(|e| anyhow::anyhow!("invalid --peers: {e}"))?;
        (id, name, peers)
    } else if let Some(ref ic) = initial_cluster_raw {
        let token = initial_cluster_token.as_deref().unwrap_or("etcd-cluster");
        let name = name_opt.unwrap_or_else(|| "default".to_string());
        let (id, peers) =
            parse_initial_cluster(ic, token, &name, effective_self_client_addr, explicit_id)
                .map_err(|e| anyhow::anyhow!("invalid --initial-cluster: {e}"))?;
        (id, name, peers)
    } else {
        let id = explicit_id.unwrap_or(1);
        let name = name_opt.unwrap_or_else(|| format!("kvox-{id}"));
        let peers = ServerConfig::parse_peers(&format!(
            "{id}={effective_self_peer_ep}|{effective_self_client_addr}"
        ))
        .map_err(|e| anyhow::anyhow!("invalid single-node peer spec: {e}"))?;
        (id, name, peers)
    };

    let cluster_id = if let Some(cid) = args.cluster_id {
        cid
    } else if let Some(ref tok) = initial_cluster_token {
        stable_hash_id(tok)
    } else {
        1
    };

    let data_dir = args
        .data_dir
        .or_else(|| env_str("ETCD_DATA_DIR").map(PathBuf::from))
        .or(yaml.data_dir)
        .unwrap_or_else(|| PathBuf::from("./kvox-data"));

    let initial_cluster_state = args
        .initial_cluster_state
        .or_else(|| env_str("ETCD_INITIAL_CLUSTER_STATE"))
        .or(yaml.initial_cluster_state)
        .unwrap_or_else(|| "new".to_string());
    let initial_cluster_state_existing = match initial_cluster_state.to_ascii_lowercase().as_str() {
        "new" => false,
        "existing" => true,
        other => {
            anyhow::bail!("invalid --initial-cluster-state '{other}', expected 'new' or 'existing'")
        }
    };

    // 5. Consensus timing, snapshots, quota, and auto-compaction.
    let heartbeat_interval_ms = args
        .heartbeat_interval_ms
        .or(args.heartbeat_interval)
        .or(env_parse::<u64>("ETCD_HEARTBEAT_INTERVAL")?)
        .or(yaml.heartbeat_interval)
        .unwrap_or(50);

    let etcd_election = args
        .election_timeout
        .or(env_parse::<u64>("ETCD_ELECTION_TIMEOUT")?)
        .or(yaml.election_timeout);
    let election_timeout_min_ms = args
        .election_timeout_min_ms
        .or(etcd_election)
        .unwrap_or(300);
    let election_timeout_max_ms = args
        .election_timeout_max_ms
        .or_else(|| etcd_election.map(|e| e.saturating_mul(2)))
        .unwrap_or_else(|| election_timeout_min_ms.saturating_mul(2).max(600));

    let snapshot_entries = args
        .snapshot_entries
        .or(args.snapshot_count)
        .or(env_parse::<u64>("ETCD_SNAPSHOT_COUNT")?)
        .or(yaml.snapshot_count)
        .unwrap_or(25_000);
    let snapshot_bytes = args
        .snapshot_bytes
        .or(yaml.snapshot_bytes)
        .unwrap_or(DEFAULT_SNAPSHOT_BYTES);

    let quota_backend_bytes = args
        .quota_backend_bytes
        .or(env_parse::<i64>("ETCD_QUOTA_BACKEND_BYTES")?)
        .or(yaml.quota_backend_bytes)
        .unwrap_or(DEFAULT_QUOTA_BACKEND_BYTES);

    let max_request_bytes = args
        .max_request_bytes
        .or(env_parse::<usize>("ETCD_MAX_REQUEST_BYTES")?)
        .or(yaml.max_request_bytes)
        .unwrap_or(DEFAULT_MAX_REQUEST_BYTES);

    let ac_mode_raw = args
        .auto_compaction_mode
        .or_else(|| env_str("ETCD_AUTO_COMPACTION_MODE"))
        .or(yaml.auto_compaction_mode)
        .unwrap_or_else(|| "periodic".to_string());
    let ac_mode = AutoCompactionMode::parse(&ac_mode_raw).map_err(|e| anyhow::anyhow!("{e}"))?;
    let ac_ret_raw = args
        .auto_compaction_retention
        .or_else(|| env_str("ETCD_AUTO_COMPACTION_RETENTION"))
        .or(yaml.auto_compaction_retention)
        .unwrap_or_default();
    let auto_compaction = parse_auto_compaction_retention(ac_mode, &ac_ret_raw)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let cfg = ServerConfig {
        node_id,
        name,
        cluster_id,
        listen_client_addr,
        listen_peer_addr,
        listen_client_addrs,
        listen_peer_addrs,
        listen_metrics_addrs,
        advertise_client_urls,
        advertise_peer_urls,
        metrics_addr,
        data_dir,
        peers,
        wal_sync_mode: args
            .wal_sync_mode
            .or(yaml.wal_sync_mode)
            .unwrap_or(SyncMode::Full),
        wal_segment_size: args.wal_segment_mib.unwrap_or(64) * 1024 * 1024,
        election_timeout_min_ms,
        election_timeout_max_ms,
        heartbeat_interval_ms,
        snapshot_entries,
        snapshot_bytes,
        lease_read_enabled: args
            .lease_read
            .or_else(|| env_bool("KVOX_LEASE_READ"))
            .or(yaml.lease_read)
            .unwrap_or(false),
        enable_curp: args.enable_curp
            || env_bool("KVOX_ENABLE_CURP")
                .or(yaml.enable_curp)
                .unwrap_or(false),
        strict_reconfig_check: args
            .strict_reconfig_check
            .or_else(|| env_bool("ETCD_STRICT_RECONFIG_CHECK"))
            .or_else(|| env_bool("KVOX_STRICT_RECONFIG_CHECK"))
            .or(yaml.strict_reconfig_check)
            .unwrap_or(true),
        lease_checkpoint_interval_ms: 300_000,
        peer_latency_ms: args.peer_latency_ms.unwrap_or(0),
        quota_backend_bytes,
        memory_budget_bytes: args
            .memory_budget_bytes
            .or(yaml.memory_budget_bytes)
            .unwrap_or(0),
        disk_min_free_bytes: args
            .disk_min_free_bytes
            .or(yaml.disk_min_free_bytes)
            .unwrap_or(0),
        max_request_bytes,
        max_range_response_bytes: args.max_range_response_bytes.unwrap_or(0),
        max_client_conns: args.max_client_conns.unwrap_or(0),
        max_watchers_global: args
            .max_watchers_global
            .unwrap_or(DEFAULT_MAX_WATCHERS_GLOBAL),
        max_watchers_per_stream: args
            .max_watchers_per_stream
            .unwrap_or(DEFAULT_MAX_WATCHERS_PER_STREAM),
        auto_compaction,
        cold_cache_bytes: args.cold_cache_mib.unwrap_or(4) * 1024 * 1024,
        cold_segment_bytes: args.cold_segment_mib.unwrap_or(16) * 1024 * 1024,
        snapshot_rate_bytes_per_sec: args.snapshot_rate_mib.unwrap_or(16) * 1024 * 1024,
        watch_progress_notify_interval_secs: args
            .watch_progress_notify_interval_secs
            .or_else(|| {
                args.experimental_watch_progress_notify_interval
                    .as_deref()
                    .and_then(|s| kvox_server::config::parse_go_duration(s).ok())
                    .map(|d| d.as_secs().max(1))
            })
            .unwrap_or(10),
        initial_cluster_state_existing,
        client_tls,
        peer_tls,
        tls_reload_interval_secs: args
            .tls_reload_interval_secs
            .unwrap_or(DEFAULT_TLS_RELOAD_INTERVAL_SECS),
        graceful_transfer_timeout_ms: args
            .graceful_transfer_timeout_ms
            .unwrap_or(DEFAULT_GRACEFUL_TRANSFER_TIMEOUT_MS),
        encryption_config: args
            .encryption_config
            .or_else(|| env_str("KVOX_ENCRYPTION_CONFIG").map(PathBuf::from))
            .or(yaml.encryption_config),
        audit_log_path: args
            .audit_log_path
            .or_else(|| env_str("KVOX_AUDIT_LOG_PATH").map(PathBuf::from))
            .or(yaml.audit_log_path),
        audit_log_max_mb: args
            .audit_log_max_mb
            .or(env_parse::<u64>("KVOX_AUDIT_LOG_MAX_MB")?)
            .or(yaml.audit_log_max_mb)
            .unwrap_or(100),
    };

    Ok((cfg, log_level))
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
        tracing::info!("received shutdown signal, initiating graceful MoveLeader + drain");
        let _ = sd_tx.send(true);
    });
    sd_rx
}

fn main() -> anyhow::Result<()> {
    // Configure mimalloc purge delay single-threaded BEFORE Tokio spawns worker threads.
    kvox_storage::configure_allocator_low_rss();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async_main())
}

async fn run_http_probe(url: &str) -> bool {
    let trimmed = url.trim().strip_prefix("http://").unwrap_or(url.trim());
    let (host_port, path) = match trimmed.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (trimmed, "/health".to_string()),
    };
    let Ok(Ok(mut stream)) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::net::TcpStream::connect(host_port),
    )
    .await
    else {
        return false;
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    match tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let line = String::from_utf8_lossy(&buf[..n]);
            line.starts_with("HTTP/1.1 200") || line.starts_with("HTTP/1.0 200")
        }
        _ => false,
    }
}

async fn async_main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Some(KvoxSubcommand::Healthcheck { url }) => {
            let ok = if let Some(u) = url {
                run_http_probe(&u).await
            } else {
                run_http_probe("http://127.0.0.1:9091/health").await
                    || run_http_probe("http://127.0.0.1:2379/livez").await
            };
            if ok {
                return Ok(());
            }
            anyhow::bail!("healthcheck failed");
        }
        Some(KvoxSubcommand::Sleep { seconds }) => {
            tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;
            return Ok(());
        }
        Some(KvoxSubcommand::Proxy(p)) => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
                )
                .init();
            let sd_rx = spawn_shutdown_signal();
            let endpoints: Vec<String> = p
                .endpoints
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let wan_one_way_ms = parse_wan_delays(p.wan_one_way_ms.as_deref())
                .map_err(|e| anyhow::anyhow!("{e}"))?;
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
                disable_curp: p.disable_curp || !p.enable_curp,
            };
            run_proxy(pcfg, sd_rx)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            return Ok(());
        }
        None => {}
    }

    let (cfg, log_level) = resolve_server_config(cli.server)?;
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(log_level)),
        )
        .init();
    let sd_rx = spawn_shutdown_signal();

    run_server(cfg, sd_rx)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}
