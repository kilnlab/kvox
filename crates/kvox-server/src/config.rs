use std::net::SocketAddr;
use std::path::PathBuf;

use kvox_consensus::{ClusterConfig, MemberInfo};
use kvox_storage::{
    SyncMode, DEFAULT_COLD_CACHE_BYTES, DEFAULT_COLD_SEGMENT_BYTES, DEFAULT_SNAP_RATE_BYTES_PER_SEC,
};

pub const DEFAULT_QUOTA_BACKEND_BYTES: i64 = 2 * 1024 * 1024 * 1024; // 2 GiB (matches etcd default)
pub const DEFAULT_TLS_RELOAD_INTERVAL_SECS: u64 = 2;

/// Parses a node ID in decimal (`4`) or `0x`-prefixed hex (`0x4`).
pub fn parse_node_id(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|e| format!("invalid hex node id '{s}': {e}"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|e| format!("invalid node id '{s}': {e}"))
    }
}

/// Parses a peer or client URL (e.g. `http://127.0.0.1:2380`, `https://127.0.0.1:2380`,
/// `127.0.0.1:2380`, or `http://localhost:2380`) into a `SocketAddr`.
pub fn parse_url_socket_addr(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let host_port = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    if host_port.is_empty() {
        return Err(format!("empty address in URL '{raw}'"));
    }
    if let Ok(addr) = host_port.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Some(port_str) = host_port.strip_prefix("localhost:") {
        let port: u16 = port_str
            .parse()
            .map_err(|e| format!("invalid port in '{raw}': {e}"))?;
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    if let Ok(mut addrs) = std::net::ToSocketAddrs::to_socket_addrs(host_port) {
        if let Some(addr) = addrs.next() {
            return Ok(addr);
        }
    }
    Err(format!("invalid socket address '{raw}'"))
}

/// Normalizes a peer/client URL to include `http://` or `https://` scheme.
pub fn normalize_url_with_scheme(raw: &str, tls: bool) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("empty URL".into());
    }
    let _ = parse_url_socket_addr(trimmed)?;
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Ok(trimmed.to_string())
    } else if tls {
        Ok(format!("https://{trimmed}"))
    } else {
        Ok(format!("http://{trimmed}"))
    }
}

#[derive(Debug, Clone, Default)]
pub struct TlsConfig {
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub trusted_ca_file: Option<PathBuf>,
    pub client_cert_auth: bool,
}

impl TlsConfig {
    pub fn is_configured(&self) -> bool {
        self.cert_file.is_some()
            || self.key_file.is_some()
            || self.trusted_ca_file.is_some()
            || self.client_cert_auth
    }
}

#[derive(Debug, Clone)]
pub struct PeerSpec {
    pub id: u64,
    pub name: String,
    pub peer_addr: SocketAddr,
    pub client_addr: SocketAddr,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub node_id: u64,
    pub name: String,
    pub cluster_id: u64,
    pub listen_client_addr: SocketAddr,
    pub listen_peer_addr: SocketAddr,
    pub metrics_addr: Option<SocketAddr>,
    pub data_dir: PathBuf,
    pub peers: Vec<PeerSpec>,
    pub wal_sync_mode: SyncMode,
    pub wal_segment_size: u64,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub snapshot_entries: u64,
    pub lease_read_enabled: bool,
    /// Optional artificial one-way latency injected on peer transport links (ms)
    /// for reproducible WAN latency benchmarking.
    pub peer_latency_ms: u64,
    /// Backend storage space quota in bytes (`0` => default 2 GiB; `< 0` => disabled).
    pub quota_backend_bytes: i64,
    /// Bounded LRU cache size in bytes for cold ValueLog reads.
    pub cold_cache_bytes: usize,
    /// Segment roll size in bytes for cold ValueLog files.
    pub cold_segment_bytes: u32,
    /// Rate limit (bytes/sec) for background snapshot writes (`0` => unlimited).
    pub snapshot_rate_bytes_per_sec: u64,
    /// Interval in seconds for periodic Watch `progress_notify` notifications.
    pub watch_progress_notify_interval_secs: u64,
    /// When `true` (`--initial-cluster-state existing`), a fresh node boots as a non-voting
    /// learner until it receives authoritative `ClusterConfig` via snapshot/log from the cluster.
    pub initial_cluster_state_existing: bool,
    /// Client gRPC TLS / mTLS settings (`--cert-file`, `--key-file`, `--trusted-ca-file`, `--client-cert-auth`).
    pub client_tls: TlsConfig,
    /// Internal Raft peer transport TLS / mTLS settings (`--peer-cert-file`, `--peer-key-file`, `--peer-trusted-ca-file`, `--peer-client-cert-auth`).
    pub peer_tls: TlsConfig,
    /// Periodic certificate/CA file check interval in seconds for zero-downtime TLS hot-reload (`0` = SIGHUP only).
    pub tls_reload_interval_secs: u64,
}

impl ServerConfig {
    /// Builds initial bootstrap [`ClusterConfig`] from static `--peers` (used only when no
    /// persisted WAL/Snapshot membership exists yet).
    pub fn initial_cluster_config(&self, client_tls: bool, peer_tls: bool) -> ClusterConfig {
        let p_scheme = if peer_tls { "https" } else { "http" };
        let c_scheme = if client_tls { "https" } else { "http" };
        let members = self
            .peers
            .iter()
            .map(|p| MemberInfo {
                id: p.id,
                name: if p.id == self.node_id {
                    self.name.clone()
                } else {
                    p.name.clone()
                },
                peer_urls: vec![format!("{p_scheme}://{}", p.peer_addr)],
                client_urls: vec![format!("{c_scheme}://{}", p.client_addr)],
                is_learner: self.initial_cluster_state_existing && p.id == self.node_id,
            })
            .collect();
        ClusterConfig::from_members(members)
    }

    pub fn client_url_string(&self, tls: bool) -> String {
        if tls {
            format!("https://{}", self.listen_client_addr)
        } else {
            format!("http://{}", self.listen_client_addr)
        }
    }

    pub fn peer_url_string(&self, tls: bool) -> String {
        if tls {
            format!("https://{}", self.listen_peer_addr)
        } else {
            format!("http://{}", self.listen_peer_addr)
        }
    }
    /// Returns effective quota in bytes (`None` if disabled via `< 0`).
    pub fn effective_quota_bytes(&self) -> Option<i64> {
        match self.quota_backend_bytes.cmp(&0) {
            std::cmp::Ordering::Less => None,
            std::cmp::Ordering::Equal => Some(DEFAULT_QUOTA_BACKEND_BYTES),
            std::cmp::Ordering::Greater => Some(self.quota_backend_bytes),
        }
    }

    /// Sensible defaults for programmatic construction (tests/embedded).
    pub fn default_cold_cache_bytes() -> usize {
        DEFAULT_COLD_CACHE_BYTES
    }

    pub fn default_cold_segment_bytes() -> u32 {
        DEFAULT_COLD_SEGMENT_BYTES
    }

    pub fn default_snapshot_rate_bytes_per_sec() -> u64 {
        DEFAULT_SNAP_RATE_BYTES_PER_SEC
    }

    /// Parses `--peers` spec of format `id=peer_host:port|client_host:port,...`
    /// (also accepts `http://` / `https://` URL prefixes and optional `|client_addr`).
    pub fn parse_peers(spec: &str) -> Result<Vec<PeerSpec>, String> {
        let mut out = Vec::new();
        for item in spec.split(',').filter(|s| !s.trim().is_empty()) {
            let (id_str, addrs) = item
                .split_once('=')
                .ok_or_else(|| format!("invalid peer spec '{item}', expected id=peer|client"))?;
            let id = parse_node_id(id_str)?;
            let (peer_str, client_str) = match addrs.split_once('|') {
                Some((p, c)) => (p, c),
                None => (addrs, addrs),
            };
            let peer_addr = parse_url_socket_addr(peer_str)?;
            let client_addr = parse_url_socket_addr(client_str)?;
            out.push(PeerSpec {
                id,
                name: format!("kvox-{id}"),
                peer_addr,
                client_addr,
            });
        }
        if out.is_empty() {
            return Err("peers list cannot be empty".into());
        }
        out.sort_by_key(|p| p.id);
        Ok(out)
    }
}
