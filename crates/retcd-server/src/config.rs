use std::net::SocketAddr;
use std::path::PathBuf;

use retcd_storage::{
    SyncMode, DEFAULT_COLD_CACHE_BYTES, DEFAULT_COLD_SEGMENT_BYTES, DEFAULT_SNAP_RATE_BYTES_PER_SEC,
};

pub const DEFAULT_QUOTA_BACKEND_BYTES: i64 = 2 * 1024 * 1024 * 1024; // 2 GiB (matches etcd default)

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
}

impl ServerConfig {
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
    pub fn parse_peers(spec: &str) -> Result<Vec<PeerSpec>, String> {
        let mut out = Vec::new();
        for item in spec.split(',').filter(|s| !s.trim().is_empty()) {
            let (id_str, addrs) = item
                .split_once('=')
                .ok_or_else(|| format!("invalid peer spec '{item}', expected id=peer|client"))?;
            let id: u64 = id_str
                .trim()
                .parse()
                .map_err(|e| format!("invalid peer id '{id_str}': {e}"))?;
            let (peer_str, client_str) = addrs
                .split_once('|')
                .ok_or_else(|| format!("invalid peer addrs '{addrs}', expected peer|client"))?;
            let peer_addr: SocketAddr = peer_str
                .trim()
                .parse()
                .map_err(|e| format!("invalid peer_addr '{peer_str}': {e}"))?;
            let client_addr: SocketAddr = client_str
                .trim()
                .parse()
                .map_err(|e| format!("invalid client_addr '{client_str}': {e}"))?;
            out.push(PeerSpec {
                id,
                name: format!("retcd-{id}"),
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
