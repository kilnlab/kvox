use std::net::SocketAddr;
use std::path::PathBuf;

use retcd_storage::SyncMode;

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
}

impl ServerConfig {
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
