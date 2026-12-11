use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use kvox_consensus::{ClusterConfig, MemberInfo};
use kvox_storage::{
    SyncMode, DEFAULT_COLD_CACHE_BYTES, DEFAULT_COLD_SEGMENT_BYTES, DEFAULT_SNAP_RATE_BYTES_PER_SEC,
};

pub const DEFAULT_QUOTA_BACKEND_BYTES: i64 = 2 * 1024 * 1024 * 1024; // 2 GiB (matches etcd default)
pub const DEFAULT_TLS_RELOAD_INTERVAL_SECS: u64 = 2;
/// Default Raft log byte ceiling triggering snapshot + WAL truncation (64 MiB),
/// protecting against large-value OOM even before `snapshot_entries` is reached.
pub const DEFAULT_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum client RPC request body size (10 MiB — supports 5 MiB K8s large objects
/// while blocking unbounded-payload OOM bombs).
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 10 * 1024 * 1024;
pub const DEFAULT_MAX_WATCHERS_GLOBAL: usize = 100_000;
pub const DEFAULT_MAX_WATCHERS_PER_STREAM: usize = 1_024;
pub const DEFAULT_GRACEFUL_TRANSFER_TIMEOUT_MS: u64 = 2_000;

/// Server-side MVCC auto-compaction mode (1:1 etcd compatible).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AutoCompactionMode {
    #[default]
    Periodic,
    Revision,
}

impl AutoCompactionMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "periodic" => Ok(Self::Periodic),
            "revision" => Ok(Self::Revision),
            other => Err(format!(
                "invalid --auto-compaction-mode '{other}', expected 'periodic' or 'revision'"
            )),
        }
    }
}

/// Resolved server-side auto-compaction schedule driven by the cluster leader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoCompactionRetention {
    Periodic(Duration),
    Revision(i64),
}

/// Parses Go/etcd duration strings (`"1h"`, `"30m"`, `"5m"`, `"10s"`, `"500ms"`, `"1h30m"`)
/// as well as etcd's legacy plain integer hours (`"1"` => `1h`).
pub fn parse_go_duration(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() || s == "0" {
        return Ok(Duration::ZERO);
    }
    if let Ok(hours) = s.parse::<u64>() {
        return Ok(Duration::from_secs(hours.saturating_mul(3600)));
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_ms: u128 = 0;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return Err(format!("invalid duration '{raw}'"));
        }
        let val: u128 = s[num_start..i]
            .parse()
            .map_err(|_| format!("invalid number in duration '{raw}'"))?;
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult_ms: u128 = match unit {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            _ => return Err(format!("unsupported duration unit '{unit}' in '{raw}'")),
        };
        total_ms = total_ms.saturating_add(val.saturating_mul(mult_ms));
    }
    Ok(Duration::from_millis(total_ms.min(u64::MAX as u128) as u64))
}

/// Parses `--auto-compaction-mode` + `--auto-compaction-retention` matching etcd semantics.
pub fn parse_auto_compaction_retention(
    mode: AutoCompactionMode,
    raw: &str,
) -> Result<Option<AutoCompactionRetention>, String> {
    let s = raw.trim();
    if s.is_empty() || s == "0" {
        return Ok(None);
    }
    match mode {
        AutoCompactionMode::Revision => {
            let n: i64 = s
                .parse()
                .map_err(|_| format!("invalid revision auto-compaction-retention '{raw}'"))?;
            if n <= 0 {
                Ok(None)
            } else {
                Ok(Some(AutoCompactionRetention::Revision(n)))
            }
        }
        AutoCompactionMode::Periodic => {
            let dur = parse_go_duration(s)?;
            if dur.is_zero() {
                Ok(None)
            } else {
                Ok(Some(AutoCompactionRetention::Periodic(dur)))
            }
        }
    }
}

/// Deterministic FNV-1a 64-bit hash used to derive stable etcd-compatible member IDs and
/// cluster IDs from `--initial-cluster` / `--initial-cluster-token`.
pub fn stable_hash_id(input: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in input.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    // Keep positive 63-bit non-zero ID matching etcd's member/cluster ID conventions.
    (h & 0x7FFF_FFFF_FFFF_FFFF).max(1)
}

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

/// Parses the first URL from a comma-separated etcd URL list (`--listen-client-urls`, etc.).
pub fn parse_first_url_socket_addr(raw: &str) -> Result<SocketAddr, String> {
    let first = raw
        .split(',')
        .map(str::trim)
        .find(|s| !s.is_empty())
        .ok_or_else(|| format!("empty URL list '{raw}'"))?;
    parse_url_socket_addr(first)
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

/// Parses native etcd `--initial-cluster` format (`name1=http://host1:2380,name2=http://host2:2380`)
/// into deterministic `(self_node_id, Vec<PeerSpec>)`.
///
/// Every node given the same `--initial-cluster` and `--initial-cluster-token` deterministically
/// computes identical `PeerSpec.id` values! If `explicit_self_id` is `Some(id)`, that ID overrides
/// the derived ID for `self_name`.
pub fn parse_initial_cluster(
    spec: &str,
    cluster_token: &str,
    self_name: &str,
    self_client_addr: SocketAddr,
    explicit_self_id: Option<u64>,
) -> Result<(u64, Vec<PeerSpec>), String> {
    let mut out = Vec::new();
    let mut self_id = explicit_self_id;

    for item in spec.split(',').filter(|s| !s.trim().is_empty()) {
        let (name_raw, url_raw) = item.split_once('=').ok_or_else(|| {
            format!("invalid --initial-cluster entry '{item}', expected name=peer_url")
        })?;
        let name = name_raw.trim().to_string();
        let peer_url = url_raw.trim();
        let peer_addr = parse_url_socket_addr(peer_url)?;
        let derived_id = stable_hash_id(&format!("{cluster_token}:{name}:{peer_addr}"));
        let id = if name == self_name {
            if let Some(eid) = explicit_self_id {
                eid
            } else {
                self_id = Some(derived_id);
                derived_id
            }
        } else {
            derived_id
        };
        let client_addr = if name == self_name {
            self_client_addr
        } else {
            peer_addr
        };
        out.push(PeerSpec {
            id,
            name,
            peer_addr,
            client_addr,
        });
    }

    if out.is_empty() {
        return Err("--initial-cluster cannot be empty".into());
    }
    let final_self_id = self_id.ok_or_else(|| {
        format!("local member --name '{self_name}' not found in --initial-cluster '{spec}'")
    })?;
    out.sort_by_key(|p| p.id);
    Ok((final_self_id, out))
}

/// Native etcd YAML configuration file (`--config-file`, compatible with `etcd.conf.yml`).
#[derive(Debug, Clone, Default)]
pub struct EtcdYamlConfig {
    pub name: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub listen_client_urls: Option<String>,
    pub advertise_client_urls: Option<String>,
    pub listen_peer_urls: Option<String>,
    pub initial_advertise_peer_urls: Option<String>,
    pub listen_metrics_urls: Option<String>,
    pub initial_cluster: Option<String>,
    pub initial_cluster_token: Option<String>,
    pub initial_cluster_state: Option<String>,
    pub snapshot_count: Option<u64>,
    pub heartbeat_interval: Option<u64>,
    pub election_timeout: Option<u64>,
    pub quota_backend_bytes: Option<i64>,
    pub max_request_bytes: Option<usize>,
    pub auto_compaction_mode: Option<String>,
    pub auto_compaction_retention: Option<String>,
    pub log_level: Option<String>,
    pub client_tls: TlsConfig,
    pub peer_tls: TlsConfig,
    // kvox-native optional keys inside YAML
    pub id: Option<u64>,
    pub peers: Option<String>,
    pub memory_budget_bytes: Option<usize>,
    pub snapshot_bytes: Option<u64>,
    pub disk_min_free_bytes: Option<u64>,
    pub wal_sync_mode: Option<SyncMode>,
    pub lease_read: Option<bool>,
}

impl EtcdYamlConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read --config-file '{}': {e}", path.display()))?;
        Self::parse_yaml(&raw)
    }

    /// Zero-dependency parser for etcd-style YAML config files (handles top-level key-value pairs,
    /// quoted/unquoted values, inline `#` comments, and nested `client-transport-security:` /
    /// `peer-transport-security:` sections).
    pub fn parse_yaml(raw: &str) -> Result<Self, String> {
        let mut out = Self::default();
        let mut section: Option<String> = None;

        for (line_no, raw_line) in raw.lines().enumerate() {
            let trimmed_start = raw_line.trim_start();
            if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
                continue;
            }
            let indent = raw_line.len() - trimmed_start.len();
            let line = strip_yaml_comment(trimmed_start).trim();
            if line.is_empty() {
                continue;
            }
            let Some((k_raw, v_raw)) = line.split_once(':') else {
                return Err(format!(
                    "invalid YAML syntax at line {}: '{}'",
                    line_no + 1,
                    raw_line.trim()
                ));
            };
            let key = k_raw.trim().to_ascii_lowercase();
            let val = unquote_yaml_value(v_raw.trim());

            if indent == 0 {
                if val.is_empty() {
                    section = Some(key);
                    continue;
                }
                section = None;
                match key.as_str() {
                    "name" => out.name = Some(val),
                    "data-dir" => out.data_dir = Some(PathBuf::from(val)),
                    "listen-client-urls" | "listen-client-addr" => {
                        out.listen_client_urls = Some(val)
                    }
                    "advertise-client-urls" => out.advertise_client_urls = Some(val),
                    "listen-peer-urls" | "listen-peer-addr" => out.listen_peer_urls = Some(val),
                    "initial-advertise-peer-urls" => out.initial_advertise_peer_urls = Some(val),
                    "listen-metrics-urls" | "metrics-addr" => out.listen_metrics_urls = Some(val),
                    "initial-cluster" => out.initial_cluster = Some(val),
                    "initial-cluster-token" => out.initial_cluster_token = Some(val),
                    "initial-cluster-state" => out.initial_cluster_state = Some(val),
                    "snapshot-count" | "snapshot-entries" => {
                        out.snapshot_count = Some(
                            val.parse::<u64>()
                                .map_err(|e| format!("invalid {key} '{val}': {e}"))?,
                        );
                    }
                    "heartbeat-interval" | "heartbeat-interval-ms" => {
                        out.heartbeat_interval = Some(
                            val.parse::<u64>()
                                .map_err(|e| format!("invalid {key} '{val}': {e}"))?,
                        );
                    }
                    "election-timeout" => {
                        out.election_timeout = Some(
                            val.parse::<u64>()
                                .map_err(|e| format!("invalid {key} '{val}': {e}"))?,
                        );
                    }
                    "quota-backend-bytes" => {
                        out.quota_backend_bytes = Some(
                            val.parse::<i64>()
                                .map_err(|e| format!("invalid {key} '{val}': {e}"))?,
                        );
                    }
                    "max-request-bytes" => {
                        out.max_request_bytes = Some(
                            val.parse::<usize>()
                                .map_err(|e| format!("invalid {key} '{val}': {e}"))?,
                        );
                    }
                    "auto-compaction-mode" => out.auto_compaction_mode = Some(val),
                    "auto-compaction-retention" => out.auto_compaction_retention = Some(val),
                    "log-level" => out.log_level = Some(val),
                    "id" => out.id = Some(parse_node_id(&val)?),
                    "peers" => out.peers = Some(val),
                    "memory-budget-bytes" => {
                        out.memory_budget_bytes = Some(
                            val.parse::<usize>()
                                .map_err(|e| format!("invalid {key} '{val}': {e}"))?,
                        );
                    }
                    "snapshot-bytes" => {
                        out.snapshot_bytes = Some(
                            val.parse::<u64>()
                                .map_err(|e| format!("invalid {key} '{val}': {e}"))?,
                        );
                    }
                    "disk-min-free-bytes" => {
                        out.disk_min_free_bytes = Some(
                            val.parse::<u64>()
                                .map_err(|e| format!("invalid {key} '{val}': {e}"))?,
                        );
                    }
                    "wal-sync-mode" => {
                        out.wal_sync_mode = Some(val.parse::<SyncMode>()?);
                    }
                    "lease-read" => {
                        out.lease_read = Some(parse_yaml_bool(&val)?);
                    }
                    // Top-level TLS aliases also supported by etcd configs
                    "cert-file" => out.client_tls.cert_file = non_empty_path(val),
                    "key-file" => out.client_tls.key_file = non_empty_path(val),
                    "trusted-ca-file" => out.client_tls.trusted_ca_file = non_empty_path(val),
                    "client-cert-auth" => out.client_tls.client_cert_auth = parse_yaml_bool(&val)?,
                    "peer-cert-file" => out.peer_tls.cert_file = non_empty_path(val),
                    "peer-key-file" => out.peer_tls.key_file = non_empty_path(val),
                    "peer-trusted-ca-file" => out.peer_tls.trusted_ca_file = non_empty_path(val),
                    "peer-client-cert-auth" => {
                        out.peer_tls.client_cert_auth = parse_yaml_bool(&val)?;
                    }
                    _ => {
                        // Ignore unknown etcd YAML fields (e.g. `logger`, `enable-v2`, `force-new-cluster`)
                        // so drop-in `etcd.conf.yml` files boot smoothly without failing on cosmetic options.
                    }
                }
            } else if let Some(ref sec) = section {
                match sec.as_str() {
                    "client-transport-security" => {
                        apply_tls_yaml_field(&mut out.client_tls, &key, val)?
                    }
                    "peer-transport-security" => {
                        apply_tls_yaml_field(&mut out.peer_tls, &key, val)?
                    }
                    _ => {}
                }
            }
        }
        Ok(out)
    }
}

fn apply_tls_yaml_field(tls: &mut TlsConfig, key: &str, val: String) -> Result<(), String> {
    match key {
        "cert-file" => tls.cert_file = non_empty_path(val),
        "key-file" => tls.key_file = non_empty_path(val),
        "trusted-ca-file" => tls.trusted_ca_file = non_empty_path(val),
        "client-cert-auth" => tls.client_cert_auth = parse_yaml_bool(&val)?,
        _ => {}
    }
    Ok(())
}

fn non_empty_path(s: String) -> Option<PathBuf> {
    if s.is_empty() {
        None
    } else {
        Some(PathBuf::from(s))
    }
}

fn parse_yaml_bool(s: &str) -> Result<bool, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" | "" => Ok(false),
        other => Err(format!("invalid boolean '{other}'")),
    }
}

fn strip_yaml_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in s.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &s[..idx],
            _ => {}
        }
    }
    s
}

fn unquote_yaml_value(s: &str) -> String {
    if (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
        || (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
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
    pub advertise_client_urls: Vec<String>,
    pub advertise_peer_urls: Vec<String>,
    pub metrics_addr: Option<SocketAddr>,
    pub data_dir: PathBuf,
    pub peers: Vec<PeerSpec>,
    pub wal_sync_mode: SyncMode,
    pub wal_segment_size: u64,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub snapshot_entries: u64,
    /// Raft log byte threshold triggering snapshot + log compaction (default 64 MiB; 0 disables).
    pub snapshot_bytes: u64,
    pub lease_read_enabled: bool,
    /// Optional artificial one-way latency injected on peer transport links (ms)
    /// for reproducible WAN latency benchmarking.
    pub peer_latency_ms: u64,
    /// Backend storage space quota in bytes (`0` => default 2 GiB; `< 0` => disabled).
    pub quota_backend_bytes: i64,
    /// Adaptive memory budget in bytes (`0` => auto 62% of cgroup/host RAM).
    pub memory_budget_bytes: usize,
    /// Minimum free filesystem space redline in bytes (`0` => auto `min(10%, 512 MiB)`).
    pub disk_min_free_bytes: u64,
    /// Maximum client gRPC request payload size in bytes (default 10 MiB).
    pub max_request_bytes: usize,
    /// Multi-key non-streaming `Range` response byte fuse (`0` => auto).
    pub max_range_response_bytes: usize,
    /// Maximum concurrent client TCP connections (`0` => auto from `RLIMIT_NOFILE`).
    pub max_client_conns: usize,
    /// Maximum active Watchers across the entire server.
    pub max_watchers_global: usize,
    /// Maximum active Watchers multiplexed on a single HTTP/2 Watch stream.
    pub max_watchers_per_stream: usize,
    /// Server-side automatic MVCC compaction schedule (Leader-driven).
    pub auto_compaction: Option<AutoCompactionRetention>,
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
    /// Timeout (ms) to wait for automatic `MoveLeader` leadership handoff on `SIGTERM`.
    pub graceful_transfer_timeout_ms: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let client_addr: SocketAddr = ([127, 0, 0, 1], 2379).into();
        let peer_addr: SocketAddr = ([127, 0, 0, 1], 2380).into();
        Self {
            node_id: 1,
            name: "kvox-1".into(),
            cluster_id: 1,
            listen_client_addr: client_addr,
            listen_peer_addr: peer_addr,
            advertise_client_urls: Vec::new(),
            advertise_peer_urls: Vec::new(),
            metrics_addr: None,
            data_dir: PathBuf::from("./kvox-data"),
            peers: vec![PeerSpec {
                id: 1,
                name: "kvox-1".into(),
                peer_addr,
                client_addr,
            }],
            wal_sync_mode: SyncMode::Full,
            wal_segment_size: 64 * 1024 * 1024,
            election_timeout_min_ms: 300,
            election_timeout_max_ms: 600,
            heartbeat_interval_ms: 50,
            snapshot_entries: 25_000,
            snapshot_bytes: DEFAULT_SNAPSHOT_BYTES,
            lease_read_enabled: true,
            peer_latency_ms: 0,
            quota_backend_bytes: DEFAULT_QUOTA_BACKEND_BYTES,
            memory_budget_bytes: 0,
            disk_min_free_bytes: 0,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_range_response_bytes: 0,
            max_client_conns: 0,
            max_watchers_global: DEFAULT_MAX_WATCHERS_GLOBAL,
            max_watchers_per_stream: DEFAULT_MAX_WATCHERS_PER_STREAM,
            auto_compaction: None,
            cold_cache_bytes: DEFAULT_COLD_CACHE_BYTES,
            cold_segment_bytes: DEFAULT_COLD_SEGMENT_BYTES,
            snapshot_rate_bytes_per_sec: DEFAULT_SNAP_RATE_BYTES_PER_SEC,
            watch_progress_notify_interval_secs: 10,
            initial_cluster_state_existing: false,
            client_tls: TlsConfig::default(),
            peer_tls: TlsConfig::default(),
            tls_reload_interval_secs: DEFAULT_TLS_RELOAD_INTERVAL_SECS,
            graceful_transfer_timeout_ms: DEFAULT_GRACEFUL_TRANSFER_TIMEOUT_MS,
        }
    }
}

impl ServerConfig {
    /// Builds initial bootstrap [`ClusterConfig`] from static `--peers` / `--initial-cluster`
    /// (used only when no persisted WAL/Snapshot membership exists yet).
    pub fn initial_cluster_config(&self, client_tls: bool, peer_tls: bool) -> ClusterConfig {
        let p_scheme = if peer_tls { "https" } else { "http" };
        let c_scheme = if client_tls { "https" } else { "http" };
        let members = self
            .peers
            .iter()
            .map(|p| {
                let peer_urls = if p.id == self.node_id && !self.advertise_peer_urls.is_empty() {
                    self.advertise_peer_urls.clone()
                } else {
                    vec![format!("{p_scheme}://{}", p.peer_addr)]
                };
                let client_urls = if p.id == self.node_id && !self.advertise_client_urls.is_empty()
                {
                    self.advertise_client_urls.clone()
                } else {
                    vec![format!("{c_scheme}://{}", p.client_addr)]
                };
                MemberInfo {
                    id: p.id,
                    name: if p.id == self.node_id {
                        self.name.clone()
                    } else {
                        p.name.clone()
                    },
                    peer_urls,
                    client_urls,
                    is_learner: self.initial_cluster_state_existing && p.id == self.node_id,
                }
            })
            .collect();
        ClusterConfig::from_members(members)
    }

    pub fn client_url_string(&self, tls: bool) -> String {
        if let Some(first) = self.advertise_client_urls.first() {
            return first.clone();
        }
        if tls {
            format!("https://{}", self.listen_client_addr)
        } else {
            format!("http://{}", self.listen_client_addr)
        }
    }

    pub fn peer_url_string(&self, tls: bool) -> String {
        if let Some(first) = self.advertise_peer_urls.first() {
            return first.clone();
        }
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

    /// Resolves effective max concurrent client connections (`0` => adaptive from `RLIMIT_NOFILE`).
    pub fn effective_max_client_conns(&self) -> usize {
        if self.max_client_conns > 0 {
            self.max_client_conns
        } else {
            kvox_storage::adaptive_max_client_conns()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_etcd_yaml_duration_and_initial_cluster_compat() {
        let yaml = r#"
# Standard etcd v3 YAML config
name: 'etcd-node-1'
data-dir: /tmp/etcd-data
listen-client-urls: http://127.0.0.1:2379
advertise-client-urls: http://127.0.0.1:2379
listen-peer-urls: http://127.0.0.1:2380
initial-advertise-peer-urls: http://127.0.0.1:2380
initial-cluster: 'etcd-node-1=http://127.0.0.1:2380,etcd-node-2=http://127.0.0.1:22380'
initial-cluster-token: 'my-etcd-cluster'
snapshot-count: 10000
heartbeat-interval: 100
election-timeout: 1000
max-request-bytes: 5242880
auto-compaction-mode: periodic
auto-compaction-retention: '1h30m'
client-transport-security:
  cert-file: /etc/ssl/server.pem
  key-file: /etc/ssl/server-key.pem
  client-cert-auth: true
  trusted-ca-file: /etc/ssl/ca.pem
"#;
        let parsed = EtcdYamlConfig::parse_yaml(yaml).expect("parse yaml");
        assert_eq!(parsed.name.as_deref(), Some("etcd-node-1"));
        assert_eq!(parsed.snapshot_count, Some(10_000));
        assert_eq!(parsed.max_request_bytes, Some(5_242_880));
        assert!(parsed.client_tls.client_cert_auth);
        assert_eq!(
            parsed.client_tls.cert_file.as_deref(),
            Some(Path::new("/etc/ssl/server.pem"))
        );

        let mode =
            AutoCompactionMode::parse(parsed.auto_compaction_mode.as_deref().unwrap_or("periodic"))
                .expect("mode");
        let ret = parse_auto_compaction_retention(
            mode,
            parsed.auto_compaction_retention.as_deref().unwrap_or("0"),
        )
        .expect("ret");
        assert_eq!(
            ret,
            Some(AutoCompactionRetention::Periodic(Duration::from_secs(5400)))
        );
        assert_eq!(
            parse_auto_compaction_retention(AutoCompactionMode::Revision, "1000").expect("rev"),
            Some(AutoCompactionRetention::Revision(1000))
        );
        assert_eq!(
            parse_go_duration("1").expect("legacy hour"),
            Duration::from_secs(3600)
        );

        let (id1, peers1) = parse_initial_cluster(
            parsed.initial_cluster.as_deref().expect("ic"),
            parsed.initial_cluster_token.as_deref().expect("tok"),
            "etcd-node-1",
            "127.0.0.1:2379".parse().expect("addr"),
            None,
        )
        .expect("parse ic 1");
        let (id2, peers2) = parse_initial_cluster(
            parsed.initial_cluster.as_deref().expect("ic"),
            parsed.initial_cluster_token.as_deref().expect("tok"),
            "etcd-node-2",
            "127.0.0.1:22379".parse().expect("addr"),
            None,
        )
        .expect("parse ic 2");
        assert_ne!(id1, id2);
        assert_eq!(peers1.len(), 2);
        assert_eq!(peers1[0].id, peers2[0].id);
        assert_eq!(peers1[1].id, peers2[1].id);
    }
}
