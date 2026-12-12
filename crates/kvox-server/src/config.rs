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
/// cluster IDs from `--initial-cluster` / `--initial-cluster-token` / `MemberAdd`.
pub fn stable_hash_id(input: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in input.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    // Keep positive 63-bit non-zero ID matching etcd's member/cluster ID conventions.
    (h & 0x7FFF_FFFF_FFFF_FFFF).max(1)
}

/// Minimum value reserved for hash-derived etcd member IDs so sequential `--peers` IDs
/// (`1, 2, 3, ...`) and hash-derived `--initial-cluster` / `MemberAdd` IDs stay cleanly unified.
pub const HASH_MEMBER_ID_THRESHOLD: u64 = 1_000_000;

/// Unified deterministic Member ID derivation shared by BOTH `MemberAdd` (on hash-ID clusters)
/// AND `--initial-cluster` / `--initial-cluster-state=existing`, so a newly added member booting
/// with `--initial-cluster-state=existing` computes the EXACT same Member ID without `--id`.
pub fn derive_member_id_from_peer_urls(peer_urls: &[String]) -> u64 {
    let mut norm: Vec<String> = peer_urls
        .iter()
        .map(|u| {
            validate_peer_url(u)
                .unwrap_or_else(|_| u.trim().trim_end_matches('/').to_ascii_lowercase())
        })
        .collect();
    norm.sort();
    norm.dedup();
    let joined = norm.join(",");
    let h = stable_hash_id(&format!("kvox-member:{joined}"));
    if h <= HASH_MEMBER_ID_THRESHOLD {
        h.saturating_add(HASH_MEMBER_ID_THRESHOLD + 1)
    } else {
        h
    }
}

/// DNS-preserving peer or client network endpoint (`host:port` where `host` may be an IPv4,
/// IPv6, or DNS hostname such as `kvox-0.kvox-headless.default.svc.cluster.local`).
///
/// Unlike `SocketAddr`, `PeerEndpoint` NEVER eagerly resolves DNS at startup, supports dynamic
/// runtime re-resolution when Kubernetes Pods restart with new IPs, and preserves the exact DNS
/// hostname for `rustls` `ServerName::DnsName` SAN verification.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PeerEndpoint {
    pub host: String,
    pub port: u16,
}

impl PeerEndpoint {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        let h = host
            .into()
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        Self { host: h, port }
    }

    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        Self {
            host: addr.ip().to_string(),
            port: addr.port(),
        }
    }

    /// Parses `http://host:port`, `https://host:port`, `[ipv6]:port`, or `host:port` WITHOUT
    /// triggering blocking DNS resolution.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim().trim_end_matches('/');
        let rest = trimmed
            .strip_prefix("http://")
            .or_else(|| trimmed.strip_prefix("https://"))
            .unwrap_or(trimmed);
        let authority = rest.split('/').next().unwrap_or(rest).trim();
        if authority.is_empty() || authority.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(format!("invalid endpoint '{raw}'"));
        }
        if let Ok(sa) = authority.parse::<SocketAddr>() {
            return Ok(Self::from_socket_addr(sa));
        }
        let (host, port_str) = if let Some(after_open) = authority.strip_prefix('[') {
            let Some((v6, after_close)) = after_open.split_once(']') else {
                return Err(format!("unclosed IPv6 bracket in endpoint '{raw}'"));
            };
            if v6.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(format!("invalid IPv6 address in endpoint '{raw}'"));
            }
            let Some(p) = after_close.strip_prefix(':') else {
                return Err(format!("missing port in endpoint '{raw}'"));
            };
            (v6.to_string(), p)
        } else {
            let Some((h, p)) = authority.rsplit_once(':') else {
                return Err(format!("missing port in endpoint '{raw}'"));
            };
            if h.is_empty() || h.contains(':') {
                return Err(format!("invalid host in endpoint '{raw}'"));
            }
            (h.to_string(), p)
        };
        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid port in endpoint '{raw}'"))?;
        if port == 0 && host.parse::<std::net::IpAddr>().is_err() {
            return Err(format!("invalid port 0 in endpoint '{raw}'"));
        }
        Ok(Self { host, port })
    }

    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn url(&self, tls: bool) -> String {
        let scheme = if tls { "https" } else { "http" };
        format!("{scheme}://{}", self.authority())
    }

    pub fn as_ip_socket_addr(&self) -> Option<SocketAddr> {
        self.host
            .parse::<std::net::IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, self.port))
    }

    /// Asynchronously resolves this endpoint via DNS (or returns the literal IP directly with
    /// zero syscalls). Always performs a fresh DNS lookup on hostnames so Kubernetes Pod IP
    /// changes recover automatically on reconnect.
    pub async fn resolve_all_async(&self) -> std::io::Result<Vec<SocketAddr>> {
        if let Some(sa) = self.as_ip_socket_addr() {
            return Ok(vec![sa]);
        }
        let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host((self.host.as_str(), self.port))
            .await?
            .collect();
        if addrs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!(
                    "DNS lookup returned no addresses for '{}'",
                    self.authority()
                ),
            ));
        }
        // Prefer IPv4 first on dual-stack hosts for consistent local/K8s connectivity.
        addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
        Ok(addrs)
    }
}

impl std::fmt::Display for PeerEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

impl From<SocketAddr> for PeerEndpoint {
    fn from(addr: SocketAddr) -> Self {
        Self::from_socket_addr(addr)
    }
}

impl std::str::FromStr for PeerEndpoint {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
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

/// Safely extracts the bare hostname / IP address (without brackets or port) from a URL
/// such as `https://[2001:db8::1]:2379/v3`, `http://127.0.0.1:2379`, or `https://kvox-0.svc:2379`.
/// Never panics on malformed input (e.g. `http://]`, `http://[::1`, empty strings).
pub fn extract_url_host(uri: &str) -> String {
    let trimmed = uri.trim();
    let stripped = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = stripped.split('/').next().unwrap_or(stripped).trim();
    if let Some(after_open) = authority.strip_prefix('[') {
        if let Some(close) = after_open.find(']') {
            let host = &after_open[..close];
            if !host.is_empty() {
                return host.to_string();
            }
        }
        return "localhost".to_string();
    }
    // Unbracketed IPv6 literal (e.g. "::1") contains >1 colons and no port.
    if authority.matches(':').count() > 1 {
        return authority.to_string();
    }
    let host = authority.split(':').next().unwrap_or("").trim();
    if host.is_empty() || host.contains(']') || host.contains('[') {
        "localhost".to_string()
    } else {
        host.to_string()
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

/// Parses ALL comma-separated URLs from an etcd listen URL list (`--listen-client-urls`,
/// `--listen-peer-urls`, `--listen-metrics-urls`) into deduplicated `SocketAddr`s.
pub fn parse_all_url_socket_addrs(raw: &str) -> Result<Vec<SocketAddr>, String> {
    let mut out = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let sa = parse_url_socket_addr(item)?;
        if !out.contains(&sa) {
            out.push(sa);
        }
    }
    if out.is_empty() {
        return Err(format!("empty URL list '{raw}'"));
    }
    Ok(out)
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

/// Strictly validates a member peer URL (`MemberAdd` / `MemberUpdate`) per etcd semantics:
/// requires explicit `http://` or `https://` scheme, valid host (IPv4, `[IPv6]`, or DNS name),
/// valid non-zero port, and no userinfo/path/query/whitespace — without requiring immediate DNS
/// resolution (so Kubernetes StatefulSet peers can be added before their Pod DNS record exists).
pub fn validate_peer_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(format!("invalid peer URL '{raw}'"));
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else {
        return Err(format!(
            "peer URL '{raw}' must start with http:// or https://"
        ));
    };
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
    {
        return Err(format!("invalid peer URL authority '{raw}'"));
    }
    let (host, port_str) = if let Some(after_open) = rest.strip_prefix('[') {
        let Some((v6, after_close)) = after_open.split_once(']') else {
            return Err(format!("unclosed IPv6 bracket in peer URL '{raw}'"));
        };
        if v6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("invalid IPv6 address in peer URL '{raw}'"));
        }
        let Some(p) = after_close.strip_prefix(':') else {
            return Err(format!("missing port in peer URL '{raw}'"));
        };
        (format!("[{v6}]"), p)
    } else {
        let Some((h, p)) = rest.rsplit_once(':') else {
            return Err(format!("missing port in peer URL '{raw}'"));
        };
        if h.is_empty() || h.contains(':') {
            return Err(format!("invalid host in peer URL '{raw}'"));
        }
        if h.parse::<std::net::Ipv4Addr>().is_err() {
            let valid_dns = h.len() <= 253
                && h.split('.').all(|lbl| {
                    !lbl.is_empty()
                        && lbl.len() <= 63
                        && !lbl.starts_with('-')
                        && !lbl.ends_with('-')
                        && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
            if !valid_dns {
                return Err(format!("invalid DNS host '{h}' in peer URL '{raw}'"));
            }
        }
        (h.to_string(), p)
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in peer URL '{raw}'"))?;
    if port == 0 {
        return Err(format!("port 0 not allowed in peer URL '{raw}'"));
    }
    Ok(format!("{scheme}://{host}:{port}"))
}

/// Normalizes a peer/client URL to include `http://` or `https://` scheme WITHOUT blocking DNS.
pub fn normalize_url_with_scheme(raw: &str, tls: bool) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("empty URL".into());
    }
    let ep = PeerEndpoint::parse(trimmed)?;
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Ok(trimmed.to_string())
    } else {
        Ok(ep.url(tls))
    }
}

/// Parses native etcd `--initial-cluster` format (`name1=http://host1:2380,name2=http://host2:2380`)
/// into deterministic `(self_node_id, Vec<PeerSpec>)` WITHOUT blocking startup DNS resolution.
///
/// Uses the unified `derive_member_id_from_peer_urls` rule shared with `MemberAdd` so joining
/// nodes started with `--initial-cluster-state=existing` compute the exact same Member ID as
/// `etcdctl member add` without needing a manual `--id`.
pub fn parse_initial_cluster(
    spec: &str,
    _cluster_token: &str,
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
        let peer_ep = PeerEndpoint::parse(peer_url)?;
        let norm_url = validate_peer_url(peer_url)
            .unwrap_or_else(|_| peer_ep.url(peer_url.starts_with("https://")));
        let derived_id = derive_member_id_from_peer_urls(&[norm_url]);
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
        let client_ep = if name == self_name {
            PeerEndpoint::from_socket_addr(self_client_addr)
        } else {
            peer_ep.clone()
        };
        out.push(PeerSpec {
            id,
            name,
            peer_addr: peer_ep,
            client_addr: client_ep,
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
    pub enable_curp: Option<bool>,
    pub strict_reconfig_check: Option<bool>,
    pub encryption_config: Option<PathBuf>,
    pub audit_log_path: Option<PathBuf>,
    pub audit_log_max_mb: Option<u64>,
}

impl EtcdYamlConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read --config-file '{}': {e}", path.display()))?;
        Self::parse_yaml(&raw)
    }

    /// Standards-compliant YAML 1.2 parser (`serde_norway`) for `etcd.conf.yml` configuration
    /// files: supports `---`/`...` document markers, YAML sequences (e.g. `listen-client-urls: [...]`
    /// or comma-separated strings), nested `client-transport-security:` / `peer-transport-security:`
    /// maps, and fails closed on unsupported security-critical options (`cipher-suites`,
    /// `force-new-cluster`, `auto-tls`, `peer-auto-tls`, `enable-v2: true`, CRL/allowed-cn/hostname).
    pub fn parse_yaml(raw: &str) -> Result<Self, String> {
        let mut out = Self::default();
        if raw.trim().is_empty() {
            return Ok(out);
        }
        let doc: serde_norway::Value =
            serde_norway::from_str(raw).map_err(|e| format!("invalid YAML config: {e}"))?;
        if doc.is_null() {
            return Ok(out);
        }
        let Some(map) = doc.as_mapping() else {
            return Err("YAML config root must be a key-value mapping".into());
        };

        for (k_val, v_val) in map {
            let Some(k_str) = k_val.as_str() else {
                continue;
            };
            let key = k_str.trim().to_ascii_lowercase();
            if v_val.is_null() {
                continue;
            }
            match key.as_str() {
                "name" => out.name = Some(yaml_scalar_string(&key, v_val)?),
                "data-dir" => out.data_dir = Some(PathBuf::from(yaml_scalar_string(&key, v_val)?)),
                "listen-client-urls" | "listen-client-addr" => {
                    out.listen_client_urls = Some(yaml_url_list_string(&key, v_val)?);
                }
                "advertise-client-urls" => {
                    out.advertise_client_urls = Some(yaml_url_list_string(&key, v_val)?);
                }
                "listen-peer-urls" | "listen-peer-addr" => {
                    out.listen_peer_urls = Some(yaml_url_list_string(&key, v_val)?);
                }
                "initial-advertise-peer-urls" => {
                    out.initial_advertise_peer_urls = Some(yaml_url_list_string(&key, v_val)?);
                }
                "listen-metrics-urls" | "metrics-addr" => {
                    out.listen_metrics_urls = Some(yaml_url_list_string(&key, v_val)?);
                }
                "initial-cluster" => {
                    out.initial_cluster = Some(yaml_url_list_string(&key, v_val)?);
                }
                "initial-cluster-token" => {
                    out.initial_cluster_token = Some(yaml_scalar_string(&key, v_val)?);
                }
                "initial-cluster-state" => {
                    out.initial_cluster_state = Some(yaml_scalar_string(&key, v_val)?);
                }
                "snapshot-count" | "snapshot-entries" => {
                    out.snapshot_count = Some(yaml_u64(&key, v_val)?);
                }
                "heartbeat-interval" | "heartbeat-interval-ms" => {
                    out.heartbeat_interval = Some(yaml_u64(&key, v_val)?);
                }
                "election-timeout" => {
                    out.election_timeout = Some(yaml_u64(&key, v_val)?);
                }
                "quota-backend-bytes" => {
                    out.quota_backend_bytes = Some(yaml_i64(&key, v_val)?);
                }
                "max-request-bytes" => {
                    out.max_request_bytes = Some(yaml_u64(&key, v_val)? as usize);
                }
                "auto-compaction-mode" => {
                    out.auto_compaction_mode = Some(yaml_scalar_string(&key, v_val)?);
                }
                "auto-compaction-retention" => {
                    out.auto_compaction_retention = Some(yaml_scalar_string(&key, v_val)?);
                }
                "log-level" => out.log_level = Some(yaml_scalar_string(&key, v_val)?),
                "id" => out.id = Some(parse_node_id(&yaml_scalar_string(&key, v_val)?)?),
                "peers" => out.peers = Some(yaml_url_list_string(&key, v_val)?),
                "memory-budget-bytes" => {
                    out.memory_budget_bytes = Some(yaml_u64(&key, v_val)? as usize);
                }
                "snapshot-bytes" => {
                    out.snapshot_bytes = Some(yaml_u64(&key, v_val)?);
                }
                "disk-min-free-bytes" => {
                    out.disk_min_free_bytes = Some(yaml_u64(&key, v_val)?);
                }
                "wal-sync-mode" => {
                    let s = yaml_scalar_string(&key, v_val)?;
                    out.wal_sync_mode = Some(s.parse::<SyncMode>()?);
                }
                "lease-read" => {
                    out.lease_read = Some(yaml_bool(&key, v_val)?);
                }
                "enable-curp" => {
                    out.enable_curp = Some(yaml_bool(&key, v_val)?);
                }
                "strict-reconfig-check" => {
                    out.strict_reconfig_check = Some(yaml_bool(&key, v_val)?);
                }
                "encryption-config" => {
                    out.encryption_config = non_empty_path(yaml_scalar_string(&key, v_val)?);
                }
                "audit-log-path" => {
                    out.audit_log_path = non_empty_path(yaml_scalar_string(&key, v_val)?);
                }
                "audit-log-max-mb" => {
                    out.audit_log_max_mb = Some(yaml_u64(&key, v_val)?);
                }
                // Top-level TLS aliases also supported by etcd configs
                "cert-file" => {
                    out.client_tls.cert_file = non_empty_path(yaml_scalar_string(&key, v_val)?);
                }
                "key-file" => {
                    out.client_tls.key_file = non_empty_path(yaml_scalar_string(&key, v_val)?);
                }
                "trusted-ca-file" => {
                    out.client_tls.trusted_ca_file =
                        non_empty_path(yaml_scalar_string(&key, v_val)?);
                }
                "client-cert-auth" => {
                    out.client_tls.client_cert_auth = yaml_bool(&key, v_val)?;
                }
                "peer-cert-file" => {
                    out.peer_tls.cert_file = non_empty_path(yaml_scalar_string(&key, v_val)?);
                }
                "peer-key-file" => {
                    out.peer_tls.key_file = non_empty_path(yaml_scalar_string(&key, v_val)?);
                }
                "peer-trusted-ca-file" => {
                    out.peer_tls.trusted_ca_file = non_empty_path(yaml_scalar_string(&key, v_val)?);
                }
                "peer-client-cert-auth" => {
                    out.peer_tls.client_cert_auth = yaml_bool(&key, v_val)?;
                }
                "client-transport-security" => {
                    apply_tls_yaml_section(
                        &mut out.client_tls,
                        "client-transport-security",
                        v_val,
                    )?;
                }
                "peer-transport-security" => {
                    apply_tls_yaml_section(&mut out.peer_tls, "peer-transport-security", v_val)?;
                }
                // Fail-closed on unsupported security- or safety-critical options!
                "cipher-suites" => {
                    let empty = match v_val {
                        serde_norway::Value::Sequence(seq) => seq.is_empty(),
                        serde_norway::Value::String(s) => s.trim().is_empty(),
                        _ => false,
                    };
                    if !empty {
                        return Err(
                            "unsupported security option 'cipher-suites': kvox uses rustls safe TLS 1.2/1.3 cipher defaults and refuses to silently ignore custom cipher-suite restrictions".into(),
                        );
                    }
                }
                "force-new-cluster" if yaml_bool(&key, v_val)? => {
                    return Err(
                        "unsupported recovery option 'force-new-cluster: true': use `kvoxutl snapshot restore` for safe disaster recovery".into(),
                    );
                }
                "enable-v2" if yaml_bool(&key, v_val)? => {
                    return Err(
                        "unsupported option 'enable-v2: true': kvox supports etcd v3 API only"
                            .into(),
                    );
                }
                "auto-tls" | "peer-auto-tls" if yaml_bool(&key, v_val)? => {
                    return Err(format!(
                        "unsupported security option '{key}: true': provide explicit PEM certificates via cert-file/key-file"
                    ));
                }
                "tls-min-version"
                | "tls-max-version"
                | "client-crl-file"
                | "peer-crl-file"
                | "peer-cert-allowed-cn"
                | "peer-cert-allowed-hostname" => {
                    let s = yaml_scalar_string(&key, v_val)?;
                    if !s.trim().is_empty() {
                        return Err(format!(
                            "unsupported security option '{key}': kvox refuses to silently ignore TLS policy restrictions"
                        ));
                    }
                }
                _ => {
                    // Non-security cosmetic etcd fields (e.g. `logger`, `log-outputs`, `enable-pprof`,
                    // `metrics`, `max-snapshots`, `max-wals`, `initial-election-tick-advance`) are
                    // accepted for drop-in `etcd.conf.yml` compatibility.
                }
            }
        }
        Ok(out)
    }
}

fn apply_tls_yaml_section(
    tls: &mut TlsConfig,
    sec_name: &str,
    val: &serde_norway::Value,
) -> Result<(), String> {
    let Some(map) = val.as_mapping() else {
        return Err(format!("YAML section '{sec_name}' must be a mapping"));
    };
    for (k_val, v_val) in map {
        let Some(k_str) = k_val.as_str() else {
            continue;
        };
        if v_val.is_null() {
            continue;
        }
        let key = k_str.trim().to_ascii_lowercase();
        match key.as_str() {
            "cert-file" => tls.cert_file = non_empty_path(yaml_scalar_string(&key, v_val)?),
            "key-file" => tls.key_file = non_empty_path(yaml_scalar_string(&key, v_val)?),
            "trusted-ca-file" => {
                tls.trusted_ca_file = non_empty_path(yaml_scalar_string(&key, v_val)?);
            }
            "client-cert-auth" => tls.client_cert_auth = yaml_bool(&key, v_val)?,
            "auto-tls" if yaml_bool(&key, v_val)? => {
                return Err(format!(
                    "unsupported security option '{sec_name}.auto-tls: true'"
                ));
            }
            "crl-file" | "allowed-cn" | "allowed-hostname" => {
                let s = yaml_scalar_string(&key, v_val)?;
                if !s.trim().is_empty() {
                    return Err(format!(
                        "unsupported security option '{sec_name}.{key}': kvox refuses to silently ignore TLS policy restrictions"
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn yaml_scalar_string(key: &str, val: &serde_norway::Value) -> Result<String, String> {
    match val {
        serde_norway::Value::String(s) => Ok(s.trim().to_string()),
        serde_norway::Value::Number(n) => Ok(n.to_string()),
        serde_norway::Value::Bool(b) => Ok(b.to_string()),
        _ => Err(format!("invalid YAML scalar for '{key}'")),
    }
}

fn yaml_url_list_string(key: &str, val: &serde_norway::Value) -> Result<String, String> {
    match val {
        serde_norway::Value::Sequence(seq) => {
            let mut parts = Vec::with_capacity(seq.len());
            for item in seq {
                let s = yaml_scalar_string(key, item)?;
                if !s.is_empty() {
                    parts.push(s);
                }
            }
            Ok(parts.join(","))
        }
        _ => yaml_scalar_string(key, val),
    }
}

fn yaml_u64(key: &str, val: &serde_norway::Value) -> Result<u64, String> {
    if let Some(n) = val.as_u64() {
        return Ok(n);
    }
    let s = yaml_scalar_string(key, val)?;
    s.parse::<u64>()
        .map_err(|e| format!("invalid {key} '{s}': {e}"))
}

fn yaml_i64(key: &str, val: &serde_norway::Value) -> Result<i64, String> {
    if let Some(n) = val.as_i64() {
        return Ok(n);
    }
    let s = yaml_scalar_string(key, val)?;
    s.parse::<i64>()
        .map_err(|e| format!("invalid {key} '{s}': {e}"))
}

fn yaml_bool(key: &str, val: &serde_norway::Value) -> Result<bool, String> {
    if let Some(b) = val.as_bool() {
        return Ok(b);
    }
    let s = yaml_scalar_string(key, val)?;
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" | "" => Ok(false),
        other => Err(format!("invalid boolean '{other}' for '{key}'")),
    }
}

fn non_empty_path(s: String) -> Option<PathBuf> {
    if s.is_empty() {
        None
    } else {
        Some(PathBuf::from(s))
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSpec {
    pub id: u64,
    pub name: String,
    pub peer_addr: PeerEndpoint,
    pub client_addr: PeerEndpoint,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub node_id: u64,
    pub name: String,
    pub cluster_id: u64,
    pub listen_client_addr: SocketAddr,
    pub listen_peer_addr: SocketAddr,
    /// All comma-separated client listen addresses (`--listen-client-urls`); if empty, falls back
    /// to `[listen_client_addr]`.
    pub listen_client_addrs: Vec<SocketAddr>,
    /// All comma-separated peer listen addresses (`--listen-peer-urls`); if empty, falls back
    /// to `[listen_peer_addr]`.
    pub listen_peer_addrs: Vec<SocketAddr>,
    /// All comma-separated metrics listen addresses (`--listen-metrics-urls`); if empty, falls
    /// back to `metrics_addr`.
    pub listen_metrics_addrs: Vec<SocketAddr>,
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
    /// Opt-in experimental CURP 1-RTT Fast Path RPCs (`Curp.Propose` / `Curp.WaitSynced`;
    /// default `false` for strict production isolation unless explicitly enabled).
    pub enable_curp: bool,
    /// Reject membership reconfiguration changes that would lose active quorum (default `true`,
    /// matching stock etcd `--strict-reconfig-check`).
    pub strict_reconfig_check: bool,
    /// Interval (ms) between replicated `LeaseCheckpoint` batches on the leader (default 5 min).
    pub lease_checkpoint_interval_ms: u64,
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
    /// Optional path to a YAML `EncryptionConfiguration` file enabling pure-Rust AES-256-GCM
    /// Encryption-at-Rest for WAL, ColdLog, local snapshots, and offline `KSDB` backups.
    pub encryption_config: Option<PathBuf>,
    /// Optional path to structured JSONL security audit log (default: `None`, zero overhead).
    pub audit_log_path: Option<PathBuf>,
    /// Max size in MiB before rotating the audit log file (default: 100 MiB).
    pub audit_log_max_mb: u64,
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
            listen_client_addrs: Vec::new(),
            listen_peer_addrs: Vec::new(),
            listen_metrics_addrs: Vec::new(),
            advertise_client_urls: Vec::new(),
            advertise_peer_urls: Vec::new(),
            metrics_addr: None,
            data_dir: PathBuf::from("./kvox-data"),
            peers: vec![PeerSpec {
                id: 1,
                name: "kvox-1".into(),
                peer_addr: peer_addr.into(),
                client_addr: client_addr.into(),
            }],
            wal_sync_mode: SyncMode::Full,
            wal_segment_size: 64 * 1024 * 1024,
            election_timeout_min_ms: 300,
            election_timeout_max_ms: 600,
            heartbeat_interval_ms: 50,
            snapshot_entries: 25_000,
            snapshot_bytes: DEFAULT_SNAPSHOT_BYTES,
            lease_read_enabled: false,
            enable_curp: false,
            strict_reconfig_check: true,
            lease_checkpoint_interval_ms: 300_000,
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
            encryption_config: None,
            audit_log_path: None,
            audit_log_max_mb: 100,
        }
    }
}

impl ServerConfig {
    pub fn effective_client_listen_addrs(&self) -> Vec<SocketAddr> {
        if self.listen_client_addrs.is_empty() {
            vec![self.listen_client_addr]
        } else {
            self.listen_client_addrs.clone()
        }
    }

    pub fn effective_peer_listen_addrs(&self) -> Vec<SocketAddr> {
        if self.listen_peer_addrs.is_empty() {
            vec![self.listen_peer_addr]
        } else {
            self.listen_peer_addrs.clone()
        }
    }

    pub fn effective_metrics_listen_addrs(&self) -> Vec<SocketAddr> {
        if !self.listen_metrics_addrs.is_empty() {
            self.listen_metrics_addrs.clone()
        } else if let Some(addr) = self.metrics_addr {
            vec![addr]
        } else {
            Vec::new()
        }
    }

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
            let peer_addr = PeerEndpoint::parse(peer_str)?;
            let client_addr = PeerEndpoint::parse(client_str)?;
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

    #[test]
    fn test_p0_extract_url_host_ipv6_and_malformed_never_panics() {
        assert_eq!(
            extract_url_host("https://[2001:db8::1]:2379/v3"),
            "2001:db8::1"
        );
        assert_eq!(extract_url_host("http://[::1]:2380"), "::1");
        assert_eq!(extract_url_host("https://[2001:db8::1]"), "2001:db8::1");
        assert_eq!(extract_url_host("http://127.0.0.1:2379"), "127.0.0.1");
        assert_eq!(
            extract_url_host("https://kvox-0.kvox-headless.default.svc.cluster.local:2379"),
            "kvox-0.kvox-headless.default.svc.cluster.local"
        );
        // Previously panicking malformed inputs:
        assert_eq!(extract_url_host("http://]"), "localhost");
        assert_eq!(extract_url_host("http://]foo:2379"), "localhost");
        assert_eq!(extract_url_host("http://[::1"), "localhost");
        assert_eq!(extract_url_host("http://[]"), "localhost");
        assert_eq!(extract_url_host(""), "localhost");
    }

    #[test]
    fn test_p1_yaml_lists_document_markers_fail_closed_security_and_unified_member_id() {
        // 1. Standard YAML 1.2 document markers (`---` / `...`) + sequence lists!
        let yaml = r#"---
name: k8s-node-1
listen-client-urls:
  - http://127.0.0.1:2379
  - http://127.0.0.1:2389
listen-peer-urls:
  - https://127.0.0.1:2380
  - https://127.0.0.1:2390
initial-cluster:
  - k8s-node-1=https://kvox-0.kvox-headless.default.svc.cluster.local:2380
  - k8s-node-2=https://kvox-1.kvox-headless.default.svc.cluster.local:2380
strict-reconfig-check: true
...
"#;
        let parsed = EtcdYamlConfig::parse_yaml(yaml).expect("parse standard yaml lists");
        let client_addrs =
            parse_all_url_socket_addrs(parsed.listen_client_urls.as_deref().expect("client urls"))
                .expect("client addrs");
        assert_eq!(client_addrs.len(), 2);
        let peer_addrs =
            parse_all_url_socket_addrs(parsed.listen_peer_urls.as_deref().expect("peer urls"))
                .expect("peer addrs");
        assert_eq!(peer_addrs.len(), 2);

        // 2. Deferred DNS parsing: unresolvable K8s StatefulSet DNS names MUST parse cleanly at boot!
        let (id1, peers) = parse_initial_cluster(
            parsed.initial_cluster.as_deref().expect("ic"),
            "tok",
            "k8s-node-1",
            "127.0.0.1:2379".parse().expect("sa"),
            None,
        )
        .expect("parse DNS initial-cluster without DNS lookup");
        assert_eq!(peers.len(), 2);
        assert_eq!(
            peers
                .iter()
                .find(|p| p.name == "k8s-node-1")
                .expect("n1")
                .peer_addr
                .host,
            "kvox-0.kvox-headless.default.svc.cluster.local"
        );
        // Unified MemberAdd vs --initial-cluster-state=existing Member ID rule:
        let add_id = derive_member_id_from_peer_urls(&[
            "https://kvox-0.kvox-headless.default.svc.cluster.local:2380".to_string(),
        ]);
        assert_eq!(
            id1, add_id,
            "MemberAdd and --initial-cluster-state=existing must derive identical Member IDs"
        );

        // 3. Fail-closed on unsupported security- or recovery-critical YAML options!
        assert!(EtcdYamlConfig::parse_yaml(
            "cipher-suites:\n  - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n"
        )
        .is_err());
        assert!(EtcdYamlConfig::parse_yaml("force-new-cluster: true\n").is_err());
        assert!(EtcdYamlConfig::parse_yaml("enable-v2: true\n").is_err());
        assert!(EtcdYamlConfig::parse_yaml("auto-tls: true\n").is_err());
        assert!(EtcdYamlConfig::parse_yaml("peer-auto-tls: true\n").is_err());
        assert!(EtcdYamlConfig::parse_yaml(
            "client-transport-security:\n  crl-file: /etc/ca.crl\n"
        )
        .is_err());
    }
}
