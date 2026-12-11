//! `kvox` server library: zero-alloc HTTP/2 gRPC engine, etcd v3 services,
//! binary TCP peer transport, sharded Watch Hub, Lease tracker, Prometheus metrics,
//! and isolated Raft/CURP runtime.

pub mod config;
pub mod grpc;
pub mod h2grpc;
pub mod hpack;
pub mod lease;
pub mod metrics;
pub mod migrate;
pub mod node;
pub mod peer;
pub mod proxy;
pub mod snapshot_io;
pub mod tls;
pub mod watch;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch as tokio_watch;

pub use config::{PeerSpec, ServerConfig, TlsConfig};
pub use node::{KvoxNode, NodeError};
pub use proxy::{run_proxy, ProxyConfig};

/// Starts a complete `kvox` server node (isolated Raft consensus runtime, binary peer
/// transport with optional hot-reloadable rustls mTLS, metrics HTTP endpoint, and zero-alloc
/// connection-owned HTTP/2 gRPC server with optional hot-reloadable rustls TLS/mTLS) until
/// `shutdown` fires.
pub async fn run_server(
    cfg: ServerConfig,
    shutdown: tokio_watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tls::install_crypto_provider();
    let client_addr = cfg.listen_client_addr;
    let metrics_addr = cfg.metrics_addr;
    let tls_reload_interval = Duration::from_secs(cfg.tls_reload_interval_secs);
    let client_tls_acceptor = tls::ReloadableTlsAcceptor::new(
        "client-inbound",
        cfg.client_tls.clone(),
        &[b"h2", b"http/1.1"],
    )
    .map_err(|e| format!("invalid client TLS config: {e}"))?;
    let client_tls_enabled = client_tls_acceptor.is_some();
    let peer_tls_enabled = cfg.peer_tls.is_configured();
    let node = KvoxNode::start(cfg, shutdown.clone())?;

    // Spawn background TLS hot-reload watcher (periodic mtime/SHA-256 check + Unix SIGHUP).
    let node_for_reload = Arc::clone(&node);
    tls::spawn_tls_hot_reloader(
        client_tls_acceptor.clone(),
        node.peer_tls_acceptor.clone(),
        node.peer_tls_connector.clone(),
        tls_reload_interval,
        Some(Arc::new(move || {
            node_for_reload.evict_all_peer_channels();
        })),
        Some(Arc::clone(&node.metrics)),
        shutdown.clone(),
    );

    if let Some(maddr) = metrics_addr {
        let m = Arc::clone(&node.metrics);
        let wm = Arc::clone(&node.wal_metrics);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            metrics::serve_metrics_http(maddr, m, wm, sd).await;
        });
    }

    tracing::info!(
        node_id = node.cfg.node_id,
        %client_addr,
        sync_mode = ?node.cfg.wal_sync_mode,
        lease_read = node.cfg.lease_read_enabled,
        client_tls = client_tls_enabled,
        client_mtls = node.cfg.client_tls.client_cert_auth,
        peer_tls = peer_tls_enabled,
        peer_mtls = node.cfg.peer_tls.client_cert_auth,
        tls_reload_secs = node.cfg.tls_reload_interval_secs,
        "kvox zero-alloc HTTP/2 gRPC server listening"
    );

    h2grpc::serve_h2_grpc(client_addr, node, client_tls_acceptor, shutdown).await?;
    Ok(())
}
