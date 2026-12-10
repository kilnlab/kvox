//! `retcd` server library: zero-alloc HTTP/2 gRPC engine, etcd v3 services,
//! binary TCP peer transport, sharded Watch Hub, Lease tracker, Prometheus metrics,
//! and isolated Raft/CURP runtime.

pub mod config;
pub mod grpc;
pub mod h2grpc;
pub mod hpack;
pub mod lease;
pub mod metrics;
pub mod node;
pub mod peer;
pub mod snapshot_io;
pub mod tls;
pub mod watch;

use std::sync::Arc;

use tokio::sync::watch as tokio_watch;

pub use config::{PeerSpec, ServerConfig, TlsConfig};
pub use node::{NodeError, RetcdNode};

/// Starts a complete `retcd` server node (isolated Raft consensus runtime, binary peer
/// transport with optional rustls mTLS, metrics HTTP endpoint, and zero-alloc connection-owned
/// HTTP/2 gRPC server with optional rustls TLS/mTLS) until `shutdown` fires.
pub async fn run_server(
    cfg: ServerConfig,
    shutdown: tokio_watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tls::install_crypto_provider();
    let client_addr = cfg.listen_client_addr;
    let metrics_addr = cfg.metrics_addr;
    let client_tls_acceptor = tls::build_server_acceptor(&cfg.client_tls, &[b"h2", b"http/1.1"])
        .map_err(|e| format!("invalid client TLS config: {e}"))?;
    let client_tls_enabled = client_tls_acceptor.is_some();
    let peer_tls_enabled = cfg.peer_tls.is_configured();
    let node = RetcdNode::start(cfg, shutdown.clone())?;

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
        "retcd zero-alloc HTTP/2 gRPC server listening"
    );

    h2grpc::serve_h2_grpc(client_addr, node, client_tls_acceptor, shutdown).await?;
    Ok(())
}
