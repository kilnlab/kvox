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
pub mod watch;

use std::sync::Arc;

use tokio::sync::watch as tokio_watch;

pub use config::{PeerSpec, ServerConfig};
pub use node::{NodeError, RetcdNode};

/// Starts a complete `retcd` server node (isolated Raft consensus runtime, binary peer
/// transport, metrics HTTP endpoint, and zero-alloc connection-owned HTTP/2 gRPC server)
/// until `shutdown` fires.
pub async fn run_server(
    cfg: ServerConfig,
    shutdown: tokio_watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let client_addr = cfg.listen_client_addr;
    let metrics_addr = cfg.metrics_addr;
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
        "retcd zero-alloc HTTP/2 gRPC server listening"
    );

    h2grpc::serve_h2_grpc(client_addr, node, shutdown).await?;
    Ok(())
}
