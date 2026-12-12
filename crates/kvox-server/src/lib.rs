//! `kvox` server library: zero-alloc HTTP/2 gRPC engine, etcd v3 services,
//! binary TCP peer transport, sharded Watch Hub, Lease tracker, Prometheus metrics,
//! and isolated Raft/CURP runtime.

pub mod audit;
pub mod config;
pub mod grpc;
pub mod h2core;
pub mod h2grpc;
pub mod hpack;
pub mod inspect;
pub mod lease;
pub mod metrics;
pub mod migrate;
pub mod mirror;
pub mod node;
pub mod peer;
pub mod proxy;
mod proxy_watch;
pub mod resource;
pub mod snapshot_io;
pub mod tls;
pub mod watch;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch as tokio_watch;

pub use config::{PeerEndpoint, PeerSpec, ServerConfig, TlsConfig};
pub use node::{KvoxNode, NodeError};
pub use proxy::{run_proxy, ProxyConfig};

/// Starts a complete `kvox` server node (isolated Raft consensus runtime, binary peer
/// transport with optional hot-reloadable rustls mTLS, metrics HTTP endpoint, and zero-alloc
/// connection-owned HTTP/2 gRPC server with optional hot-reloadable rustls TLS/mTLS) until
/// `shutdown` fires.
///
/// Shutdown runs in two graceful phases so K8s `kubectl rollout restart` / `SIGTERM` rolling
/// upgrades experience **0 client errors**:
/// 1. Mark `/readyz` unready (`503`) and automatically `MoveLeader` to the healthiest voter
///    follower while client HTTP/2 listeners remain alive to transparently forward arriving RPCs.
/// 2. Signal HTTP/2 `GOAWAY` + drain active RPCs (up to 1.5s), then cleanly stop Raft/WAL.
pub async fn run_server(
    cfg: ServerConfig,
    mut shutdown: tokio_watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tls::install_crypto_provider();
    let client_addrs = cfg.effective_client_listen_addrs();
    let metrics_addrs = cfg.effective_metrics_listen_addrs();
    let tls_reload_interval = Duration::from_secs(cfg.tls_reload_interval_secs);
    let client_tls_acceptor = tls::ReloadableTlsAcceptor::new(
        "client-inbound",
        cfg.client_tls.clone(),
        &[b"h2", b"http/1.1"],
    )
    .map_err(|e| format!("invalid client TLS config: {e}"))?;
    let client_tls_enabled = client_tls_acceptor.is_some();
    let peer_tls_enabled = cfg.peer_tls.is_configured();

    let (raft_sd_tx, raft_sd_rx) = tokio_watch::channel(false);
    let (h2_drain_tx, h2_drain_rx) = tokio_watch::channel(false);

    let node = KvoxNode::start(cfg, raft_sd_rx.clone())?;

    // Spawn background TLS + Encryption-at-Rest hot-reload watcher (periodic mtime/SHA-256 check + Unix SIGHUP).
    let node_for_reload = Arc::clone(&node);
    let node_for_enc_reload = Arc::clone(&node);
    let rt_handle_for_enc = tokio::runtime::Handle::current();
    tls::spawn_security_hot_reloader(
        client_tls_acceptor.clone(),
        node.peer_tls_acceptor.clone(),
        node.peer_tls_connector.clone(),
        None,
        node.encryption.clone(),
        tls_reload_interval,
        Some(Arc::new(move || {
            node_for_reload.evict_all_peer_channels();
        })),
        None,
        Some(Arc::new(move |old_kid, new_kid| {
            if old_kid != new_kid {
                let n = Arc::clone(&node_for_enc_reload);
                n.audit_event(
                    "encryption_key_rotated",
                    "ok",
                    "system",
                    new_kid.clone(),
                    Some(format!(
                        "old_key_id={} new_key_id={}",
                        old_kid.as_deref().unwrap_or("none"),
                        new_kid.as_deref().unwrap_or("none")
                    )),
                );
                rt_handle_for_enc.spawn(async move {
                    if let Err(e) = n.rotate_encryption_storage().await {
                        tracing::warn!(
                            node_id = n.cfg.node_id,
                            error = %e,
                            "post-rotation WAL/snapshot rotation returned error"
                        );
                    }
                });
            }
        })),
        Some(Arc::clone(&node.metrics)),
        raft_sd_rx.clone(),
    );

    for maddr in metrics_addrs {
        let m = Arc::clone(&node.metrics);
        let wm = Arc::clone(&node.wal_metrics);
        let sd = raft_sd_rx.clone();
        tokio::spawn(async move {
            metrics::serve_metrics_http(maddr, m, wm, sd).await;
        });
    }

    tracing::info!(
        node_id = node.cfg.node_id,
        client_addrs = ?client_addrs,
        sync_mode = ?node.cfg.wal_sync_mode,
        lease_read = node.cfg.lease_read_enabled,
        memory_budget_bytes = node.mvcc.memory_budget_bytes(),
        disk_min_free_bytes = node.disk_guard.min_free_bytes(),
        snapshot_bytes = node.cfg.snapshot_bytes,
        max_request_bytes = node.cfg.max_request_bytes,
        max_client_conns = node.cfg.effective_max_client_conns(),
        auto_compaction = ?node.cfg.auto_compaction,
        client_tls = client_tls_enabled,
        client_mtls = node.cfg.client_tls.client_cert_auth,
        peer_tls = peer_tls_enabled,
        peer_mtls = node.cfg.peer_tls.client_cert_auth,
        tls_reload_secs = node.cfg.tls_reload_interval_secs,
        "kvox zero-alloc HTTP/2 gRPC server listening"
    );

    // Phase 1 shutdown coordinator: on SIGTERM/SIGINT, automatically hand off leadership
    // (`MoveLeader`) while HTTP/2 remains up to forward any in-flight client requests,
    // then trigger HTTP/2 GOAWAY + connection drain. On fatal WAL/snapshot persistence
    // failure, fail-closed immediately and return an error so the process exits non-zero.
    let node_for_sd = Arc::clone(&node);
    let mut fatal_rx = node.subscribe_fatal();
    let sd_coord = tokio::spawn(async move {
        let mut fatal_reason: Option<String> = None;
        tokio::select! {
            _ = async {
                if !*shutdown.borrow() {
                    let _ = shutdown.changed().await;
                }
            } => {
                node_for_sd.prepare_graceful_shutdown().await;
                // Give forwarded requests a tiny grace window after leadership handoff before GOAWAY.
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
            _ = async {
                loop {
                    if let Some(reason) = fatal_rx.borrow().clone() {
                        fatal_reason = Some(reason);
                        break;
                    }
                    if fatal_rx.changed().await.is_err() {
                        break;
                    }
                }
            } => {
                tracing::error!(
                    node_id = node_for_sd.cfg.node_id,
                    reason = ?fatal_reason,
                    "fatal storage persistence error; aborting node fail-closed"
                );
            }
        }
        let _ = h2_drain_tx.send(true);
        fatal_reason
    });

    let node_for_shutdown = Arc::clone(&node);
    // Bind ALL comma-separated `--listen-client-urls` addresses concurrently!
    let mut serve_res: std::io::Result<()> = Ok(());
    if client_addrs.len() <= 1 {
        let addr = client_addrs
            .first()
            .copied()
            .unwrap_or(node.cfg.listen_client_addr);
        serve_res = h2grpc::serve_h2_grpc(addr, node, client_tls_acceptor, h2_drain_rx).await;
    } else {
        let mut tasks = Vec::with_capacity(client_addrs.len());
        for addr in client_addrs {
            let n = Arc::clone(&node);
            let acc = client_tls_acceptor.clone();
            let rx = h2_drain_rx.clone();
            tasks.push(tokio::spawn(async move {
                h2grpc::serve_h2_grpc(addr, n, acc, rx).await
            }));
        }
        for t in tasks {
            match t.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    if serve_res.is_ok() {
                        serve_res = Err(e);
                    }
                }
                Err(e) => {
                    if serve_res.is_ok() {
                        serve_res = Err(std::io::Error::other(e.to_string()));
                    }
                }
            }
        }
    }
    let _ = raft_sd_tx.send(true);
    node_for_shutdown
        .wait_raft_shutdown(Duration::from_secs(3))
        .await;
    let fatal_reason = sd_coord.await.ok().flatten();
    if let Some(reason) = fatal_reason {
        return Err(format!("fatal storage persistence failure: {reason}").into());
    }
    serve_res?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kvox_proto::etcdserverpb;
    use kvox_proto::etcdserverpb::kv_client::KvClient;
    use tokio::net::TcpListener;
    use tonic::transport::Endpoint;

    #[tokio::test]
    async fn test_p1_multi_listen_client_urls_binds_all_addresses() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut addrs = Vec::new();
        for _ in 0..3 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            addrs.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let (c1, c2, p1) = (addrs[0], addrs[1], addrs[2]);
        let cfg = ServerConfig {
            node_id: 1,
            name: "multi-listen".into(),
            listen_client_addr: c1,
            listen_client_addrs: vec![c1, c2],
            listen_peer_addr: p1,
            listen_peer_addrs: vec![p1],
            data_dir: dir.path().to_path_buf(),
            peers: vec![PeerSpec {
                id: 1,
                name: "multi-listen".into(),
                peer_addr: p1.into(),
                client_addr: c1.into(),
            }],
            wal_sync_mode: kvox_storage::SyncMode::None,
            ..ServerConfig::default()
        };
        let (sd_tx, sd_rx) = tokio_watch::channel(false);
        let srv = tokio::spawn(async move { run_server(cfg, sd_rx).await });

        // Wait until BOTH client listen ports accept gRPC requests!
        let mut ch1 = None;
        let mut ch2 = None;
        for _ in 0..50 {
            if ch1.is_none() {
                ch1 = Endpoint::from_shared(format!("http://{c1}"))
                    .expect("ep1")
                    .connect()
                    .await
                    .ok();
            }
            if ch2.is_none() {
                ch2 = Endpoint::from_shared(format!("http://{c2}"))
                    .expect("ep2")
                    .connect()
                    .await
                    .ok();
            }
            if ch1.is_some() && ch2.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let mut kv1 = KvClient::new(ch1.expect("connect c1"));
        let mut kv2 = KvClient::new(ch2.expect("connect c2"));

        kv1.put(etcdserverpb::PutRequest {
            key: bytes::Bytes::from_static(b"multi"),
            value: bytes::Bytes::from_static(b"both-ports"),
            ..Default::default()
        })
        .await
        .expect("put on listener 1");
        let got = kv2
            .range(etcdserverpb::RangeRequest {
                key: bytes::Bytes::from_static(b"multi"),
                ..Default::default()
            })
            .await
            .expect("get on listener 2")
            .into_inner();
        assert_eq!(got.kvs[0].value.as_ref(), b"both-ports");

        let _ = sd_tx.send(true);
        let _ = srv.await;
    }
}
