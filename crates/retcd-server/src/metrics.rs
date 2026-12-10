use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use retcd_storage::WalMetrics;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Debug, Default)]
pub struct ServerMetrics {
    pub kv_range_total: AtomicU64,
    pub kv_put_total: AtomicU64,
    pub kv_delete_total: AtomicU64,
    pub kv_txn_total: AtomicU64,
    pub kv_compact_total: AtomicU64,
    pub lease_read_hits_total: AtomicU64,
    pub read_index_fallbacks_total: AtomicU64,
    pub curp_fast_path_total: AtomicU64,
    pub curp_slow_path_total: AtomicU64,
    pub raft_proposals_total: AtomicU64,
    pub raft_batches_total: AtomicU64,
    pub raft_term: AtomicU64,
    pub raft_commit_index: AtomicU64,
    pub raft_applied_index: AtomicU64,
    pub raft_is_leader: AtomicU64,
    pub mvcc_revision: AtomicI64,
    pub mvcc_db_size_bytes: AtomicI64,
    pub mvcc_hot_ram_bytes: AtomicI64,
    pub mvcc_cold_disk_bytes: AtomicI64,
    pub mvcc_nospace_alarm: AtomicU64,
    pub snapshots_full_total: AtomicU64,
    pub snapshots_delta_total: AtomicU64,
    pub watch_active_watchers: AtomicU64,
    pub watch_events_sent_total: AtomicU64,
    pub tls_reloads_total: AtomicU64,
}

impl ServerMetrics {
    pub fn render_prometheus(&self, wal: &WalMetrics) -> String {
        let w = wal.snapshot();
        format!(
            "# HELP retcd_kv_range_total Total KV Range requests\n\
             # TYPE retcd_kv_range_total counter\n\
             retcd_kv_range_total {}\n\
             # TYPE retcd_kv_put_total counter\n\
             retcd_kv_put_total {}\n\
             # TYPE retcd_kv_delete_total counter\n\
             retcd_kv_delete_total {}\n\
             # TYPE retcd_kv_txn_total counter\n\
             retcd_kv_txn_total {}\n\
             # TYPE retcd_kv_compact_total counter\n\
             retcd_kv_compact_total {}\n\
             # TYPE retcd_lease_read_hits_total counter\n\
             retcd_lease_read_hits_total {}\n\
             # TYPE retcd_read_index_fallbacks_total counter\n\
             retcd_read_index_fallbacks_total {}\n\
             # TYPE retcd_curp_fast_path_total counter\n\
             retcd_curp_fast_path_total {}\n\
             # TYPE retcd_curp_slow_path_total counter\n\
             retcd_curp_slow_path_total {}\n\
             # TYPE retcd_raft_proposals_total counter\n\
             retcd_raft_proposals_total {}\n\
             # TYPE retcd_raft_batches_total counter\n\
             retcd_raft_batches_total {}\n\
             # TYPE retcd_raft_term gauge\n\
             retcd_raft_term {}\n\
             # TYPE retcd_raft_commit_index gauge\n\
             retcd_raft_commit_index {}\n\
             # TYPE retcd_raft_applied_index gauge\n\
             retcd_raft_applied_index {}\n\
             # TYPE retcd_raft_is_leader gauge\n\
             retcd_raft_is_leader {}\n\
             # TYPE retcd_mvcc_revision gauge\n\
             retcd_mvcc_revision {}\n\
             # TYPE retcd_mvcc_db_size_bytes gauge\n\
             retcd_mvcc_db_size_bytes {}\n\
             # TYPE retcd_mvcc_hot_ram_bytes gauge\n\
             retcd_mvcc_hot_ram_bytes {}\n\
             # TYPE retcd_mvcc_cold_disk_bytes gauge\n\
             retcd_mvcc_cold_disk_bytes {}\n\
             # TYPE retcd_mvcc_nospace_alarm gauge\n\
             retcd_mvcc_nospace_alarm {}\n\
             # TYPE retcd_snapshots_full_total counter\n\
             retcd_snapshots_full_total {}\n\
             # TYPE retcd_snapshots_delta_total counter\n\
             retcd_snapshots_delta_total {}\n\
             # TYPE retcd_wal_fsync_total counter\n\
             retcd_wal_fsync_total {}\n\
             # TYPE retcd_wal_bytes_written_total counter\n\
             retcd_wal_bytes_written_total {}\n\
             # TYPE retcd_wal_fsync_duration_seconds_sum counter\n\
             retcd_wal_fsync_duration_seconds_sum {:.6}\n\
             # TYPE retcd_watch_active_watchers gauge\n\
             retcd_watch_active_watchers {}\n\
             # TYPE retcd_watch_events_sent_total counter\n\
             retcd_watch_events_sent_total {}\n\
             # TYPE retcd_tls_reloads_total counter\n\
             retcd_tls_reloads_total {}\n",
            self.kv_range_total.load(Ordering::Relaxed),
            self.kv_put_total.load(Ordering::Relaxed),
            self.kv_delete_total.load(Ordering::Relaxed),
            self.kv_txn_total.load(Ordering::Relaxed),
            self.kv_compact_total.load(Ordering::Relaxed),
            self.lease_read_hits_total.load(Ordering::Relaxed),
            self.read_index_fallbacks_total.load(Ordering::Relaxed),
            self.curp_fast_path_total.load(Ordering::Relaxed),
            self.curp_slow_path_total.load(Ordering::Relaxed),
            self.raft_proposals_total.load(Ordering::Relaxed),
            self.raft_batches_total.load(Ordering::Relaxed),
            self.raft_term.load(Ordering::Relaxed),
            self.raft_commit_index.load(Ordering::Relaxed),
            self.raft_applied_index.load(Ordering::Relaxed),
            self.raft_is_leader.load(Ordering::Relaxed),
            self.mvcc_revision.load(Ordering::Relaxed),
            self.mvcc_db_size_bytes.load(Ordering::Relaxed),
            self.mvcc_hot_ram_bytes.load(Ordering::Relaxed),
            self.mvcc_cold_disk_bytes.load(Ordering::Relaxed),
            self.mvcc_nospace_alarm.load(Ordering::Relaxed),
            self.snapshots_full_total.load(Ordering::Relaxed),
            self.snapshots_delta_total.load(Ordering::Relaxed),
            w.fsync_count,
            w.bytes_written,
            (w.total_fsync_ns as f64) / 1e9,
            self.watch_active_watchers.load(Ordering::Relaxed),
            self.watch_events_sent_total.load(Ordering::Relaxed),
            self.tls_reloads_total.load(Ordering::Relaxed),
        )
    }
}

/// Lightweight HTTP/1.1 server exposing `/metrics` (Prometheus) and `/health`.
pub async fn serve_metrics_http(
    addr: SocketAddr,
    metrics: Arc<ServerMetrics>,
    wal_metrics: Arc<WalMetrics>,
    mut shutdown: watch::Receiver<bool>,
) {
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(%addr, error = %e, "failed to bind metrics HTTP listener");
            return;
        }
    };
    tracing::info!(%addr, "metrics HTTP server listening");

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((mut stream, _)) = accepted else {
                    continue;
                };
                let m = Arc::clone(&metrics);
                let wm = Arc::clone(&wal_metrics);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = match stream.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (status, content_type, body) = if req.starts_with("GET /health") {
                        ("200 OK", "application/json", "{\"health\":\"true\"}\n".to_string())
                    } else if req.starts_with("GET /metrics") {
                        ("200 OK", "text/plain; version=0.0.4", m.render_prometheus(&wm))
                    } else {
                        ("404 Not Found", "text/plain", "not found\n".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        }
    }
}
