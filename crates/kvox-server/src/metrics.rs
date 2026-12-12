use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use kvox_storage::{WalMetrics, WAL_FSYNC_BUCKET_BOUNDS_US};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Prometheus histogram upper bounds (in microseconds) for RPC request duration.
pub const REQ_LATENCY_BUCKET_BOUNDS_US: [u64; 11] = [
    100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 500_000,
];

/// Lock-free fixed-bucket Prometheus latency histogram (~10ns per observation),
/// cache-line aligned to eliminate false sharing across worker threads.
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct AtomicLatencyHistogram {
    buckets: [AtomicU64; 11],
    overflow: AtomicU64,
    sum_ns: AtomicU64,
    count: AtomicU64,
}

impl AtomicLatencyHistogram {
    #[inline]
    pub fn bucket_index(elapsed_ns: u64) -> usize {
        let us = elapsed_ns / 1_000;
        for (i, &bound) in REQ_LATENCY_BUCKET_BOUNDS_US.iter().enumerate() {
            if us <= bound {
                return i;
            }
        }
        REQ_LATENCY_BUCKET_BOUNDS_US.len()
    }

    #[inline]
    pub fn observe_ns(&self, elapsed_ns: u64) {
        self.sum_ns.fetch_add(elapsed_ns, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        let idx = Self::bucket_index(elapsed_ns);
        if idx < self.buckets.len() {
            self.buckets[idx].fetch_add(1, Ordering::Relaxed);
        } else {
            self.overflow.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Flushes a batch of locally accumulated latency observations with minimal atomic traffic.
    #[inline]
    pub fn observe_batch(&self, count: u64, sum_ns: u64, buckets: &[u64; 11], overflow: u64) {
        if count == 0 {
            return;
        }
        self.sum_ns.fetch_add(sum_ns, Ordering::Relaxed);
        self.count.fetch_add(count, Ordering::Relaxed);
        for (dst, &cnt) in self.buckets.iter().zip(buckets.iter()) {
            if cnt > 0 {
                dst.fetch_add(cnt, Ordering::Relaxed);
            }
        }
        if overflow > 0 {
            self.overflow.fetch_add(overflow, Ordering::Relaxed);
        }
    }

    fn render_prometheus(&self, metric_name: &str, op_label: &str, out: &mut String) {
        use std::fmt::Write;
        let mut cumulative = 0u64;
        for (i, &bound_us) in REQ_LATENCY_BUCKET_BOUNDS_US.iter().enumerate() {
            cumulative += self.buckets[i].load(Ordering::Relaxed);
            let le = (bound_us as f64) / 1_000_000.0;
            let _ = writeln!(
                out,
                "{metric_name}_bucket{{op=\"{op_label}\",le=\"{le}\"}} {cumulative}"
            );
        }
        let total = self.count.load(Ordering::Relaxed);
        let inf = cumulative.max(total);
        let _ = writeln!(
            out,
            "{metric_name}_bucket{{op=\"{op_label}\",le=\"+Inf\"}} {inf}"
        );
        let sum_secs = (self.sum_ns.load(Ordering::Relaxed) as f64) / 1e9;
        let _ = writeln!(out, "{metric_name}_sum{{op=\"{op_label}\"}} {sum_secs:.6}");
        let _ = writeln!(out, "{metric_name}_count{{op=\"{op_label}\"}} {total}");
    }

    fn render_prometheus_unlabeled(&self, metric_name: &str, out: &mut String) {
        use std::fmt::Write;
        let mut cumulative = 0u64;
        for (i, &bound_us) in REQ_LATENCY_BUCKET_BOUNDS_US.iter().enumerate() {
            cumulative += self.buckets[i].load(Ordering::Relaxed);
            let le = (bound_us as f64) / 1_000_000.0;
            let _ = writeln!(out, "{metric_name}_bucket{{le=\"{le}\"}} {cumulative}");
        }
        let total = self.count.load(Ordering::Relaxed);
        let inf = cumulative.max(total);
        let _ = writeln!(out, "{metric_name}_bucket{{le=\"+Inf\"}} {inf}");
        let sum_secs = (self.sum_ns.load(Ordering::Relaxed) as f64) / 1e9;
        let _ = writeln!(out, "{metric_name}_sum {sum_secs:.6}");
        let _ = writeln!(out, "{metric_name}_count {total}");
    }
}

#[derive(Debug, Default)]
pub struct ServerMetrics {
    pub kv_range_total: AtomicU64,
    pub kv_put_total: AtomicU64,
    pub kv_delete_total: AtomicU64,
    pub kv_txn_total: AtomicU64,
    pub kv_compact_total: AtomicU64,
    pub lease_read_hits_total: AtomicU64,
    pub read_index_fallbacks_total: AtomicU64,
    pub follower_read_index_total: AtomicU64,
    pub peer_forward_writes_total: AtomicU64,
    pub h2_active_connections: AtomicU64,
    pub h2_active_streams: AtomicU64,
    pub h2_rapid_reset_rejected_total: AtomicU64,
    pub curp_fast_path_total: AtomicU64,
    pub curp_slow_path_total: AtomicU64,
    pub raft_proposals_total: AtomicU64,
    pub raft_batches_total: AtomicU64,
    pub raft_term: AtomicU64,
    pub raft_commit_index: AtomicU64,
    pub raft_applied_index: AtomicU64,
    pub raft_is_leader: AtomicU64,
    pub raft_has_leader: AtomicU64,
    pub raft_leader_changes_total: AtomicU64,
    pub raft_proposals_pending: AtomicU64,
    pub raft_proposals_failed_total: AtomicU64,
    pub mvcc_revision: AtomicI64,
    pub mvcc_db_size_bytes: AtomicI64,
    pub mvcc_db_size_in_use_bytes: AtomicI64,
    pub mvcc_hot_ram_bytes: AtomicI64,
    pub mvcc_cold_disk_bytes: AtomicI64,
    pub mvcc_nospace_alarm: AtomicU64,
    pub snapshots_full_total: AtomicU64,
    pub snapshots_delta_total: AtomicU64,
    pub watch_active_watchers: AtomicU64,
    pub watch_unsynced_watchers: AtomicU64,
    pub watch_events_sent_total: AtomicU64,
    pub watch_slow_recoveries_total: AtomicU64,
    pub tls_reloads_total: AtomicU64,
    pub encryption_enabled: AtomicU64,
    pub encryption_key_rotations_total: AtomicU64,
    pub audit_events_total: AtomicU64,
    pub audit_events_dropped_total: AtomicU64,
    pub process_rss_bytes: AtomicU64,
    pub memory_budget_bytes: AtomicU64,
    pub disk_avail_bytes: AtomicU64,
    pub disk_min_free_bytes: AtomicU64,
    pub paged_index_blocks: AtomicU64,
    pub lease_read_degraded: AtomicU64,
    pub lease_read_degradations_total: AtomicU64,
    pub auto_compactions_total: AtomicU64,
    pub connections_rejected_total: AtomicU64,
    pub inflight_rejected_total: AtomicU64,
    pub is_ready: AtomicU64,
    pub range_latency: AtomicLatencyHistogram,
    pub put_latency: AtomicLatencyHistogram,
    pub txn_latency: AtomicLatencyHistogram,
    pub backend_commit_latency: AtomicLatencyHistogram,
    pub grpc_started_total: AtomicU64,
    pub grpc_handled_ok_total: AtomicU64,
    pub grpc_handled_err_total: AtomicU64,
    pub grpc_handling_latency: AtomicLatencyHistogram,
}

impl ServerMetrics {
    pub fn render_prometheus(&self, wal: &WalMetrics) -> String {
        use std::fmt::Write;
        let w = wal.snapshot();
        let mut out = format!(
            "# HELP kvox_kv_range_total Total KV Range requests\n\
             # TYPE kvox_kv_range_total counter\n\
             kvox_kv_range_total {}\n\
             # TYPE kvox_kv_put_total counter\n\
             kvox_kv_put_total {}\n\
             # TYPE kvox_kv_delete_total counter\n\
             kvox_kv_delete_total {}\n\
             # TYPE kvox_kv_txn_total counter\n\
             kvox_kv_txn_total {}\n\
             # TYPE kvox_kv_compact_total counter\n\
             kvox_kv_compact_total {}\n\
             # TYPE kvox_lease_read_hits_total counter\n\
             kvox_lease_read_hits_total {}\n\
             # TYPE kvox_read_index_fallbacks_total counter\n\
             kvox_read_index_fallbacks_total {}\n\
             # HELP kvox_follower_read_index_total Total linearizable reads served locally by Voting Followers via Raft §6.4 ReadIndex\n\
             # TYPE kvox_follower_read_index_total counter\n\
             kvox_follower_read_index_total {}\n\
             # HELP kvox_peer_forward_writes_total Total Follower-to-Leader writes forwarded over zero-copy KVPX binary peer transport\n\
             # TYPE kvox_peer_forward_writes_total counter\n\
             kvox_peer_forward_writes_total {}\n\
             # HELP kvox_h2_active_connections Current active HTTP/2 client connections handled by h2core\n\
             # TYPE kvox_h2_active_connections gauge\n\
             kvox_h2_active_connections {}\n\
             # HELP kvox_h2_active_streams Current active non-inline HTTP/2 streams on h2core\n\
             # TYPE kvox_h2_active_streams gauge\n\
             kvox_h2_active_streams {}\n\
             # HELP kvox_h2_rapid_reset_rejected_total Connections rejected by CVE-2023-44487 Rapid Reset protection\n\
             # TYPE kvox_h2_rapid_reset_rejected_total counter\n\
             kvox_h2_rapid_reset_rejected_total {}\n\
             # TYPE kvox_curp_fast_path_total counter\n\
             kvox_curp_fast_path_total {}\n\
             # TYPE kvox_curp_slow_path_total counter\n\
             kvox_curp_slow_path_total {}\n\
             # TYPE kvox_raft_proposals_total counter\n\
             kvox_raft_proposals_total {}\n\
             # TYPE kvox_raft_batches_total counter\n\
             kvox_raft_batches_total {}\n\
             # TYPE kvox_raft_term gauge\n\
             kvox_raft_term {}\n\
             # TYPE kvox_raft_commit_index gauge\n\
             kvox_raft_commit_index {}\n\
             # TYPE kvox_raft_applied_index gauge\n\
             kvox_raft_applied_index {}\n\
             # TYPE kvox_raft_is_leader gauge\n\
             kvox_raft_is_leader {}\n\
             # TYPE kvox_mvcc_revision gauge\n\
             kvox_mvcc_revision {}\n\
             # TYPE kvox_mvcc_db_size_bytes gauge\n\
             kvox_mvcc_db_size_bytes {}\n\
             # TYPE kvox_mvcc_hot_ram_bytes gauge\n\
             kvox_mvcc_hot_ram_bytes {}\n\
             # TYPE kvox_mvcc_cold_disk_bytes gauge\n\
             kvox_mvcc_cold_disk_bytes {}\n\
             # TYPE kvox_mvcc_nospace_alarm gauge\n\
             kvox_mvcc_nospace_alarm {}\n\
             # TYPE kvox_snapshots_full_total counter\n\
             kvox_snapshots_full_total {}\n\
             # TYPE kvox_snapshots_delta_total counter\n\
             kvox_snapshots_delta_total {}\n\
             # TYPE kvox_wal_fsync_total counter\n\
             kvox_wal_fsync_total {}\n\
             # TYPE kvox_wal_bytes_written_total counter\n\
             kvox_wal_bytes_written_total {}\n\
             # TYPE kvox_watch_active_watchers gauge\n\
             kvox_watch_active_watchers {}\n\
             # HELP kvox_watch_unsynced_watchers Watchers currently catching up from MVCC/ColdLog after backpressure or historical start_revision\n\
             # TYPE kvox_watch_unsynced_watchers gauge\n\
             kvox_watch_unsynced_watchers {}\n\
             # TYPE kvox_watch_events_sent_total counter\n\
             kvox_watch_events_sent_total {}\n\
             # HELP kvox_watch_slow_recoveries_total Total slow watchers recovered from unsynced back to synced without event loss\n\
             # TYPE kvox_watch_slow_recoveries_total counter\n\
             kvox_watch_slow_recoveries_total {}\n\
             # TYPE kvox_tls_reloads_total counter\n\
             kvox_tls_reloads_total {}\n\
             # TYPE kvox_process_rss_bytes gauge\n\
             kvox_process_rss_bytes {}\n\
             # TYPE kvox_memory_budget_bytes gauge\n\
             kvox_memory_budget_bytes {}\n\
             # TYPE kvox_disk_avail_bytes gauge\n\
             kvox_disk_avail_bytes {}\n\
             # TYPE kvox_disk_min_free_bytes gauge\n\
             kvox_disk_min_free_bytes {}\n\
             # TYPE kvox_paged_index_blocks gauge\n\
             kvox_paged_index_blocks {}\n\
             # TYPE kvox_lease_read_degraded gauge\n\
             kvox_lease_read_degraded {}\n\
             # TYPE kvox_lease_read_degradations_total counter\n\
             kvox_lease_read_degradations_total {}\n\
             # TYPE kvox_auto_compactions_total counter\n\
             kvox_auto_compactions_total {}\n\
             # TYPE kvox_connections_rejected_total counter\n\
             kvox_connections_rejected_total {}\n\
             # TYPE kvox_inflight_rejected_total counter\n\
             kvox_inflight_rejected_total {}\n\
             # TYPE kvox_encryption_enabled gauge\n\
             kvox_encryption_enabled {}\n\
             # TYPE kvox_encryption_key_rotations_total counter\n\
             kvox_encryption_key_rotations_total {}\n\
             # TYPE kvox_audit_events_total counter\n\
             kvox_audit_events_total {}\n\
             # TYPE kvox_audit_events_dropped_total counter\n\
             kvox_audit_events_dropped_total {}\n",
            self.kv_range_total.load(Ordering::Relaxed),
            self.kv_put_total.load(Ordering::Relaxed),
            self.kv_delete_total.load(Ordering::Relaxed),
            self.kv_txn_total.load(Ordering::Relaxed),
            self.kv_compact_total.load(Ordering::Relaxed),
            self.lease_read_hits_total.load(Ordering::Relaxed),
            self.read_index_fallbacks_total.load(Ordering::Relaxed),
            self.follower_read_index_total.load(Ordering::Relaxed),
            self.peer_forward_writes_total.load(Ordering::Relaxed),
            self.h2_active_connections.load(Ordering::Relaxed),
            self.h2_active_streams.load(Ordering::Relaxed),
            self.h2_rapid_reset_rejected_total.load(Ordering::Relaxed),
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
            self.watch_active_watchers.load(Ordering::Relaxed),
            self.watch_unsynced_watchers.load(Ordering::Relaxed),
            self.watch_events_sent_total.load(Ordering::Relaxed),
            self.watch_slow_recoveries_total.load(Ordering::Relaxed),
            self.tls_reloads_total.load(Ordering::Relaxed),
            self.process_rss_bytes.load(Ordering::Relaxed),
            self.memory_budget_bytes.load(Ordering::Relaxed),
            self.disk_avail_bytes.load(Ordering::Relaxed),
            self.disk_min_free_bytes.load(Ordering::Relaxed),
            self.paged_index_blocks.load(Ordering::Relaxed),
            self.lease_read_degraded.load(Ordering::Relaxed),
            self.lease_read_degradations_total.load(Ordering::Relaxed),
            self.auto_compactions_total.load(Ordering::Relaxed),
            self.connections_rejected_total.load(Ordering::Relaxed),
            self.inflight_rejected_total.load(Ordering::Relaxed),
            self.encryption_enabled.load(Ordering::Relaxed),
            self.encryption_key_rotations_total.load(Ordering::Relaxed),
            self.audit_events_total.load(Ordering::Relaxed),
            self.audit_events_dropped_total.load(Ordering::Relaxed),
        );

        // WAL fsync duration Prometheus histogram
        out.push_str("# TYPE kvox_wal_fsync_duration_seconds histogram\n");
        let mut wal_cum = 0u64;
        for (i, &bound_us) in WAL_FSYNC_BUCKET_BOUNDS_US.iter().enumerate() {
            wal_cum += w.fsync_buckets[i];
            let le = (bound_us as f64) / 1_000_000.0;
            let _ = writeln!(
                out,
                "kvox_wal_fsync_duration_seconds_bucket{{le=\"{le}\"}} {wal_cum}"
            );
        }
        let wal_inf = wal_cum.max(w.fsync_count);
        let _ = writeln!(
            out,
            "kvox_wal_fsync_duration_seconds_bucket{{le=\"+Inf\"}} {wal_inf}"
        );
        let _ = writeln!(
            out,
            "kvox_wal_fsync_duration_seconds_sum {:.6}",
            (w.total_fsync_ns as f64) / 1e9
        );
        let _ = writeln!(
            out,
            "kvox_wal_fsync_duration_seconds_count {}",
            w.fsync_count
        );

        // Request latency Prometheus histograms
        out.push_str("# TYPE kvox_request_duration_seconds histogram\n");
        self.range_latency
            .render_prometheus("kvox_request_duration_seconds", "range", &mut out);
        self.put_latency
            .render_prometheus("kvox_request_duration_seconds", "put", &mut out);
        self.txn_latency
            .render_prometheus("kvox_request_duration_seconds", "txn", &mut out);

        // Standard etcd v3 & gRPC Prometheus metrics (compatible with kube-prometheus-stack / etcd-mixin)
        let _ = write!(
            out,
            "# HELP etcd_server_has_leader Whether or not a leader exists. 1 is existence, 0 is not.\n\
             # TYPE etcd_server_has_leader gauge\n\
             etcd_server_has_leader {}\n\
             # HELP etcd_server_is_leader Whether or not this member is a leader. 1 if is, 0 otherwise.\n\
             # TYPE etcd_server_is_leader gauge\n\
             etcd_server_is_leader {}\n\
             # HELP etcd_server_leader_changes_seen_total The number of leader changes seen.\n\
             # TYPE etcd_server_leader_changes_seen_total counter\n\
             etcd_server_leader_changes_seen_total {}\n\
             # HELP etcd_server_proposals_committed_total The total number of consensus proposals committed.\n\
             # TYPE etcd_server_proposals_committed_total gauge\n\
             etcd_server_proposals_committed_total {}\n\
             # HELP etcd_server_proposals_applied_total The total number of consensus proposals applied.\n\
             # TYPE etcd_server_proposals_applied_total gauge\n\
             etcd_server_proposals_applied_total {}\n\
             # HELP etcd_server_proposals_pending The current number of pending proposals to commit.\n\
             # TYPE etcd_server_proposals_pending gauge\n\
             etcd_server_proposals_pending {}\n\
             # HELP etcd_server_proposals_failed_total The total number of failed proposals seen.\n\
             # TYPE etcd_server_proposals_failed_total counter\n\
             etcd_server_proposals_failed_total {}\n\
             # HELP etcd_mvcc_db_total_size_in_bytes Total size of the underlying database physically allocated in bytes.\n\
             # TYPE etcd_mvcc_db_total_size_in_bytes gauge\n\
             etcd_mvcc_db_total_size_in_bytes {}\n\
             # HELP etcd_mvcc_db_total_size_in_use_in_bytes Total size of the underlying database logically in use in bytes.\n\
             # TYPE etcd_mvcc_db_total_size_in_use_in_bytes gauge\n\
             etcd_mvcc_db_total_size_in_use_in_bytes {}\n\
             # TYPE etcd_mvcc_put_total counter\n\
             etcd_mvcc_put_total {}\n\
             # TYPE etcd_mvcc_range_total counter\n\
             etcd_mvcc_range_total {}\n\
             # TYPE etcd_mvcc_delete_total counter\n\
             etcd_mvcc_delete_total {}\n\
             # TYPE etcd_mvcc_txn_total counter\n\
             etcd_mvcc_txn_total {}\n\
             # TYPE etcd_debugging_mvcc_watcher_total gauge\n\
             etcd_debugging_mvcc_watcher_total {}\n\
             # TYPE grpc_server_started_total counter\n\
             grpc_server_started_total{{grpc_type=\"unary\"}} {}\n\
             # TYPE grpc_server_handled_total counter\n\
             grpc_server_handled_total{{grpc_type=\"unary\",grpc_code=\"OK\"}} {}\n\
             grpc_server_handled_total{{grpc_type=\"unary\",grpc_code=\"Error\"}} {}\n",
            self.raft_has_leader.load(Ordering::Relaxed),
            self.raft_is_leader.load(Ordering::Relaxed),
            self.raft_leader_changes_total.load(Ordering::Relaxed),
            self.raft_commit_index.load(Ordering::Relaxed),
            self.raft_applied_index.load(Ordering::Relaxed),
            self.raft_proposals_pending.load(Ordering::Relaxed),
            self.raft_proposals_failed_total.load(Ordering::Relaxed),
            self.mvcc_db_size_bytes.load(Ordering::Relaxed),
            self.mvcc_db_size_in_use_bytes.load(Ordering::Relaxed),
            self.kv_put_total.load(Ordering::Relaxed),
            self.kv_range_total.load(Ordering::Relaxed),
            self.kv_delete_total.load(Ordering::Relaxed),
            self.kv_txn_total.load(Ordering::Relaxed),
            self.watch_active_watchers.load(Ordering::Relaxed),
            self.grpc_started_total.load(Ordering::Relaxed),
            self.grpc_handled_ok_total.load(Ordering::Relaxed),
            self.grpc_handled_err_total.load(Ordering::Relaxed),
        );

        // Standard etcd WAL fsync histogram (`etcd_disk_wal_fsync_duration_seconds`)
        out.push_str("# TYPE etcd_disk_wal_fsync_duration_seconds histogram\n");
        let mut etcd_wal_cum = 0u64;
        for (i, &bound_us) in WAL_FSYNC_BUCKET_BOUNDS_US.iter().enumerate() {
            etcd_wal_cum += w.fsync_buckets[i];
            let le = (bound_us as f64) / 1_000_000.0;
            let _ = writeln!(
                out,
                "etcd_disk_wal_fsync_duration_seconds_bucket{{le=\"{le}\"}} {etcd_wal_cum}"
            );
        }
        let _ = writeln!(
            out,
            "etcd_disk_wal_fsync_duration_seconds_bucket{{le=\"+Inf\"}} {}",
            etcd_wal_cum.max(w.fsync_count)
        );
        let _ = writeln!(
            out,
            "etcd_disk_wal_fsync_duration_seconds_sum {:.6}",
            (w.total_fsync_ns as f64) / 1e9
        );
        let _ = writeln!(
            out,
            "etcd_disk_wal_fsync_duration_seconds_count {}",
            w.fsync_count
        );

        // Standard etcd backend commit & gRPC handling histograms
        out.push_str("# TYPE etcd_disk_backend_commit_duration_seconds histogram\n");
        self.backend_commit_latency
            .render_prometheus_unlabeled("etcd_disk_backend_commit_duration_seconds", &mut out);
        out.push_str("# TYPE grpc_server_handling_seconds histogram\n");
        self.grpc_handling_latency
            .render_prometheus_unlabeled("grpc_server_handling_seconds", &mut out);

        out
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
                    let ready = m.is_ready.load(Ordering::Acquire) != 0;
                    let (status, content_type, body) = if req.starts_with("GET /health") {
                        if ready {
                            ("200 OK", "application/json", "{\"health\":\"true\"}\n".to_string())
                        } else {
                            (
                                "503 Service Unavailable",
                                "application/json",
                                "{\"health\":\"false\"}\n".to_string(),
                            )
                        }
                    } else if req.starts_with("GET /livez") {
                        ("200 OK", "text/plain", "ok\n".to_string())
                    } else if req.starts_with("GET /readyz") {
                        if ready {
                            ("200 OK", "text/plain", "ok\n".to_string())
                        } else {
                            (
                                "503 Service Unavailable",
                                "text/plain",
                                "not ready\n".to_string(),
                            )
                        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_p1_prometheus_exports_standard_etcd_and_grpc_metrics() {
        let m = ServerMetrics::default();
        let wm = WalMetrics::default();
        m.raft_has_leader.store(1, Ordering::Relaxed);
        m.raft_is_leader.store(1, Ordering::Relaxed);
        m.raft_leader_changes_total.store(2, Ordering::Relaxed);
        m.raft_commit_index.store(100, Ordering::Relaxed);
        m.raft_applied_index.store(100, Ordering::Relaxed);
        m.mvcc_db_size_bytes.store(65536, Ordering::Relaxed);
        m.mvcc_db_size_in_use_bytes.store(32768, Ordering::Relaxed);
        m.grpc_started_total.store(10, Ordering::Relaxed);
        m.grpc_handled_ok_total.store(9, Ordering::Relaxed);
        m.grpc_handled_err_total.store(1, Ordering::Relaxed);
        m.follower_read_index_total.store(42, Ordering::Relaxed);
        m.peer_forward_writes_total.store(17, Ordering::Relaxed);
        m.h2_active_connections.store(8, Ordering::Relaxed);
        m.h2_active_streams.store(64, Ordering::Relaxed);
        m.h2_rapid_reset_rejected_total.store(3, Ordering::Relaxed);
        m.backend_commit_latency.observe_ns(500_000);
        m.grpc_handling_latency.observe_ns(750_000);

        let text = m.render_prometheus(&wm);
        for required in [
            "etcd_server_has_leader 1",
            "etcd_server_is_leader 1",
            "etcd_server_leader_changes_seen_total 2",
            "etcd_server_proposals_committed_total 100",
            "etcd_server_proposals_applied_total 100",
            "etcd_server_proposals_pending 0",
            "etcd_server_proposals_failed_total 0",
            "etcd_disk_wal_fsync_duration_seconds_count",
            "etcd_disk_backend_commit_duration_seconds_count 1",
            "etcd_mvcc_db_total_size_in_bytes 65536",
            "etcd_mvcc_db_total_size_in_use_in_bytes 32768",
            "etcd_mvcc_put_total",
            "etcd_mvcc_range_total",
            "etcd_debugging_mvcc_watcher_total",
            "grpc_server_started_total{grpc_type=\"unary\"} 10",
            "grpc_server_handled_total{grpc_type=\"unary\",grpc_code=\"OK\"} 9",
            "grpc_server_handling_seconds_count 1",
            "kvox_follower_read_index_total 42",
            "kvox_peer_forward_writes_total 17",
            "kvox_h2_active_connections 8",
            "kvox_h2_active_streams 64",
            "kvox_h2_rapid_reset_rejected_total 3",
        ] {
            assert!(
                text.contains(required),
                "missing standard Prometheus metric '{required}' in /metrics output"
            );
        }
    }
}
