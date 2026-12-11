mod fast_h2;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use clap::{Parser, Subcommand};
use fast_h2::{run_pipelined_h2_conn, run_pipelined_h2_conn_exact, PreEncodedHeaders};
use hdrhistogram::Histogram;
use kvox_client::KvoxClient;
use kvox_proto::etcdserverpb;
use kvox_proto::etcdserverpb::cluster_client::ClusterClient;
use kvox_proto::etcdserverpb::kv_client::KvClient;
use kvox_proto::etcdserverpb::maintenance_client::MaintenanceClient;
use kvox_proto::etcdserverpb::watch_client::WatchClient;
use kvox_sim::linearizability::{check_linearizable, HistoryEvent, OpKind, OpResult};
use prost::Message;
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use rustls::RootCertStore;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::Serialize;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

#[derive(Debug, Parser)]
#[command(
    name = "kvox-bench",
    about = "Unified etcd v3 / kvox CURP benchmark harness"
)]
struct Cli {
    /// Comma-separated gRPC endpoints (e.g. 127.0.0.1:2379,127.0.0.1:22379,127.0.0.1:32379)
    #[arg(long, default_value = "127.0.0.1:2379")]
    endpoints: String,

    /// Number of HTTP/2 TCP connections in pool.
    #[arg(long, default_value_t = 16)]
    conns: usize,

    /// Total concurrent async client workers (streams in flight).
    #[arg(long, default_value_t = 128)]
    clients: usize,

    /// Warm-up duration in seconds (excluded from reported metrics).
    #[arg(long, default_value_t = 2)]
    warmup_secs: u64,

    /// Steady-state measurement duration in seconds.
    #[arg(long, default_value_t = 5)]
    duration_secs: u64,

    /// Output JSON summary line in addition to human summary.
    #[arg(long, default_value_t = false)]
    json: bool,

    /// Optional PEM CA certificate file for TLS / mTLS connections.
    #[arg(long)]
    cacert: Option<PathBuf>,

    /// Optional PEM client certificate file for mTLS connections.
    #[arg(long)]
    cert: Option<PathBuf>,

    /// Optional PEM client private key file for mTLS connections.
    #[arg(long)]
    key: Option<PathBuf>,

    #[command(subcommand)]
    cmd: BenchCmd,
}

#[derive(Debug, Subcommand)]
enum BenchCmd {
    /// Linearizable (or serializable) Range read benchmark.
    Range {
        #[arg(long, default_value_t = 1000)]
        key_space: u64,
        #[arg(long, default_value_t = 64)]
        val_size: usize,
        #[arg(long, default_value_t = false)]
        serializable: bool,
    },
    /// High-concurrency Put write benchmark.
    Put {
        #[arg(long, default_value_t = 1000)]
        key_space: u64,
        #[arg(long, default_value_t = 64)]
        val_size: usize,
    },
    /// Mixed 80% Linearizable Range / 20% Put benchmark.
    Mixed {
        #[arg(long, default_value_t = 1000)]
        key_space: u64,
        #[arg(long, default_value_t = 64)]
        val_size: usize,
        #[arg(long, default_value_t = 20)]
        write_pct: u32,
    },
    /// Concurrent Txn Compare-And-Swap benchmark.
    TxnCas {
        #[arg(long, default_value_t = 128)]
        key_space: u64,
        #[arg(long, default_value_t = 64)]
        val_size: usize,
    },
    /// High-fanout Watch delivery latency & throughput benchmark.
    WatchFanout {
        #[arg(long, default_value_t = 200)]
        watchers: usize,
        #[arg(long, default_value_t = 200)]
        puts: usize,
    },
    /// Large-scale K8s-style prefix Watch scalability benchmark (e.g. 5,000 prefix watchers).
    PrefixWatch {
        /// Number of distinct prefix watchers to register (e.g. 5000).
        #[arg(long, default_value_t = 5000)]
        watchers: usize,
        /// Number of multiplexed gRPC Watch streams carrying the watchers.
        #[arg(long, default_value_t = 20)]
        streams: usize,
        /// Total Puts written across watched prefixes during steady-state measurement.
        #[arg(long, default_value_t = 10000)]
        puts: usize,
        /// Number of concurrent writer tasks.
        #[arg(long, default_value_t = 64)]
        writers: usize,
    },
    /// Live end-to-end slow Watch backpressure (zero-drop replay) & Compact cancellation verifier.
    WatchBackpressure {
        /// Number of Puts written while Watch client consumption is intentionally blocked.
        #[arg(long, default_value_t = 2200)]
        puts: usize,
        /// Key prefix watched by the slow consumer.
        #[arg(long, default_value = "slowbp/")]
        prefix: String,
    },
    /// WAN (30-50ms RTT) non-conflicting write benchmark: 2-RTT Raft vs 1-RTT CURP.
    WanWrite {
        /// One-way WAN latency in ms between regions (e.g. 20ms one-way = 40ms RTT).
        #[arg(long, default_value_t = 20)]
        one_way_ms: u64,
        /// Mode: `curp` (1-RTT fast path) or `raft` (standard etcd v3 Put from remote region).
        #[arg(long, default_value = "curp")]
        mode: String,
        /// Number of sequential/low-concurrency operations per worker.
        #[arg(long, default_value_t = 40)]
        ops_per_client: usize,
    },
    /// Verify >4 MiB large-object Put / Linearizable Get / Delete round-trip across cluster nodes.
    LargeKv {
        /// Value size in bytes (default 5 MiB).
        #[arg(long, default_value_t = 5 * 1024 * 1024)]
        size_bytes: usize,
        /// Key to write, verify, and delete.
        #[arg(long, default_value = "large/obj/5m")]
        key: String,
    },
    /// Concurrent multi-client linearizability workload & Wing-Gong verifier for live chaos tests.
    ChaosVerify {
        /// Number of concurrent async worker tasks.
        #[arg(long, default_value_t = 8)]
        workers: usize,
        /// Number of distinct keys under `--key-prefix`.
        #[arg(long, default_value_t = 8)]
        keys: usize,
        /// Unique key prefix (all keys under this prefix must initially be absent).
        #[arg(long, default_value = "chaos/")]
        key_prefix: String,
        /// Per-worker sleep interval between ops in milliseconds.
        #[arg(long, default_value_t = 12)]
        op_interval_ms: u64,
        /// Optional sentinel file path; stops cleanly as soon as this file exists.
        #[arg(long)]
        stop_file: Option<PathBuf>,
        /// Maximum run duration in seconds (safety cap).
        #[arg(long, default_value_t = 60)]
        max_duration_secs: u64,
        /// Allow transient RPC errors (recorded as Indeterminate for leader-kill chaos);
        /// when false, ANY RPC error fails the run (strict 0-error verification).
        #[arg(long, default_value_t = false)]
        allow_transient_errors: bool,
        /// Periodically refresh voter endpoints via Cluster.MemberList.
        #[arg(long, default_value_t = false)]
        discover_members: bool,
        /// Optional endpoint (`host:port`) to exclude from dynamic discovery (e.g. node being destroyed).
        #[arg(long)]
        exclude_endpoint: Option<String>,
        /// Standard multi-endpoint client failover on graceful HTTP/2 `GOAWAY` / `REFUSED_STREAM` /
        /// closed-socket transport errors during node-by-node `SIGTERM` rolling hot upgrades
        /// (reads retry cleanly; writes ONLY reroute on pre-send connection/REFUSED_STREAM errors,
        /// NEVER retrying mid-flight/server errors).
        #[arg(long, default_value_t = false)]
        rolling_failover: bool,
    },
    /// Constrained-memory OOM immunity destructive stress test: massive live keys (PagedIndex),
    /// hundreds of 1 MiB values + concurrent streaming Maintenance.Snapshot + oversized payload
    /// + unbounded Range fuse + large-packet storm + Delete/Compact/Defragment recovery.
    OomStress {
        /// Number of distinct live keys to insert to force PagedIndex spilling under tight RAM budget.
        #[arg(long, default_value_t = 12000)]
        live_keys: usize,
        /// Value size (bytes) for live keys.
        #[arg(long, default_value_t = 1536)]
        live_val_bytes: usize,
        /// Number of 1 MiB large values to write concurrently with streaming snapshots.
        #[arg(long, default_value_t = 180)]
        large_puts: usize,
        /// Large value size in bytes (default 1 MiB).
        #[arg(long, default_value_t = 1024 * 1024)]
        large_val_bytes: usize,
        /// Number of concurrent large requests in the in-flight memory storm.
        #[arg(long, default_value_t = 40)]
        storm_conns: usize,
        /// Request payload size in bytes for the in-flight storm (default 3 MiB).
        #[arg(long, default_value_t = 3 * 1024 * 1024)]
        storm_bytes: usize,
        /// Oversized single Put payload size in bytes (> default 10 MiB --max-request-bytes).
        #[arg(long, default_value_t = 11 * 1024 * 1024)]
        oversize_bytes: usize,
        /// Optional server PID to continuously sample real OS RSS (KiB -> MiB ceiling assertion).
        #[arg(long)]
        server_pid: Option<u32>,
        /// Maximum allowed peak server RSS in MiB when `--server-pid` is provided.
        #[arg(long, default_value_t = 220)]
        max_rss_mib: u64,
    },
}

#[derive(Debug, Serialize)]
struct BenchSummary {
    workload: String,
    ops: u64,
    errors: u64,
    duration_secs: f64,
    qps: f64,
    avg_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    p999_ms: f64,
    fast_path_pct: Option<f64>,
}

fn parse_endpoints(s: &str) -> Vec<String> {
    s.split(',')
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty())
        .collect()
}

#[derive(Clone, Default)]
struct BenchTls {
    cacert: Option<PathBuf>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
}

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

impl BenchTls {
    fn is_enabled(&self) -> bool {
        self.cacert.is_some()
    }

    fn build_h2_connector(&self) -> anyhow::Result<Option<Arc<TlsConnector>>> {
        let Some(ref ca_path) = self.cacert else {
            return Ok(None);
        };
        let _ = ring_provider().install_default();
        let provider = Arc::new(ring_provider());
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(ca_path)? {
            roots.add(cert?)?;
        }
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots);
        let mut cfg = match (&self.cert, &self.key) {
            (Some(cp), Some(kp)) => {
                let mut certs = Vec::new();
                for c in CertificateDer::pem_file_iter(cp)? {
                    certs.push(c?);
                }
                let key = PrivateKeyDer::from_pem_file(kp)?;
                builder.with_client_auth_cert(certs, key)?
            }
            _ => builder.with_no_client_auth(),
        };
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Ok(Some(Arc::new(TlsConnector::from(Arc::new(cfg)))))
    }

    fn build_tonic_tls(&self, domain: &str) -> anyhow::Result<Option<ClientTlsConfig>> {
        let Some(ref ca_path) = self.cacert else {
            return Ok(None);
        };
        let _ = ring_provider().install_default();
        let ca_pem = std::fs::read(ca_path)?;
        let mut tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(ca_pem))
            .domain_name(domain.to_string());
        if let (Some(cp), Some(kp)) = (&self.cert, &self.key) {
            let cert_pem = std::fs::read(cp)?;
            let key_pem = std::fs::read(kp)?;
            tls = tls.identity(Identity::from_pem(cert_pem, key_pem));
        }
        Ok(Some(tls))
    }
}

async fn connect_pool(
    endpoints: &[String],
    conns: usize,
    tls: &BenchTls,
) -> anyhow::Result<Vec<Channel>> {
    let mut pool = Vec::with_capacity(conns);
    let scheme = if tls.is_enabled() { "https" } else { "http" };
    for i in 0..conns {
        let ep = &endpoints[i % endpoints.len()];
        let hp = ep
            .strip_prefix("http://")
            .or_else(|| ep.strip_prefix("https://"))
            .unwrap_or(ep);
        let uri = format!("{scheme}://{hp}");
        let domain = hp.split(':').next().unwrap_or("127.0.0.1");
        let mut builder = Endpoint::from_shared(uri)?
            .tcp_nodelay(true)
            .initial_connection_window_size(16 * 1024 * 1024)
            .initial_stream_window_size(4 * 1024 * 1024);
        if let Some(tcfg) = tls.build_tonic_tls(domain)? {
            builder = builder.tls_config(tcfg)?;
        }
        let ch = builder.connect().await?;
        pool.push(ch);
    }
    Ok(pool)
}

async fn seed_keys(ch: Channel, key_space: u64, val_size: usize) -> anyhow::Result<()> {
    let val = Bytes::from(vec![b'x'; val_size]);
    let mut futs = Vec::new();
    let batch_size = 64usize;
    for k in 0..key_space {
        let mut kv = KvClient::new(ch.clone());
        let key = Bytes::from(format!("bench/key/{k:08}"));
        let v = val.clone();
        futs.push(tokio::spawn(async move {
            kv.put(etcdserverpb::PutRequest {
                key,
                value: v,
                ..Default::default()
            })
            .await
        }));
        if futs.len() >= batch_size {
            for f in futs.drain(..) {
                f.await??;
            }
        }
    }
    for f in futs {
        f.await??;
    }
    Ok(())
}

fn build_summary(
    workload: &str,
    hist: &Histogram<u64>,
    errors: u64,
    elapsed: Duration,
    fast_path_pct: Option<f64>,
) -> BenchSummary {
    let ops = hist.len();
    let secs = elapsed.as_secs_f64().max(1e-9);
    BenchSummary {
        workload: workload.to_string(),
        ops,
        errors,
        duration_secs: secs,
        qps: (ops as f64) / secs,
        avg_ms: hist.mean() / 1000.0,
        p50_ms: hist.value_at_quantile(0.50) as f64 / 1000.0,
        p95_ms: hist.value_at_quantile(0.95) as f64 / 1000.0,
        p99_ms: hist.value_at_quantile(0.99) as f64 / 1000.0,
        p999_ms: hist.value_at_quantile(0.999) as f64 / 1000.0,
        fast_path_pct,
    }
}

fn print_summary(s: &BenchSummary, as_json: bool) {
    if as_json {
        if let Ok(line) = serde_json::to_string(s) {
            println!("{line}");
        }
        return;
    }
    println!(
        "[{}] ops={} err={} dur={:.2}s QPS={:.1} avg={:.3}ms p50={:.3}ms p95={:.3}ms p99={:.3}ms p999={:.3}ms{}",
        s.workload,
        s.ops,
        s.errors,
        s.duration_secs,
        s.qps,
        s.avg_ms,
        s.p50_ms,
        s.p95_ms,
        s.p99_ms,
        s.p999_ms,
        s.fast_path_pct
            .map(|p| format!(" fast_path={p:.1}%"))
            .unwrap_or_default()
    );
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let endpoints = parse_endpoints(&cli.endpoints);
    let tls = BenchTls {
        cacert: cli.cacert.clone(),
        cert: cli.cert.clone(),
        key: cli.key.clone(),
    };
    let h2_tls = tls.build_h2_connector()?;
    let is_https = h2_tls.is_some();

    match cli.cmd {
        BenchCmd::Range {
            key_space,
            val_size,
            serializable,
        } => {
            let pool = connect_pool(&endpoints, 1, &tls).await?;
            seed_keys(pool[0].clone(), key_space, val_size).await?;

            let recording = Arc::new(AtomicBool::new(false));
            let stop = Arc::new(AtomicBool::new(false));
            let payloads: Arc<Vec<Bytes>> = Arc::new(
                (0..key_space.max(1))
                    .map(|k| {
                        let req = etcdserverpb::RangeRequest {
                            key: Bytes::from(format!("bench/key/{k:08}")),
                            serializable,
                            ..Default::default()
                        };
                        Bytes::from(req.encode_to_vec())
                    })
                    .collect(),
            );

            let inflight_per_conn = (cli.clients / cli.conns.max(1)).max(1);
            let mut handles = Vec::with_capacity(cli.conns);
            for c in 0..cli.conns {
                let ep = endpoints[c % endpoints.len()].clone();
                let auth = ep
                    .strip_prefix("http://")
                    .or_else(|| ep.strip_prefix("https://"))
                    .unwrap_or(&ep)
                    .to_string();
                let hdrs = Arc::new(vec![PreEncodedHeaders::new_with_scheme(
                    &auth,
                    "/etcdserverpb.KV/Range",
                    is_https,
                )]);
                let rec = Arc::clone(&recording);
                let stp = Arc::clone(&stop);
                let ps = Arc::clone(&payloads);
                let conn_tls = h2_tls.clone();
                handles.push(tokio::spawn(async move {
                    let mut idx = (c * 17) % ps.len();
                    run_pipelined_h2_conn(
                        ep,
                        hdrs,
                        inflight_per_conn,
                        conn_tls,
                        rec,
                        stp,
                        move || {
                            let p = ps[idx].clone();
                            idx = (idx + 1) % ps.len();
                            (0, p)
                        },
                    )
                    .await
                }));
            }

            tokio::time::sleep(Duration::from_secs(cli.warmup_secs)).await;
            recording.store(true, Ordering::Release);
            let t_start = Instant::now();
            tokio::time::sleep(Duration::from_secs(cli.duration_secs)).await;
            let elapsed = t_start.elapsed();
            stop.store(true, Ordering::Release);

            let mut total = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)?;
            let mut err_total = 0u64;
            for h in handles {
                let (h1, e1) = h.await??;
                total.add(&h1)?;
                err_total += e1;
            }
            let name = if serializable {
                "range-serializable"
            } else {
                "range-linearizable"
            };
            let s = build_summary(name, &total, err_total, elapsed, None);
            print_summary(&s, cli.json);
        }

        BenchCmd::Put {
            key_space,
            val_size,
        } => {
            let recording = Arc::new(AtomicBool::new(false));
            let stop = Arc::new(AtomicBool::new(false));
            let val = Bytes::from(vec![b'v'; val_size]);
            let payloads: Arc<Vec<Bytes>> = Arc::new(
                (0..key_space.max(1))
                    .map(|k| {
                        let req = etcdserverpb::PutRequest {
                            key: Bytes::from(format!("bench/put/{k:08}")),
                            value: val.clone(),
                            ..Default::default()
                        };
                        Bytes::from(req.encode_to_vec())
                    })
                    .collect(),
            );

            let inflight_per_conn = (cli.clients / cli.conns.max(1)).max(1);
            let mut handles = Vec::with_capacity(cli.conns);
            for c in 0..cli.conns {
                let ep = endpoints[c % endpoints.len()].clone();
                let auth = ep
                    .strip_prefix("http://")
                    .or_else(|| ep.strip_prefix("https://"))
                    .unwrap_or(&ep)
                    .to_string();
                let hdrs = Arc::new(vec![PreEncodedHeaders::new_with_scheme(
                    &auth,
                    "/etcdserverpb.KV/Put",
                    is_https,
                )]);
                let rec = Arc::clone(&recording);
                let stp = Arc::clone(&stop);
                let ps = Arc::clone(&payloads);
                let conn_tls = h2_tls.clone();
                handles.push(tokio::spawn(async move {
                    let mut idx = (c * 17) % ps.len();
                    run_pipelined_h2_conn(
                        ep,
                        hdrs,
                        inflight_per_conn,
                        conn_tls,
                        rec,
                        stp,
                        move || {
                            let p = ps[idx].clone();
                            idx = (idx + 1) % ps.len();
                            (0, p)
                        },
                    )
                    .await
                }));
            }

            tokio::time::sleep(Duration::from_secs(cli.warmup_secs)).await;
            recording.store(true, Ordering::Release);
            let t_start = Instant::now();
            tokio::time::sleep(Duration::from_secs(cli.duration_secs)).await;
            let elapsed = t_start.elapsed();
            stop.store(true, Ordering::Release);

            let mut total = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)?;
            let mut err_total = 0u64;
            for h in handles {
                let (h1, e1) = h.await??;
                total.add(&h1)?;
                err_total += e1;
            }
            let s = build_summary("put", &total, err_total, elapsed, None);
            print_summary(&s, cli.json);
        }

        BenchCmd::Mixed {
            key_space,
            val_size,
            write_pct,
        } => {
            let pool = connect_pool(&endpoints, 1, &tls).await?;
            seed_keys(pool[0].clone(), key_space, val_size).await?;

            let recording = Arc::new(AtomicBool::new(false));
            let stop = Arc::new(AtomicBool::new(false));
            let val = Bytes::from(vec![b'm'; val_size]);
            let range_payloads: Arc<Vec<Bytes>> = Arc::new(
                (0..key_space.max(1))
                    .map(|k| {
                        let req = etcdserverpb::RangeRequest {
                            key: Bytes::from(format!("bench/key/{k:08}")),
                            serializable: false,
                            ..Default::default()
                        };
                        Bytes::from(req.encode_to_vec())
                    })
                    .collect(),
            );
            let put_payloads: Arc<Vec<Bytes>> = Arc::new(
                (0..key_space.max(1))
                    .map(|k| {
                        let req = etcdserverpb::PutRequest {
                            key: Bytes::from(format!("bench/key/{k:08}")),
                            value: val.clone(),
                            ..Default::default()
                        };
                        Bytes::from(req.encode_to_vec())
                    })
                    .collect(),
            );

            let inflight_per_conn = (cli.clients / cli.conns.max(1)).max(1);
            let mut handles = Vec::with_capacity(cli.conns);
            for c in 0..cli.conns {
                let ep = endpoints[c % endpoints.len()].clone();
                let auth = ep
                    .strip_prefix("http://")
                    .or_else(|| ep.strip_prefix("https://"))
                    .unwrap_or(&ep)
                    .to_string();
                let hdrs = Arc::new(vec![
                    PreEncodedHeaders::new_with_scheme(&auth, "/etcdserverpb.KV/Range", is_https),
                    PreEncodedHeaders::new_with_scheme(&auth, "/etcdserverpb.KV/Put", is_https),
                ]);
                let rec = Arc::clone(&recording);
                let stp = Arc::clone(&stop);
                let rp = Arc::clone(&range_payloads);
                let pp = Arc::clone(&put_payloads);
                let conn_tls = h2_tls.clone();
                handles.push(tokio::spawn(async move {
                    let mut rng = SmallRng::seed_from_u64(c as u64 + 1337);
                    run_pipelined_h2_conn(
                        ep,
                        hdrs,
                        inflight_per_conn,
                        conn_tls,
                        rec,
                        stp,
                        move || {
                            let idx = rng.gen_range(0..rp.len());
                            if rng.gen_range(0..100) < write_pct {
                                (1, pp[idx].clone())
                            } else {
                                (0, rp[idx].clone())
                            }
                        },
                    )
                    .await
                }));
            }

            tokio::time::sleep(Duration::from_secs(cli.warmup_secs)).await;
            recording.store(true, Ordering::Release);
            let t_start = Instant::now();
            tokio::time::sleep(Duration::from_secs(cli.duration_secs)).await;
            let elapsed = t_start.elapsed();
            stop.store(true, Ordering::Release);

            let mut total = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)?;
            let mut err_total = 0u64;
            for h in handles {
                let (h1, e1) = h.await??;
                total.add(&h1)?;
                err_total += e1;
            }
            let s = build_summary("mixed-80r20w", &total, err_total, elapsed, None);
            print_summary(&s, cli.json);
        }

        BenchCmd::TxnCas {
            key_space,
            val_size,
        } => {
            let pool = connect_pool(&endpoints, 1, &tls).await?;
            seed_keys(pool[0].clone(), key_space, val_size).await?;

            let recording = Arc::new(AtomicBool::new(false));
            let stop = Arc::new(AtomicBool::new(false));
            let val = Bytes::from(vec![b't'; val_size]);
            let payloads: Arc<Vec<Bytes>> = Arc::new(
                (0..key_space.max(1))
                    .map(|k| {
                        let key = Bytes::from(format!("bench/key/{k:08}"));
                        let req = etcdserverpb::TxnRequest {
                            compare: vec![etcdserverpb::Compare {
                                result: etcdserverpb::compare::CompareResult::Greater as i32,
                                target: etcdserverpb::compare::CompareTarget::Mod as i32,
                                key: key.clone(),
                                target_union: Some(
                                    etcdserverpb::compare::TargetUnion::ModRevision(0),
                                ),
                                range_end: Bytes::new(),
                            }],
                            success: vec![etcdserverpb::RequestOp {
                                request: Some(etcdserverpb::request_op::Request::RequestPut(
                                    etcdserverpb::PutRequest {
                                        key: key.clone(),
                                        value: val.clone(),
                                        ..Default::default()
                                    },
                                )),
                            }],
                            failure: vec![etcdserverpb::RequestOp {
                                request: Some(etcdserverpb::request_op::Request::RequestPut(
                                    etcdserverpb::PutRequest {
                                        key,
                                        value: val.clone(),
                                        ..Default::default()
                                    },
                                )),
                            }],
                        };
                        Bytes::from(req.encode_to_vec())
                    })
                    .collect(),
            );

            let inflight_per_conn = (cli.clients / cli.conns.max(1)).max(1);
            let mut handles = Vec::with_capacity(cli.conns);
            for c in 0..cli.conns {
                let ep = endpoints[c % endpoints.len()].clone();
                let auth = ep
                    .strip_prefix("http://")
                    .or_else(|| ep.strip_prefix("https://"))
                    .unwrap_or(&ep)
                    .to_string();
                let hdrs = Arc::new(vec![PreEncodedHeaders::new_with_scheme(
                    &auth,
                    "/etcdserverpb.KV/Txn",
                    is_https,
                )]);
                let rec = Arc::clone(&recording);
                let stp = Arc::clone(&stop);
                let ps = Arc::clone(&payloads);
                let conn_tls = h2_tls.clone();
                handles.push(tokio::spawn(async move {
                    let mut idx = (c * 13) % ps.len();
                    run_pipelined_h2_conn(
                        ep,
                        hdrs,
                        inflight_per_conn,
                        conn_tls,
                        rec,
                        stp,
                        move || {
                            let p = ps[idx].clone();
                            idx = (idx + 1) % ps.len();
                            (0, p)
                        },
                    )
                    .await
                }));
            }

            tokio::time::sleep(Duration::from_secs(cli.warmup_secs)).await;
            recording.store(true, Ordering::Release);
            let t_start = Instant::now();
            tokio::time::sleep(Duration::from_secs(cli.duration_secs)).await;
            let elapsed = t_start.elapsed();
            stop.store(true, Ordering::Release);

            let mut total = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)?;
            let mut err_total = 0u64;
            for h in handles {
                let (h1, e1) = h.await??;
                total.add(&h1)?;
                err_total += e1;
            }
            let s = build_summary("txn-cas", &total, err_total, elapsed, None);
            print_summary(&s, cli.json);
        }

        BenchCmd::WatchFanout { watchers, puts } => {
            let pool = connect_pool(&endpoints, cli.conns.max(8), &tls).await?;
            let watch_key = Bytes::from_static(b"bench/watch/hot");

            let mut ready_count = 0usize;
            let mut w_handles = Vec::with_capacity(watchers);
            let (created_tx, mut created_rx) = mpsc::channel::<()>(watchers);

            for i in 0..watchers {
                let ch = pool[i % pool.len()].clone();
                let key = watch_key.clone();
                let c_tx = created_tx.clone();
                w_handles.push(tokio::spawn(async move {
                    let mut wc = WatchClient::new(ch);
                    let (req_tx, req_rx) = mpsc::channel(4);
                    let _ = req_tx
                        .send(etcdserverpb::WatchRequest {
                            request_union: Some(
                                etcdserverpb::watch_request::RequestUnion::CreateRequest(
                                    etcdserverpb::WatchCreateRequest {
                                        key,
                                        ..Default::default()
                                    },
                                ),
                            ),
                        })
                        .await;
                    let mut stream = wc.watch(ReceiverStream::new(req_rx)).await?.into_inner();
                    let mut hist = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)?;
                    let mut received = 0usize;
                    while let Some(Ok(resp)) = stream.next().await {
                        if resp.created {
                            let _ = c_tx.send(()).await;
                        }
                        for ev in &resp.events {
                            if let Some(ref kv) = ev.kv {
                                if kv.value.len() >= 8 {
                                    let sent_ns = u64::from_le_bytes(
                                        kv.value[0..8].try_into().unwrap_or([0; 8]),
                                    );
                                    let now_ns = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_nanos()
                                        as u64;
                                    let lat_us = now_ns.saturating_sub(sent_ns) / 1000;
                                    let _ = hist.record(lat_us.clamp(1, 60_000_000));
                                }
                                received += 1;
                            }
                        }
                        if received >= puts {
                            break;
                        }
                    }
                    drop(req_tx);
                    anyhow::Ok(hist)
                }));
            }

            while ready_count < watchers {
                if created_rx.recv().await.is_some() {
                    ready_count += 1;
                }
            }

            let mut kv = KvClient::new(pool[0].clone());
            let t_start = Instant::now();
            for p in 0..puts {
                let now_ns = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as u64;
                let mut v = Vec::with_capacity(32);
                v.extend_from_slice(&now_ns.to_le_bytes());
                v.extend_from_slice(&(p as u64).to_le_bytes());
                kv.put(etcdserverpb::PutRequest {
                    key: watch_key.clone(),
                    value: Bytes::from(v),
                    ..Default::default()
                })
                .await?;
            }

            let mut total = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)?;
            for h in w_handles {
                total.add(&h.await??)?;
            }
            let elapsed = t_start.elapsed();
            let s = build_summary("watch-fanout", &total, 0, elapsed, None);
            print_summary(&s, cli.json);
        }

        BenchCmd::PrefixWatch {
            watchers,
            streams,
            puts,
            writers,
        } => {
            fn bench_prefix_end(prefix: &[u8]) -> Bytes {
                let mut end = prefix.to_vec();
                while let Some(last) = end.last_mut() {
                    if *last < 0xff {
                        *last += 1;
                        return Bytes::from(end);
                    }
                    end.pop();
                }
                Bytes::from_static(&[0u8])
            }

            let num_streams = streams.max(1).min(watchers.max(1));
            let pool = connect_pool(&endpoints, cli.conns.max(16), &tls).await?;
            let (created_tx, mut created_rx) = mpsc::channel::<()>(watchers.clamp(64, 4096));
            let received_total = Arc::new(AtomicU64::new(0));
            let out_of_order = Arc::new(AtomicU64::new(0));
            let target_puts = puts as u64;

            let mut s_handles = Vec::with_capacity(num_streams);
            let mut per_stream_expected = vec![0usize; num_streams];
            for p_idx in 0..puts {
                let w_idx = p_idx % watchers;
                per_stream_expected[w_idx % num_streams] += 1;
            }

            for s_idx in 0..num_streams {
                let ch = pool[s_idx % pool.len()].clone();
                let c_tx = created_tx.clone();
                let expected_evs = per_stream_expected[s_idx];
                let recv_cnt = Arc::clone(&received_total);
                let ooo_cnt = Arc::clone(&out_of_order);

                let my_prefixes: Vec<usize> =
                    (0..watchers).filter(|w| w % num_streams == s_idx).collect();

                s_handles.push(tokio::spawn(async move {
                    let mut wc = WatchClient::new(ch);
                    let (req_tx, req_rx) = mpsc::channel(my_prefixes.len().max(16));
                    let mut stream = wc.watch(ReceiverStream::new(req_rx)).await?.into_inner();
                    for w_idx in &my_prefixes {
                        let p = format!("/registry/pods/ns-{w_idx:05}/");
                        let range_end = bench_prefix_end(p.as_bytes());
                        req_tx
                            .send(etcdserverpb::WatchRequest {
                                request_union: Some(
                                    etcdserverpb::watch_request::RequestUnion::CreateRequest(
                                        etcdserverpb::WatchCreateRequest {
                                            key: Bytes::from(p),
                                            range_end,
                                            ..Default::default()
                                        },
                                    ),
                                ),
                            })
                            .await?;
                    }

                    let mut created_here = 0usize;
                    let mut got_here = 0usize;
                    let mut last_rev_by_wid: std::collections::HashMap<i64, i64> =
                        std::collections::HashMap::new();
                    let mut hist = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)?;

                    while created_here < my_prefixes.len() || got_here < expected_evs {
                        let Some(item) =
                            tokio::time::timeout(Duration::from_secs(30), stream.next()).await?
                        else {
                            anyhow::bail!(
                                "watch stream {s_idx} closed early (got {got_here}/{expected_evs})"
                            );
                        };
                        let resp = item?;
                        if resp.created {
                            created_here += 1;
                            let _ = c_tx.send(()).await;
                            continue;
                        }
                        if resp.canceled {
                            anyhow::bail!(
                                "unexpected watch cancel on stream {s_idx}: {}",
                                resp.cancel_reason
                            );
                        }
                        let wid = resp.watch_id;
                        for ev in &resp.events {
                            if let Some(ref kv) = ev.kv {
                                let prev = last_rev_by_wid.entry(wid).or_insert(0);
                                if kv.mod_revision < *prev {
                                    ooo_cnt.fetch_add(1, Ordering::Relaxed);
                                }
                                *prev = kv.mod_revision;
                                if kv.value.len() >= 8 {
                                    let sent_ns = u64::from_le_bytes(
                                        kv.value[0..8].try_into().unwrap_or([0; 8]),
                                    );
                                    let now_ns = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_nanos()
                                        as u64;
                                    let lat_us = now_ns.saturating_sub(sent_ns) / 1000;
                                    let _ = hist.record(lat_us.clamp(1, 60_000_000));
                                }
                                got_here += 1;
                                recv_cnt.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    drop(req_tx);
                    anyhow::Ok(hist)
                }));
            }

            // Wait until ALL `watchers` prefix watchers are registered & acknowledged!
            let reg_t0 = Instant::now();
            let mut ready = 0usize;
            while ready < watchers {
                if tokio::time::timeout(Duration::from_secs(30), created_rx.recv())
                    .await?
                    .is_some()
                {
                    ready += 1;
                } else {
                    anyhow::bail!("watcher registration aborted at {ready}/{watchers}");
                }
            }
            let reg_ms = reg_t0.elapsed().as_secs_f64() * 1000.0;

            // Launch pipelined fast_h2 writer connections across all watched prefixes!
            let next_put = Arc::new(AtomicU64::new(0));
            let write_conns = cli.conns.max(1).min(writers.max(1));
            let inflight_per_conn = (writers / write_conns).max(1);
            let mut w_tasks = Vec::with_capacity(write_conns);
            let t_start = Instant::now();
            for c in 0..write_conns {
                let ep = endpoints[c % endpoints.len()].clone();
                let auth = ep
                    .strip_prefix("http://")
                    .or_else(|| ep.strip_prefix("https://"))
                    .unwrap_or(&ep)
                    .to_string();
                let hdrs = Arc::new(vec![PreEncodedHeaders::new_with_scheme(
                    &auth,
                    "/etcdserverpb.KV/Put",
                    is_https,
                )]);
                let counter = Arc::clone(&next_put);
                let conn_tls = h2_tls.clone();
                w_tasks.push(tokio::spawn(async move {
                    run_pipelined_h2_conn_exact(ep, hdrs, inflight_per_conn, conn_tls, move || {
                        let idx = counter.fetch_add(1, Ordering::Relaxed);
                        if idx >= target_puts {
                            return None;
                        }
                        let w_idx = (idx as usize) % watchers;
                        let key = Bytes::from(format!("/registry/pods/ns-{w_idx:05}/pod-{idx:06}"));
                        let now_ns = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_nanos() as u64;
                        let mut val = Vec::with_capacity(64);
                        val.extend_from_slice(&now_ns.to_le_bytes());
                        val.extend_from_slice(&idx.to_le_bytes());
                        val.resize(64, b'p');
                        let req = etcdserverpb::PutRequest {
                            key,
                            value: Bytes::from(val),
                            ..Default::default()
                        };
                        Some((0, Bytes::from(req.encode_to_vec())))
                    })
                    .await
                }));
            }

            let mut write_hist = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)?;
            let mut write_errs = 0u64;
            for h in w_tasks {
                let (wh, we) = h.await??;
                write_hist.add(&wh)?;
                write_errs += we;
            }
            anyhow::ensure!(write_errs == 0, "prefix-watch write errors: {write_errs}");
            let write_elapsed = t_start.elapsed();

            let mut delivery_hist = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)?;
            for h in s_handles {
                delivery_hist.add(&h.await??)?;
            }
            let total_elapsed = t_start.elapsed();

            let got = received_total.load(Ordering::Relaxed);
            let ooo = out_of_order.load(Ordering::Relaxed);
            anyhow::ensure!(
                got == target_puts,
                "prefix-watch event loss: received {got} != {target_puts}"
            );
            anyhow::ensure!(ooo == 0, "prefix-watch out-of-order events: {ooo}");

            let ws = build_summary(
                &format!("prefix-watch-writes(W={watchers})"),
                &write_hist,
                0,
                write_elapsed,
                None,
            );
            let ds = build_summary(
                &format!("prefix-watch-delivery(W={watchers})"),
                &delivery_hist,
                0,
                total_elapsed,
                None,
            );
            println!(
                "Registered {watchers} prefix watchers across {num_streams} streams in {reg_ms:.1}ms (events={got}/{target_puts}, ooo={ooo})"
            );
            print_summary(&ws, cli.json);
            print_summary(&ds, cli.json);
        }

        BenchCmd::WatchBackpressure { puts, prefix } => {
            fn bp_prefix_end(p: &[u8]) -> Bytes {
                let mut end = p.to_vec();
                while let Some(last) = end.last_mut() {
                    if *last < 0xff {
                        *last += 1;
                        return Bytes::from(end);
                    }
                    end.pop();
                }
                Bytes::from_static(&[0u8])
            }

            let scheme = if tls.is_enabled() { "https" } else { "http" };
            let ep_raw = endpoints[0]
                .strip_prefix("http://")
                .or_else(|| endpoints[0].strip_prefix("https://"))
                .unwrap_or(&endpoints[0]);
            let uri = format!("{scheme}://{ep_raw}");
            let domain = ep_raw.split(':').next().unwrap_or("127.0.0.1");

            // Connect slow Watch client with standard 64 KiB RFC 7540 window.
            let mut w_ep = Endpoint::from_shared(uri.clone())?
                .tcp_nodelay(true)
                .initial_connection_window_size(65_535)
                .initial_stream_window_size(65_535);
            if let Some(tcfg) = tls.build_tonic_tls(domain)? {
                w_ep = w_ep.tls_config(tcfg)?;
            }
            let watch_ch = w_ep.connect().await?;
            let write_pool = connect_pool(&endpoints, 2, &tls).await?;
            let mut wc = WatchClient::new(watch_ch);
            let mut kv = KvClient::new(write_pool[0].clone());

            let (req_tx, req_rx) = mpsc::channel(8);
            req_tx
                .send(etcdserverpb::WatchRequest {
                    request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                        etcdserverpb::WatchCreateRequest {
                            key: Bytes::from(prefix.clone()),
                            range_end: bp_prefix_end(prefix.as_bytes()),
                            ..Default::default()
                        },
                    )),
                })
                .await?;
            let mut stream = wc.watch(ReceiverStream::new(req_rx)).await?.into_inner();
            let created = stream
                .next()
                .await
                .ok_or_else(|| anyhow::anyhow!("watch closed before created"))??;
            anyhow::ensure!(created.created, "expected created WatchResponse");

            // 1. Write `puts` (~1 KiB each) while Watch client does NOT read -> triggers backpressure!
            let pad = "B".repeat(900);
            for i in 1..=puts {
                kv.put(etcdserverpb::PutRequest {
                    key: Bytes::from(format!("{prefix}k-{:04}", i % 100)),
                    value: Bytes::from(format!("{i:06}:{pad}")),
                    ..Default::default()
                })
                .await?;
            }

            // Resume consumption and assert 100% continuous gap-free delivery!
            let mut got = 0usize;
            let mut prev_rev = 0i64;
            while got < puts {
                let resp = tokio::time::timeout(Duration::from_secs(20), stream.next())
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("stream closed early at {got}/{puts}"))??;
                anyhow::ensure!(
                    !resp.canceled,
                    "unexpected watch cancel: {}",
                    resp.cancel_reason
                );
                for ev in resp.events {
                    let kv_pb = ev.kv.ok_or_else(|| anyhow::anyhow!("missing kv"))?;
                    anyhow::ensure!(
                        kv_pb.mod_revision > prev_rev,
                        "non-monotonic revision {} <= {}",
                        kv_pb.mod_revision,
                        prev_rev
                    );
                    prev_rev = kv_pb.mod_revision;
                    let s = std::str::from_utf8(&kv_pb.value)?;
                    let seq: usize = s[..6].parse()?;
                    got += 1;
                    anyhow::ensure!(
                        seq == got,
                        "event gap/reorder: got seq {seq}, expected {got}"
                    );
                }
            }

            // 2. Write 1,500 more Puts while blocked, then Compact past lagging rev -> expect compact_revision cancel!
            let mut last_rev = 0i64;
            for i in 1..=1_500usize {
                let r = kv
                    .put(etcdserverpb::PutRequest {
                        key: Bytes::from(format!("{prefix}c-{:04}", i % 50)),
                        value: Bytes::from(format!("{i:06}:{pad}")),
                        ..Default::default()
                    })
                    .await?
                    .into_inner();
                last_rev = r.header.map_or(0, |h| h.revision);
            }
            let compact_target = last_rev - 5;
            kv.compact(etcdserverpb::CompactionRequest {
                revision: compact_target,
                physical: false,
            })
            .await?;

            let mut saw_cancel = false;
            for _ in 0..2_000 {
                let resp = tokio::time::timeout(Duration::from_secs(15), stream.next())
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("stream closed before compact cancel"))??;
                if resp.canceled {
                    anyhow::ensure!(
                        resp.compact_revision == compact_target,
                        "expected compact_revision={compact_target}, got {}",
                        resp.compact_revision
                    );
                    saw_cancel = true;
                    break;
                }
            }
            anyhow::ensure!(saw_cancel, "did not receive compact_revision cancellation");
            println!(
                "PASS watch-backpressure: recovered {got}/{puts} continuous events with zero gaps + exact compact_revision={compact_target} cancel!"
            );
            drop(req_tx);
        }

        BenchCmd::WanWrite {
            one_way_ms,
            mode,
            ops_per_client,
        } => {
            let pool = connect_pool(&endpoints, endpoints.len(), &tls).await?;
            let mut leader_ep_idx = 0usize;
            for (i, ch) in pool.iter().enumerate() {
                let mut m = MaintenanceClient::new(ch.clone());
                if let Ok(resp) = m.status(etcdserverpb::StatusRequest {}).await {
                    let st = resp.into_inner();
                    let mid = st.header.map_or(0, |h| h.member_id);
                    if st.leader != 0 && st.leader == mid {
                        leader_ep_idx = i;
                        break;
                    }
                }
            }
            let local_ep = (leader_ep_idx + 1) % endpoints.len();
            let delays: Vec<u64> = (0..endpoints.len())
                .map(|i| if i == local_ep { 0 } else { one_way_ms })
                .collect();

            let mut handles = Vec::with_capacity(cli.clients);
            let errors = Arc::new(AtomicU64::new(0));
            let fast_hits = Arc::new(AtomicU64::new(0));
            let total_curp = Arc::new(AtomicU64::new(0));
            let t_start = Instant::now();

            for w in 0..cli.clients {
                let eps = endpoints.clone();
                let d = delays.clone();
                let m = mode.clone();
                let err = Arc::clone(&errors);
                let fh = Arc::clone(&fast_hits);
                let tc = Arc::clone(&total_curp);
                handles.push(tokio::spawn(async move {
                    let client = KvoxClient::connect_with_wan_delays(eps, (w as u64) + 100, d)
                        .await
                        .expect("connect wan client");
                    let mut hist =
                        Histogram::<u64>::new_with_bounds(1, 60_000_000, 3).expect("histogram");
                    for i in 0..ops_per_client {
                        let key = Bytes::from(format!("wan/k/{w}/{i}"));
                        let val = Bytes::from(vec![b'w'; 64]);
                        let t0 = Instant::now();
                        let res = if m == "curp" {
                            match client.curp_put(key, val).await {
                                Ok((fast, _)) => {
                                    tc.fetch_add(1, Ordering::Relaxed);
                                    if fast {
                                        fh.fetch_add(1, Ordering::Relaxed);
                                    }
                                    Ok(())
                                }
                                Err(e) => Err(e),
                            }
                        } else {
                            client.put_on(leader_ep_idx, key, val).await.map(|_| ())
                        };
                        let us = t0.elapsed().as_micros().clamp(1, 60_000_000) as u64;
                        match res {
                            Ok(()) => {
                                let _ = hist.record(us);
                            }
                            Err(_) => {
                                err.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    hist
                }));
            }

            let mut total = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)?;
            for h in handles {
                total.add(&h.await?)?;
            }
            let elapsed = t_start.elapsed();
            let tc = total_curp.load(Ordering::Relaxed);
            let fp = if tc > 0 {
                Some((fast_hits.load(Ordering::Relaxed) as f64) * 100.0 / (tc as f64))
            } else {
                None
            };
            let label = format!("wan-{mode}-{}ms-rtt", one_way_ms * 2);
            let s = build_summary(&label, &total, errors.load(Ordering::Relaxed), elapsed, fp);
            print_summary(&s, cli.json);
        }
        BenchCmd::LargeKv { size_bytes, key } => {
            let pool = connect_pool(&endpoints, endpoints.len().max(1), &tls).await?;
            let max_msg = (size_bytes * 2).max(64 * 1024 * 1024);
            let put_idx = if pool.len() > 1 { 1 } else { 0 };
            let get_idx = if pool.len() > 2 { 2 } else { 0 };

            let mut payload = Vec::with_capacity(size_bytes);
            for i in 0..size_bytes {
                payload.push(((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF) as u8);
            }
            let payload_bytes = Bytes::from(payload);

            let mut put_kv = KvClient::new(pool[put_idx].clone())
                .max_encoding_message_size(max_msg)
                .max_decoding_message_size(max_msg);
            let put_resp = put_kv
                .put(etcdserverpb::PutRequest {
                    key: Bytes::from(key.clone()),
                    value: payload_bytes.clone(),
                    ..Default::default()
                })
                .await?
                .into_inner();
            let put_rev = put_resp.header.as_ref().map_or(0, |h| h.revision);

            let mut get_kv = KvClient::new(pool[get_idx].clone())
                .max_encoding_message_size(max_msg)
                .max_decoding_message_size(max_msg);
            let get_resp = get_kv
                .range(etcdserverpb::RangeRequest {
                    key: Bytes::from(key.clone()),
                    ..Default::default()
                })
                .await?
                .into_inner();
            anyhow::ensure!(
                get_resp.kvs.len() == 1,
                "expected 1 kv for large key '{key}', got {}",
                get_resp.kvs.len()
            );
            anyhow::ensure!(
                get_resp.kvs[0].value == payload_bytes,
                "large value byte mismatch: expected {} bytes, got {} bytes",
                payload_bytes.len(),
                get_resp.kvs[0].value.len()
            );

            let mut del_kv = KvClient::new(pool[0].clone())
                .max_encoding_message_size(max_msg)
                .max_decoding_message_size(max_msg);
            let del_resp = del_kv
                .delete_range(etcdserverpb::DeleteRangeRequest {
                    key: Bytes::from(key.clone()),
                    ..Default::default()
                })
                .await?
                .into_inner();
            anyhow::ensure!(del_resp.deleted == 1, "expected deleted=1 for '{key}'");
            println!(
                "[large-kv] OK key={key} size={} bytes rev={put_rev} put_ep={} get_ep={}",
                size_bytes, endpoints[put_idx], endpoints[get_idx]
            );
        }
        BenchCmd::ChaosVerify {
            workers,
            keys,
            key_prefix,
            op_interval_ms,
            stop_file,
            max_duration_secs,
            allow_transient_errors,
            discover_members,
            exclude_endpoint,
            rolling_failover,
        } => {
            run_chaos_verify(
                &endpoints,
                &tls,
                workers,
                keys,
                &key_prefix,
                op_interval_ms,
                stop_file,
                max_duration_secs,
                allow_transient_errors,
                discover_members,
                exclude_endpoint,
                rolling_failover,
            )
            .await?;
        }
        BenchCmd::OomStress {
            live_keys,
            live_val_bytes,
            large_puts,
            large_val_bytes,
            storm_conns,
            storm_bytes,
            oversize_bytes,
            server_pid,
            max_rss_mib,
        } => {
            run_oom_stress(
                &endpoints,
                &tls,
                live_keys,
                live_val_bytes,
                large_puts,
                large_val_bytes,
                storm_conns,
                storm_bytes,
                oversize_bytes,
                server_pid,
                max_rss_mib,
            )
            .await?;
        }
    }

    Ok(())
}

async fn connect_single_endpoint(ep: &str, tls: &BenchTls) -> anyhow::Result<Channel> {
    let scheme = if tls.is_enabled() { "https" } else { "http" };
    let hp = ep
        .strip_prefix("http://")
        .or_else(|| ep.strip_prefix("https://"))
        .unwrap_or(ep);
    let uri = format!("{scheme}://{hp}");
    let mut endpoint = Endpoint::from_shared(uri)?
        .tcp_nodelay(true)
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(3));
    if tls.is_enabled() {
        let host = hp.split(':').next().unwrap_or("127.0.0.1");
        if let Some(cfg) = tls.build_tonic_tls(host)? {
            endpoint = endpoint.tls_config(cfg)?;
        }
    }
    Ok(endpoint.connect().await?)
}

#[allow(clippy::too_many_arguments)]
async fn run_chaos_verify(
    initial_endpoints: &[String],
    tls: &BenchTls,
    workers: usize,
    num_keys: usize,
    key_prefix: &str,
    op_interval_ms: u64,
    stop_file: Option<PathBuf>,
    max_duration_secs: u64,
    allow_transient_errors: bool,
    discover_members: bool,
    exclude_endpoint: Option<String>,
    rolling_failover: bool,
) -> anyhow::Result<()> {
    let mut init_pool: Vec<(String, Channel)> = Vec::new();
    for ep in initial_endpoints {
        if let Ok(ch) = connect_single_endpoint(ep, tls).await {
            init_pool.push((ep.clone(), ch));
        }
    }
    anyhow::ensure!(
        !init_pool.is_empty(),
        "chaos-verify: failed to connect to any initial endpoint"
    );

    let live_pool: Arc<tokio::sync::RwLock<Vec<(String, Channel)>>> =
        Arc::new(tokio::sync::RwLock::new(init_pool));
    let stop = Arc::new(AtomicBool::new(false));
    let next_op_id = Arc::new(AtomicU64::new(1));
    let ok_ops = Arc::new(AtomicU64::new(0));
    let err_ops = Arc::new(AtomicU64::new(0));
    let t_origin = Instant::now();

    // Background cluster member discovery so newly added/promoted nodes automatically join
    // traffic and removed nodes are dropped cleanly.
    let refresh_pool = Arc::clone(&live_pool);
    let refresh_stop = Arc::clone(&stop);
    let refresh_tls = tls.clone();
    let seed_eps = initial_endpoints.to_vec();
    let exclude_ep = exclude_endpoint.map(|s| {
        s.strip_prefix("http://")
            .or_else(|| s.strip_prefix("https://"))
            .unwrap_or(&s)
            .to_string()
    });
    let refresh_interval_ms = if rolling_failover { 250 } else { 600 };
    let refresher = tokio::spawn(async move {
        if !discover_members && !rolling_failover {
            return;
        }
        while !refresh_stop.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(refresh_interval_ms)).await;
            if refresh_stop.load(Ordering::Relaxed) {
                break;
            }
            let current: Vec<(String, Channel)> = refresh_pool.read().await.clone();
            let mut discovered: Vec<String> = Vec::new();
            if discover_members {
                for (_, ch) in &current {
                    let mut cli = ClusterClient::new(ch.clone());
                    if let Ok(resp) = cli
                        .member_list(etcdserverpb::MemberListRequest {
                            linearizable: false,
                        })
                        .await
                    {
                        for m in resp.into_inner().members {
                            if !m.is_learner {
                                for u in m.client_ur_ls {
                                    let clean = u
                                        .strip_prefix("http://")
                                        .or_else(|| u.strip_prefix("https://"))
                                        .unwrap_or(&u)
                                        .to_string();
                                    if exclude_ep.as_deref() == Some(clean.as_str()) {
                                        continue;
                                    }
                                    if !clean.is_empty() && !discovered.contains(&clean) {
                                        discovered.push(clean);
                                    }
                                }
                            }
                        }
                        if !discovered.is_empty() {
                            break;
                        }
                    }
                }
            }
            if discovered.is_empty() {
                discovered = seed_eps.clone();
            }
            let mut rebuilt: Vec<(String, Channel)> = Vec::new();
            for ep in &discovered {
                if rolling_failover {
                    if let Ok(ch) = connect_single_endpoint(ep, &refresh_tls).await {
                        rebuilt.push((ep.clone(), ch));
                    }
                } else if let Some(existing) = current.iter().find(|(k, _)| k == ep) {
                    rebuilt.push(existing.clone());
                } else if let Ok(ch) = connect_single_endpoint(ep, &refresh_tls).await {
                    rebuilt.push((ep.clone(), ch));
                }
            }
            if !rebuilt.is_empty() {
                *refresh_pool.write().await = rebuilt;
            }
        }
    });

    // Stop monitor (watches stop_file or max_duration_secs).
    let mon_stop = Arc::clone(&stop);
    let stop_file_clone = stop_file.clone();
    let monitor = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(max_duration_secs);
        loop {
            if Instant::now() >= deadline {
                mon_stop.store(true, Ordering::Release);
                break;
            }
            if let Some(ref p) = stop_file_clone {
                if p.exists() {
                    mon_stop.store(true, Ordering::Release);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });

    let key_vec: Arc<Vec<Bytes>> = Arc::new(
        (0..num_keys.max(1))
            .map(|i| Bytes::from(format!("{key_prefix}k{i}")))
            .collect(),
    );

    let rerouted_cnt = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::with_capacity(workers);
    for w in 0..workers {
        let pool = Arc::clone(&live_pool);
        let stop = Arc::clone(&stop);
        let op_gen = Arc::clone(&next_op_id);
        let ok_cnt = Arc::clone(&ok_ops);
        let err_cnt = Arc::clone(&err_ops);
        let reroute_cnt = Arc::clone(&rerouted_cnt);
        let keys = Arc::clone(&key_vec);
        handles.push(tokio::spawn(async move {
            let mut rng = SmallRng::seed_from_u64(0xC0A5_0000 + w as u64);
            let mut local_history: Vec<HistoryEvent> = Vec::new();
            let mut rr = w;

            while !stop.load(Ordering::Acquire) {
                let channels: Vec<(String, Channel)> = pool.read().await.clone();
                if channels.is_empty() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                let start_idx = rr % channels.len();
                rr = rr.wrapping_add(1);
                let mut kv = KvClient::new(channels[start_idx].1.clone());

                let key = keys[rng.gen_range(0..keys.len())].clone();
                let op_id = op_gen.fetch_add(1, Ordering::Relaxed);
                let roll: u32 = rng.gen_range(0..100);

                let call_us = t_origin.elapsed().as_micros() as u64;
                if roll < 45 {
                    // Linearizable Get (with clean GOAWAY/REFUSED_STREAM failover in rolling mode)
                    let mut res = kv
                        .range(etcdserverpb::RangeRequest {
                            key: key.clone(),
                            serializable: false,
                            ..Default::default()
                        })
                        .await;
                    if rolling_failover {
                        let mut hop = 1usize;
                        while let Err(ref st) = res {
                            if !is_pre_exec_goaway_err(st) || hop >= channels.len().max(2) {
                                break;
                            }
                            reroute_cnt.fetch_add(1, Ordering::Relaxed);
                            let mut next_kv = KvClient::new(
                                channels[(start_idx + hop) % channels.len()].1.clone(),
                            );
                            res = next_kv
                                .range(etcdserverpb::RangeRequest {
                                    key: key.clone(),
                                    serializable: false,
                                    ..Default::default()
                                })
                                .await;
                            hop += 1;
                        }
                    }
                    let ret_us = t_origin.elapsed().as_micros() as u64;
                    match res {
                        Ok(r) => {
                            ok_cnt.fetch_add(1, Ordering::Relaxed);
                            let val = r.into_inner().kvs.into_iter().next().map(|kv| kv.value);
                            local_history.push(HistoryEvent {
                                op_id,
                                call_time: call_us,
                                return_time: ret_us.max(call_us),
                                kind: OpKind::Get { key },
                                result: OpResult::GetOk(val),
                            });
                        }
                        Err(e) => {
                            err_cnt.fetch_add(1, Ordering::Relaxed);
                            if !allow_transient_errors {
                                return Err(anyhow::anyhow!(
                                    "strict zero-error mode failed on Range(op={op_id}): {e}"
                                ));
                            }
                        }
                    }
                } else if roll < 80 {
                    // Put (only reroute on strictly pre-execution REFUSED_STREAM/connect-refused!)
                    let val = Bytes::from(format!("v-{w}-{op_id}"));
                    let mut res = kv
                        .put(etcdserverpb::PutRequest {
                            key: key.clone(),
                            value: val.clone(),
                            ..Default::default()
                        })
                        .await;
                    if rolling_failover {
                        let mut hop = 1usize;
                        while let Err(ref st) = res {
                            if !is_pre_exec_goaway_err(st) || hop >= channels.len().max(2) {
                                break;
                            }
                            reroute_cnt.fetch_add(1, Ordering::Relaxed);
                            let mut next_kv = KvClient::new(
                                channels[(start_idx + hop) % channels.len()].1.clone(),
                            );
                            res = next_kv
                                .put(etcdserverpb::PutRequest {
                                    key: key.clone(),
                                    value: val.clone(),
                                    ..Default::default()
                                })
                                .await;
                            hop += 1;
                        }
                    }
                    let ret_us = t_origin.elapsed().as_micros() as u64;
                    match res {
                        Ok(_) => {
                            ok_cnt.fetch_add(1, Ordering::Relaxed);
                            local_history.push(HistoryEvent {
                                op_id,
                                call_time: call_us,
                                return_time: ret_us.max(call_us),
                                kind: OpKind::Put { key, value: val },
                                result: OpResult::PutOk,
                            });
                        }
                        Err(e) => {
                            err_cnt.fetch_add(1, Ordering::Relaxed);
                            if !allow_transient_errors {
                                return Err(anyhow::anyhow!(
                                    "strict zero-error mode failed on Put(op={op_id}): {e}"
                                ));
                            }
                            // Unknown write outcome: may have committed at or after call_us!
                            local_history.push(HistoryEvent {
                                op_id,
                                call_time: call_us,
                                return_time: u64::MAX,
                                kind: OpKind::Put { key, value: val },
                                result: OpResult::Indeterminate,
                            });
                        }
                    }
                } else if roll < 90 {
                    // Delete
                    let mut res = kv
                        .delete_range(etcdserverpb::DeleteRangeRequest {
                            key: key.clone(),
                            ..Default::default()
                        })
                        .await;
                    if rolling_failover {
                        let mut hop = 1usize;
                        while let Err(ref st) = res {
                            if !is_pre_exec_goaway_err(st) || hop >= channels.len().max(2) {
                                break;
                            }
                            reroute_cnt.fetch_add(1, Ordering::Relaxed);
                            let mut next_kv = KvClient::new(
                                channels[(start_idx + hop) % channels.len()].1.clone(),
                            );
                            res = next_kv
                                .delete_range(etcdserverpb::DeleteRangeRequest {
                                    key: key.clone(),
                                    ..Default::default()
                                })
                                .await;
                            hop += 1;
                        }
                    }
                    let ret_us = t_origin.elapsed().as_micros() as u64;
                    match res {
                        Ok(r) => {
                            ok_cnt.fetch_add(1, Ordering::Relaxed);
                            local_history.push(HistoryEvent {
                                op_id,
                                call_time: call_us,
                                return_time: ret_us.max(call_us),
                                kind: OpKind::Delete { key },
                                result: OpResult::DeleteOk(r.into_inner().deleted),
                            });
                        }
                        Err(e) => {
                            err_cnt.fetch_add(1, Ordering::Relaxed);
                            if !allow_transient_errors {
                                return Err(anyhow::anyhow!(
                                    "strict zero-error mode failed on Delete(op={op_id}): {e}"
                                ));
                            }
                            local_history.push(HistoryEvent {
                                op_id,
                                call_time: call_us,
                                return_time: u64::MAX,
                                kind: OpKind::Delete { key },
                                result: OpResult::Indeterminate,
                            });
                        }
                    }
                } else {
                    // Txn CAS: compare against a read guess (or version == 0)
                    let guess = kv
                        .range(etcdserverpb::RangeRequest {
                            key: key.clone(),
                            serializable: true,
                            ..Default::default()
                        })
                        .await
                        .ok()
                        .and_then(|r| r.into_inner().kvs.into_iter().next().map(|k| k.value));
                    let cas_call_us = t_origin.elapsed().as_micros() as u64;
                    let new_val = Bytes::from(format!("cas-{w}-{op_id}"));
                    let cmp = match &guess {
                        Some(v) => etcdserverpb::Compare {
                            result: etcdserverpb::compare::CompareResult::Equal as i32,
                            target: etcdserverpb::compare::CompareTarget::Value as i32,
                            key: key.clone(),
                            target_union: Some(etcdserverpb::compare::TargetUnion::Value(
                                v.clone(),
                            )),
                            ..Default::default()
                        },
                        None => etcdserverpb::Compare {
                            result: etcdserverpb::compare::CompareResult::Equal as i32,
                            target: etcdserverpb::compare::CompareTarget::Version as i32,
                            key: key.clone(),
                            target_union: Some(etcdserverpb::compare::TargetUnion::Version(0)),
                            ..Default::default()
                        },
                    };
                    let req = etcdserverpb::TxnRequest {
                        compare: vec![cmp],
                        success: vec![etcdserverpb::RequestOp {
                            request: Some(etcdserverpb::request_op::Request::RequestPut(
                                etcdserverpb::PutRequest {
                                    key: key.clone(),
                                    value: new_val.clone(),
                                    ..Default::default()
                                },
                            )),
                        }],
                        failure: vec![],
                    };
                    let mut res = kv.txn(req.clone()).await;
                    if rolling_failover {
                        let mut hop = 1usize;
                        while let Err(ref st) = res {
                            if !is_pre_exec_goaway_err(st) || hop >= channels.len().max(2) {
                                break;
                            }
                            reroute_cnt.fetch_add(1, Ordering::Relaxed);
                            let mut next_kv = KvClient::new(
                                channels[(start_idx + hop) % channels.len()].1.clone(),
                            );
                            res = next_kv.txn(req.clone()).await;
                            hop += 1;
                        }
                    }
                    let ret_us = t_origin.elapsed().as_micros() as u64;
                    match res {
                        Ok(r) => {
                            ok_cnt.fetch_add(1, Ordering::Relaxed);
                            local_history.push(HistoryEvent {
                                op_id,
                                call_time: cas_call_us,
                                return_time: ret_us.max(cas_call_us),
                                kind: OpKind::Cas {
                                    key,
                                    expected: guess,
                                    new_value: new_val,
                                },
                                result: OpResult::CasOk(r.into_inner().succeeded),
                            });
                        }
                        Err(e) => {
                            err_cnt.fetch_add(1, Ordering::Relaxed);
                            if !allow_transient_errors {
                                return Err(anyhow::anyhow!(
                                    "strict zero-error mode failed on TxnCas(op={op_id}): {e}"
                                ));
                            }
                            local_history.push(HistoryEvent {
                                op_id,
                                call_time: cas_call_us,
                                return_time: u64::MAX,
                                kind: OpKind::Cas {
                                    key,
                                    expected: guess,
                                    new_value: new_val,
                                },
                                result: OpResult::Indeterminate,
                            });
                        }
                    }
                }

                if op_interval_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(op_interval_ms)).await;
                }
            }
            Ok::<Vec<HistoryEvent>, anyhow::Error>(local_history)
        }));
    }

    let mut all_history: Vec<HistoryEvent> = Vec::new();
    let mut first_err: Option<anyhow::Error> = None;
    for h in handles {
        match h.await? {
            Ok(mut part) => all_history.append(&mut part),
            Err(e) => {
                stop.store(true, Ordering::Release);
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    stop.store(true, Ordering::Release);
    refresher.abort();
    monitor.abort();

    if let Some(e) = first_err {
        return Err(e);
    }

    let ok_total = ok_ops.load(Ordering::Relaxed);
    let err_total = err_ops.load(Ordering::Relaxed);
    anyhow::ensure!(ok_total > 0, "chaos-verify completed 0 operations");

    let check_start = Instant::now();
    check_linearizable(&all_history).map_err(|v| {
        let mut key_ops: Vec<&HistoryEvent> = all_history
            .iter()
            .filter(|e| e.kind.key() == &v.key)
            .collect();
        key_ops.sort_by_key(|e| (e.call_time, e.return_time, e.op_id));
        eprintln!(
            "=== LINEARIZABILITY VIOLATION DUMP ({} ops on {:?}) ===",
            key_ops.len(),
            String::from_utf8_lossy(&v.key)
        );
        for e in key_ops.iter().take(120) {
            eprintln!(
                "  op={:<5} [{:>8}..={:>8}] {:?} => {:?}",
                e.op_id, e.call_time, e.return_time, e.kind, e.result
            );
        }
        anyhow::anyhow!(
            "LINEARIZABILITY VIOLATION on key '{}': {}",
            String::from_utf8_lossy(&v.key),
            v.message
        )
    })?;
    let check_ms = check_start.elapsed().as_millis();

    println!(
        "[chaos-verify] LINEARIZABLE OK! prefix={key_prefix} history_events={} ok_ops={ok_total} \
         transient_errors={err_total} goaway_reroutes={} elapsed={:.2}s check_ms={check_ms}",
        all_history.len(),
        rerouted_cnt.load(Ordering::Relaxed),
        t_origin.elapsed().as_secs_f64()
    );
    Ok(())
}

fn is_pre_exec_goaway_err(st: &tonic::Status) -> bool {
    let msg = st.message();
    if st.code() == tonic::Code::Cancelled && msg == "operation was canceled" {
        // `hyper` client-side `Kind::Canceled` emitted strictly before wire dispatch when
        // a server sends a graceful gRFC A9 HTTP/2 GOAWAY (equivalent to grpc-go balancer retry).
        return true;
    }
    let dbg = format!("{st:?}");
    msg.contains("REFUSED_STREAM")
        || dbg.contains("REFUSED_STREAM")
        || msg.contains("refused")
        || msg.contains("tcp connect error")
        || msg.contains("error trying to connect")
        || msg.contains("GOAWAY")
        || dbg.contains("GoAway")
        || msg.contains("transport error")
        || msg.contains("connection closed")
        || msg.contains("broken pipe")
        || msg.contains("channel closed")
}

fn sample_pid_rss_mib(pid: u32) -> Option<u64> {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let kib: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    Some(kib / 1024)
}

#[allow(clippy::too_many_arguments)]
async fn run_oom_stress(
    endpoints: &[String],
    tls: &BenchTls,
    live_keys: usize,
    live_val_bytes: usize,
    large_puts: usize,
    large_val_bytes: usize,
    storm_conns: usize,
    storm_bytes: usize,
    oversize_bytes: usize,
    server_pid: Option<u32>,
    max_rss_mib: u64,
) -> anyhow::Result<()> {
    let max_msg = 64 * 1024 * 1024;
    let mut pool = Vec::new();
    for ep in endpoints {
        let scheme = if tls.is_enabled() { "https" } else { "http" };
        let hp = ep
            .strip_prefix("http://")
            .or_else(|| ep.strip_prefix("https://"))
            .unwrap_or(ep);
        let uri = format!("{scheme}://{hp}");
        let mut endpoint = Endpoint::from_shared(uri)?
            .tcp_nodelay(true)
            .initial_connection_window_size(16 * 1024 * 1024)
            .initial_stream_window_size(8 * 1024 * 1024)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30));
        if tls.is_enabled() {
            let host = hp.split(':').next().unwrap_or("127.0.0.1");
            if let Some(cfg) = tls.build_tonic_tls(host)? {
                endpoint = endpoint.tls_config(cfg)?;
            }
        }
        pool.push(endpoint.connect().await?);
    }

    let peak_rss = Arc::new(AtomicU64::new(0));
    let rss_stop = Arc::new(AtomicBool::new(false));
    let rss_task = if let Some(pid) = server_pid {
        let p = Arc::clone(&peak_rss);
        let s = Arc::clone(&rss_stop);
        Some(tokio::spawn(async move {
            while !s.load(Ordering::Relaxed) {
                if let Some(mib) = sample_pid_rss_mib(pid) {
                    p.fetch_max(mib, Ordering::Relaxed);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }))
    } else {
        None
    };

    // 1. Insert massive distinct live keys in batched Txns to force PagedIndex spilling + 0B spill!
    let val_chunk = Bytes::from(vec![b'L'; live_val_bytes]);
    let mut live_keys_written = 0usize;
    let mut nospace_hits = 0usize;
    let batch_sz = 64usize;
    let mut kv = KvClient::new(pool[0].clone())
        .max_encoding_message_size(max_msg)
        .max_decoding_message_size(max_msg);

    let mut i = 0usize;
    while i < live_keys {
        let end = (i + batch_sz).min(live_keys);
        let mut ops = Vec::with_capacity(end - i);
        for k in i..end {
            ops.push(etcdserverpb::RequestOp {
                request: Some(etcdserverpb::request_op::Request::RequestPut(
                    etcdserverpb::PutRequest {
                        key: Bytes::from(format!("oom/live/{k:06}")),
                        value: val_chunk.clone(),
                        ..Default::default()
                    },
                )),
            });
        }
        match kv
            .txn(etcdserverpb::TxnRequest {
                compare: vec![],
                success: ops,
                failure: vec![],
            })
            .await
        {
            Ok(_) => {
                live_keys_written += end - i;
            }
            Err(st) if st.code() == tonic::Code::ResourceExhausted => {
                nospace_hits += 1;
                break;
            }
            Err(e) => return Err(anyhow::anyhow!("oom-stress live key batch failed: {e}")),
        }
        i = end;
    }

    // Spot-check random live keys read back byte-for-byte from PagedIndex/ColdLog!
    for sample_idx in [
        0usize,
        live_keys_written / 2,
        live_keys_written.saturating_sub(1),
    ] {
        if sample_idx < live_keys_written {
            let r = kv
                .range(etcdserverpb::RangeRequest {
                    key: Bytes::from(format!("oom/live/{sample_idx:06}")),
                    ..Default::default()
                })
                .await?
                .into_inner();
            anyhow::ensure!(
                r.kvs.len() == 1 && r.kvs[0].value == val_chunk,
                "live key oom/live/{sample_idx:06} data mismatch under PagedIndex pressure!"
            );
        }
    }

    // 2. Oversized single request (> --max-request-bytes) MUST fail-fast with RESOURCE_EXHAUSTED!
    let oversize_payload = Bytes::from(vec![b'Z'; oversize_bytes]);
    let oversize_err = kv
        .put(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"oom/oversize"),
            value: oversize_payload,
            ..Default::default()
        })
        .await
        .err();
    let oversize_rejected = oversize_err
        .as_ref()
        .is_some_and(|st| st.code() == tonic::Code::ResourceExhausted);
    anyhow::ensure!(
        oversize_rejected,
        "expected RESOURCE_EXHAUSTED for oversized {}B request, got {:?}",
        oversize_bytes,
        oversize_err
    );

    // 3. Unbounded multi-key Range over huge dataset MUST trip byte fuse (RESOURCE_EXHAUSTED)
    //    when full live key set was written, while paginated RangeStream MUST always succeed cleanly
    //    (even if hard redline NOSPACE halted live-key insertion early)!
    let range_fuse_err = kv
        .range(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"oom/live/"),
            range_end: Bytes::from_static(b"oom/live0"),
            limit: 0,
            ..Default::default()
        })
        .await
        .err();
    let range_fuse_rejected = range_fuse_err
        .as_ref()
        .is_some_and(|st| st.code() == tonic::Code::ResourceExhausted);
    if nospace_hits == 0 {
        anyhow::ensure!(
            range_fuse_rejected,
            "expected RESOURCE_EXHAUSTED on unbounded huge Range, got {:?}",
            range_fuse_err
        );
    } else if let Some(ref st) = range_fuse_err {
        anyhow::ensure!(
            st.code() == tonic::Code::ResourceExhausted,
            "unexpected Range error during NOSPACE: {st}"
        );
    }

    let mut rs = kv
        .range_stream(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"oom/live/"),
            range_end: Bytes::from_static(b"oom/live0"),
            limit: 1200,
            ..Default::default()
        })
        .await?
        .into_inner();
    let mut streamed_keys = 0usize;
    let mut streamed_pages = 0usize;
    while let Some(page) = rs.next().await {
        let p = page?;
        if let Some(rr) = p.range_response {
            streamed_keys += rr.kvs.len();
            streamed_pages += 1;
        }
    }
    let expected_streamed = 1200.min(live_keys_written);
    let min_pages = if expected_streamed > 256 { 2 } else { 1 };
    anyhow::ensure!(
        streamed_keys == expected_streamed && streamed_pages >= min_pages,
        "RangeStream failed: streamed_keys={streamed_keys} expected={expected_streamed} pages={streamed_pages}"
    );

    // 4. Hundreds of 1 MiB Puts + concurrent streaming Maintenance.Snapshot exports!
    let snap_ch = pool[0].clone();
    let snap_handle = tokio::spawn(async move {
        let mut mc = MaintenanceClient::new(snap_ch)
            .max_encoding_message_size(max_msg)
            .max_decoding_message_size(max_msg);
        let mut ok_snaps = 0usize;
        for _ in 0..3 {
            let mut stream = mc
                .snapshot(etcdserverpb::SnapshotRequest {})
                .await?
                .into_inner();
            let mut total_bytes = 0usize;
            while let Some(chunk) = stream.next().await {
                let c = chunk?;
                total_bytes += c.blob.len();
            }
            anyhow::ensure!(total_bytes > 512, "empty snapshot stream");
            ok_snaps += 1;
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        Ok::<usize, anyhow::Error>(ok_snaps)
    });

    let large_val = Bytes::from(vec![b'B'; large_val_bytes]);
    let mut large_puts_ok = 0usize;
    for j in 0..large_puts {
        // Rotate across 8 keys so we pump ~180 MiB through RaftLog (triggering repeated byte-threshold snapshots!)
        let k = Bytes::from(format!("oom/big/{}", j % 8));
        match kv
            .put(etcdserverpb::PutRequest {
                key: k,
                value: large_val.clone(),
                ..Default::default()
            })
            .await
        {
            Ok(_) => large_puts_ok += 1,
            Err(st) if st.code() == tonic::Code::ResourceExhausted => {
                nospace_hits += 1;
                break;
            }
            Err(e) => return Err(anyhow::anyhow!("1 MiB put #{j} failed: {e}")),
        }
    }
    let snaps_ok = snap_handle.await??;

    // 5. High-concurrency large-packet storm (exceeding InFlightByteLimiter without OOM!)
    let storm_val = Bytes::from(vec![b'S'; storm_bytes]);
    let mut storm_tasks = Vec::with_capacity(storm_conns);
    for s in 0..storm_conns {
        let ch = pool[s % pool.len()].clone();
        let sv = storm_val.clone();
        storm_tasks.push(tokio::spawn(async move {
            let mut c = KvClient::new(ch)
                .max_encoding_message_size(max_msg)
                .max_decoding_message_size(max_msg);
            c.put(etcdserverpb::PutRequest {
                key: Bytes::from(format!("oom/storm/{}", s % 4)),
                value: sv,
                ..Default::default()
            })
            .await
        }));
    }
    let mut storm_ok = 0usize;
    let mut storm_rejected = 0usize;
    for h in storm_tasks {
        match h.await? {
            Ok(_) => storm_ok += 1,
            Err(st) if st.code() == tonic::Code::ResourceExhausted => {
                if st.message().contains("database space exceeded") {
                    nospace_hits += 1;
                }
                storm_rejected += 1;
            }
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "unexpected storm error (non-RESOURCE_EXHAUSTED): {e}"
                ))
            }
        }
    }

    // 6. Self-healing recovery: Delete + Compact + Defragment -> 100% writable again!
    kv.delete_range(etcdserverpb::DeleteRangeRequest {
        key: Bytes::from_static(b"oom/"),
        range_end: Bytes::from_static(b"oom0"),
        prev_kv: false,
    })
    .await?;
    let mut mc = MaintenanceClient::new(pool[0].clone())
        .max_encoding_message_size(max_msg)
        .max_decoding_message_size(max_msg);
    let cur_rev = mc
        .status(etcdserverpb::StatusRequest {})
        .await?
        .into_inner()
        .header
        .map_or(1, |h| h.revision);
    kv.compact(etcdserverpb::CompactionRequest {
        revision: cur_rev,
        physical: true,
    })
    .await?;
    mc.defragment(etcdserverpb::DefragmentRequest {}).await?;

    // Must be 100% writable after recovery!
    kv.put(etcdserverpb::PutRequest {
        key: Bytes::from_static(b"oom/post-recovery"),
        value: Bytes::from_static(b"healthy"),
        ..Default::default()
    })
    .await?;
    let got = kv
        .range(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"oom/post-recovery"),
            ..Default::default()
        })
        .await?
        .into_inner();
    anyhow::ensure!(
        got.kvs.len() == 1 && got.kvs[0].value.as_ref() == b"healthy",
        "post-recovery read mismatch"
    );

    rss_stop.store(true, Ordering::Relaxed);
    if let Some(t) = rss_task {
        let _ = t.await;
    }
    let peak_mib = peak_rss.load(Ordering::Relaxed);
    if server_pid.is_some() {
        anyhow::ensure!(
            peak_mib <= max_rss_mib,
            "server peak RSS {peak_mib} MiB exceeded strict ceiling {max_rss_mib} MiB!"
        );
    }

    println!(
        "[oom-stress] PASS! peak_rss_mib={peak_mib} (ceiling={max_rss_mib}) \
         live_keys_ok={live_keys_written} large_puts_ok={large_puts_ok} snaps_ok={snaps_ok} \
         oversize_rejected={oversize_rejected} range_fuse_rejected={range_fuse_rejected} \
         streamed_pages={streamed_pages} storm_ok={storm_ok} storm_rejected={storm_rejected} \
         nospace_hits={nospace_hits} recovered=true"
    );
    Ok(())
}
