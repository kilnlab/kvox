use super::*;
use crate::config::{PeerSpec, ServerConfig, TlsConfig, DEFAULT_TLS_RELOAD_INTERVAL_SECS};
use crate::tls::{build_tonic_client_tls, ReloadableTlsAcceptor};
use kvox_mvcc::prefix_end;
use kvox_proto::authpb;
use kvox_proto::etcdserverpb;
use kvox_proto::etcdserverpb::auth_client::AuthClient;
use kvox_proto::etcdserverpb::kv_client::KvClient;
use kvox_proto::etcdserverpb::watch_client::WatchClient;
use kvox_storage::SyncMode;
use prost::Message as ProstMessage;
use std::process::Command;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::metadata::MetadataValue;
use tonic::transport::Endpoint;
use tonic::Request;

async fn start_test_node(
    tmp: &tempfile::TempDir,
    name: &str,
    client_tls: TlsConfig,
    lease_read_enabled: bool,
) -> (
    SocketAddr,
    Arc<KvoxNode>,
    tokio_watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    let p_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind p");
    let peer_addr = p_sock.local_addr().expect("p addr");
    drop(p_sock);
    let c_sock = TcpListener::bind("127.0.0.1:0").await.expect("bind c");
    let client_addr = c_sock.local_addr().expect("c addr");
    drop(c_sock);

    let cfg = ServerConfig {
        node_id: 1,
        name: name.into(),
        cluster_id: 1,
        listen_client_addr: client_addr,
        listen_peer_addr: peer_addr,
        metrics_addr: None,
        data_dir: tmp.path().join("data"),
        peers: vec![PeerSpec {
            id: 1,
            name: name.into(),
            peer_addr: peer_addr.into(),
            client_addr: client_addr.into(),
        }],
        wal_sync_mode: SyncMode::None,
        wal_segment_size: 4 * 1024 * 1024,
        election_timeout_min_ms: 150,
        election_timeout_max_ms: 300,
        heartbeat_interval_ms: 30,
        snapshot_entries: 0,
        lease_read_enabled,
        peer_latency_ms: 0,
        quota_backend_bytes: -1,
        cold_cache_bytes: 1024 * 1024,
        cold_segment_bytes: 1024 * 1024,
        snapshot_rate_bytes_per_sec: 0,
        watch_progress_notify_interval_secs: 60,
        initial_cluster_state_existing: false,
        client_tls: client_tls.clone(),
        peer_tls: TlsConfig::default(),
        tls_reload_interval_secs: DEFAULT_TLS_RELOAD_INTERVAL_SECS,
        ..ServerConfig::default()
    };

    let acceptor = if client_tls.is_configured() {
        ReloadableTlsAcceptor::new("test-tls", client_tls, &[b"h2", b"http/1.1"]).expect("acceptor")
    } else {
        None
    };

    let (sd_tx, sd_rx) = tokio_watch::channel(false);
    let node = KvoxNode::start(cfg, sd_rx.clone()).expect("start node");
    let srv_node = Arc::clone(&node);
    let srv_sd = sd_rx.clone();
    let srv_task = tokio::spawn(async move {
        let _ = serve_h2_grpc(client_addr, srv_node, acceptor, srv_sd).await;
    });

    for _ in 0..100 {
        if node.is_leader() && TcpStream::connect(client_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(node.is_leader());
    (client_addr, node, sd_tx, srv_task)
}

#[test]
fn test_parse_grpc_timeout_spec() {
    assert_eq!(parse_grpc_timeout("1H"), Some(Duration::from_secs(3600)));
    assert_eq!(parse_grpc_timeout("2M"), Some(Duration::from_secs(120)));
    assert_eq!(parse_grpc_timeout("5S"), Some(Duration::from_secs(5)));
    assert_eq!(parse_grpc_timeout("250m"), Some(Duration::from_millis(250)));
    assert_eq!(parse_grpc_timeout("500u"), Some(Duration::from_micros(500)));
    assert_eq!(parse_grpc_timeout("999n"), Some(Duration::from_nanos(999)));
    assert_eq!(parse_grpc_timeout(""), None);
    assert_eq!(parse_grpc_timeout("S"), None);
    assert_eq!(parse_grpc_timeout("-5S"), None);
    assert_eq!(parse_grpc_timeout("10X"), None);
    assert_eq!(parse_grpc_timeout("123456789S"), None);
}

#[tokio::test]
async fn test_p0_h2_grpc_gzip_compression_and_large_flow_control() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (client_addr, _node, sd_tx, srv_task) =
        start_test_node(&tmp, "gzip-node", TlsConfig::default(), false).await;

    // Deliberately tiny 64 KiB client H2 windows to stress multi-MiB flow control + gzip!
    let ch = Endpoint::from_shared(format!("http://{client_addr}"))
        .expect("ep")
        .initial_connection_window_size(65_535)
        .initial_stream_window_size(65_535)
        .connect()
        .await
        .expect("connect");

    let mut kv = KvClient::new(ch)
        .send_compressed(CompressionEncoding::Gzip)
        .accept_compressed(CompressionEncoding::Gzip)
        .max_decoding_message_size(16 * 1024 * 1024)
        .max_encoding_message_size(16 * 1024 * 1024);

    // 3 MiB payload compressed over gzip + streamed back over 64 KiB H2 window!
    let big_val = Bytes::from(vec![b'K'; 3 * 1024 * 1024]);
    kv.put(etcdserverpb::PutRequest {
        key: Bytes::from_static(b"big/gzip"),
        value: big_val.clone(),
        ..Default::default()
    })
    .await
    .expect("gzip put 3MiB");

    let got = kv
        .range(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"big/gzip"),
            ..Default::default()
        })
        .await
        .expect("gzip range 3MiB")
        .into_inner();
    assert_eq!(got.kvs.len(), 1);
    assert_eq!(got.kvs[0].value, big_val);

    let _ = sd_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn test_p0_h2_grpc_timeout_deadline_exceeded_and_http_probes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (client_addr, _node, sd_tx, srv_task) =
        start_test_node(&tmp, "probe-node", TlsConfig::default(), false).await;

    // 1. Verify HTTP/1.1 GET probes (/health, /livez, /readyz, /version, /metrics, 404)
    for (path, expected_status, expected_substr) in [
        ("/health", "200 OK", "\"health\":\"true\""),
        ("/livez", "200 OK", "ok"),
        ("/readyz", "200 OK", "ok"),
        ("/version", "200 OK", "etcdserver"),
        ("/metrics", "200 OK", "kvox_"),
        ("/nope", "404 Not Found", "404"),
    ] {
        let mut tcp = TcpStream::connect(client_addr).await.expect("tcp connect");
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        tcp.write_all(req.as_bytes()).await.expect("write");
        let mut resp = Vec::new();
        tcp.read_to_end(&mut resp).await.expect("read");
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.contains(expected_status) && text.contains(expected_substr),
            "unexpected HTTP/1.1 response for {path}: {text}"
        );
    }

    // 2. Verify invalid `grpc-timeout` is rejected with INVALID_ARGUMENT, and short
    //    `grpc-timeout` on a hanging Watch stream terminates with DEADLINE_EXCEEDED!
    let ch = Endpoint::from_shared(format!("http://{client_addr}"))
        .expect("ep")
        .connect()
        .await
        .expect("connect");

    let mut kv = KvClient::new(ch.clone());
    let mut bad_req = Request::new(etcdserverpb::RangeRequest {
        key: Bytes::from_static(b"k"),
        ..Default::default()
    });
    bad_req
        .metadata_mut()
        .insert("grpc-timeout", MetadataValue::from_static("bogus-unit"));
    let bad_err = kv
        .range(bad_req)
        .await
        .expect_err("invalid grpc-timeout must fail");
    assert_eq!(bad_err.code(), tonic::Code::InvalidArgument);

    let mut wc = WatchClient::new(ch);
    let (_wtx, wrx) = mpsc::channel::<etcdserverpb::WatchRequest>(4);
    let mut wreq = Request::new(ReceiverStream::new(wrx));
    wreq.metadata_mut()
        .insert("grpc-timeout", MetadataValue::from_static("80m"));
    let mut stream = wc.watch(wreq).await.expect("open watch").into_inner();
    let next_res = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("watch must hit grpc-timeout promptly");
    match next_res {
        Some(Err(st)) => assert_eq!(
            st.code(),
            tonic::Code::DeadlineExceeded,
            "expected DEADLINE_EXCEEDED, got {st:?}"
        ),
        other => panic!("expected DEADLINE_EXCEEDED error on timed-out watch, got {other:?}"),
    }

    let _ = sd_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn test_p0_h2_adversarial_malformed_frames_and_rapid_reset_resilience() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (client_addr, _node, sd_tx, srv_task) =
        start_test_node(&tmp, "adv-node", TlsConfig::default(), false).await;

    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

    // Attack 1: Rapid Reset (CVE-2023-44487) burst — 400 HEADERS + immediate RST_STREAM frames
    {
        let mut tcp = TcpStream::connect(client_addr).await.expect("connect");
        let _ = tcp.write_all(preface).await;
        // Empty client SETTINGS frame
        let _ = tcp.write_all(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0]).await;
        let mut burst = Vec::new();
        for i in 0..400u32 {
            let sid = 1 + i * 2;
            // Minimal indexed HEADERS (POST /etcdserverpb.KV/Range) + END_HEADERS
            let hpack_block: [u8; 2] = [0x83, 0x86];
            burst.extend_from_slice(&[0, 0, hpack_block.len() as u8, 0x01, 0x04]);
            burst.extend_from_slice(&sid.to_be_bytes());
            burst.extend_from_slice(&hpack_block);
            // Immediate RST_STREAM (CANCEL = 8)
            burst.extend_from_slice(&[0, 0, 4, 0x03, 0x00]);
            burst.extend_from_slice(&sid.to_be_bytes());
            burst.extend_from_slice(&8u32.to_be_bytes());
        }
        let _ = tcp.write_all(&burst).await;
        let _ = tcp.shutdown().await;
    }

    // Attack 2: Malformed HPACK dynamic table size update exceeding SETTINGS_HEADER_TABLE_SIZE
    // + zero-byte CONTINUATION flood
    {
        let mut tcp = TcpStream::connect(client_addr).await.expect("connect");
        let _ = tcp.write_all(preface).await;
        let _ = tcp.write_all(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0]).await;
        // Dynamic table size update to 999999 (> default 4096)
        let bad_hpack = [0x3f, 0xe0, 0x84, 0x3d];
        let mut pkt = vec![0, 0, bad_hpack.len() as u8, 0x01, 0x04, 0, 0, 0, 1];
        pkt.extend_from_slice(&bad_hpack);
        let _ = tcp.write_all(&pkt).await;
        let _ = tcp.shutdown().await;
    }

    // Attack 3: Oversized frame (> MAX_FRAME_SIZE) + invalid WINDOW_UPDATE(0)
    {
        let mut tcp = TcpStream::connect(client_addr).await.expect("connect");
        let _ = tcp.write_all(preface).await;
        let _ = tcp.write_all(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0]).await;
        // WINDOW_UPDATE increment 0 (protocol error)
        let _ = tcp
            .write_all(&[0, 0, 4, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0, 0])
            .await;
        let _ = tcp.shutdown().await;
    }

    // Attack 4: Slowloris partial HTTP/1.1 header (stays open without CRLFCRLF)
    let _slowloris = {
        let mut tcp = TcpStream::connect(client_addr).await.expect("connect");
        let _ = tcp.write_all(b"GET /health HTTP/1.1\r\nX-Slow: ").await;
        tcp
    };

    // Server MUST remain 100% healthy and serve legitimate gRPC Put/Range immediately!
    let ch = Endpoint::from_shared(format!("http://{client_addr}"))
        .expect("ep")
        .connect()
        .await
        .expect("legit connect after attacks");
    let mut kv = KvClient::new(ch);
    kv.put(etcdserverpb::PutRequest {
        key: Bytes::from_static(b"after-attack"),
        value: Bytes::from_static(b"alive"),
        ..Default::default()
    })
    .await
    .expect("put after attacks");
    let got = kv
        .range(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"after-attack"),
            ..Default::default()
        })
        .await
        .expect("range after attacks")
        .into_inner();
    assert_eq!(got.kvs[0].value.as_ref(), b"alive");

    let _ = sd_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn test_auth_rbac_bearer_token_over_h2_grpc() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (client_addr, node, sd_tx, srv_task) =
        start_test_node(&tmp, "auth-node", TlsConfig::default(), true).await;

    let ch = Endpoint::from_shared(format!("http://{client_addr}"))
        .expect("ep")
        .connect()
        .await
        .expect("connect");
    let mut auth = AuthClient::new(ch.clone());
    let mut kv = KvClient::new(ch);

    // 1. Auth disabled by default -> unauthenticated Put/Range works!
    assert!(!node.is_auth_enabled());
    kv.put(etcdserverpb::PutRequest {
        key: Bytes::from_static(b"pub/k1"),
        value: Bytes::from_static(b"v1"),
        ..Default::default()
    })
    .await
    .expect("unauth put while disabled");

    // 2. Bootstrap root user + root role + enable Auth.
    auth.user_add(etcdserverpb::AuthUserAddRequest {
        name: "root".into(),
        password: "root-secret".into(),
        ..Default::default()
    })
    .await
    .expect("add root");
    auth.role_add(etcdserverpb::AuthRoleAddRequest {
        name: "root".into(),
    })
    .await
    .expect("add root role");
    auth.user_grant_role(etcdserverpb::AuthUserGrantRoleRequest {
        user: "root".into(),
        role: "root".into(),
    })
    .await
    .expect("grant root role");
    auth.auth_enable(etcdserverpb::AuthEnableRequest {})
        .await
        .expect("auth enable");
    assert!(node.is_auth_enabled());

    // 3. Unauthenticated Range MUST fail with Unauthenticated!
    let err = kv
        .range(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"pub/k1"),
            ..Default::default()
        })
        .await
        .expect_err("unauth range must fail");
    assert_eq!(err.code(), tonic::Code::Unauthenticated);

    // 4. Authenticate as root and create limited user `alice` on prefix `app/`.
    let root_tok = auth
        .authenticate(etcdserverpb::AuthenticateRequest {
            name: "root".into(),
            password: "root-secret".into(),
        })
        .await
        .expect("auth root")
        .into_inner()
        .token;

    fn with_bearer<T>(msg: T, tok: &str, use_bearer: bool) -> Request<T> {
        let mut req = Request::new(msg);
        if use_bearer {
            req.metadata_mut().insert(
                "authorization",
                MetadataValue::try_from(format!("Bearer {tok}")).expect("hdr"),
            );
        } else {
            req.metadata_mut()
                .insert("token", MetadataValue::try_from(tok).expect("hdr"));
        }
        req
    }

    auth.user_add(with_bearer(
        etcdserverpb::AuthUserAddRequest {
            name: "alice".into(),
            password: "alice-pw".into(),
            ..Default::default()
        },
        &root_tok,
        true,
    ))
    .await
    .expect("add alice");
    auth.role_add(with_bearer(
        etcdserverpb::AuthRoleAddRequest {
            name: "app-rw".into(),
        },
        &root_tok,
        true,
    ))
    .await
    .expect("add app-rw");
    auth.role_grant_permission(with_bearer(
        etcdserverpb::AuthRoleGrantPermissionRequest {
            name: "app-rw".into(),
            perm: Some(authpb::Permission {
                perm_type: authpb::permission::Type::Readwrite as i32,
                key: Bytes::from_static(b"app/"),
                range_end: Bytes::from_static(b"app0"),
            }),
        },
        &root_tok,
        true,
    ))
    .await
    .expect("grant perm");
    auth.user_grant_role(with_bearer(
        etcdserverpb::AuthUserGrantRoleRequest {
            user: "alice".into(),
            role: "app-rw".into(),
        },
        &root_tok,
        true,
    ))
    .await
    .expect("grant role");

    let alice_tok = auth
        .authenticate(etcdserverpb::AuthenticateRequest {
            name: "alice".into(),
            password: "alice-pw".into(),
        })
        .await
        .expect("auth alice")
        .into_inner()
        .token;

    // 5. Alice can Put & Range under `app/` using BOTH `Authorization: Bearer` AND `token` header!
    kv.put(with_bearer(
        etcdserverpb::PutRequest {
            key: Bytes::from_static(b"app/hello"),
            value: Bytes::from_static(b"world"),
            ..Default::default()
        },
        &alice_tok,
        true,
    ))
    .await
    .expect("alice put app/hello");

    let got = kv
        .range(with_bearer(
            etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"app/hello"),
                ..Default::default()
            },
            &alice_tok,
            false,
        ))
        .await
        .expect("alice get app/hello")
        .into_inner();
    assert_eq!(got.kvs[0].value.as_ref(), b"world");

    // 6. Alice CANNOT read or write outside `app/` -> PermissionDenied!
    let denied = kv
        .range(with_bearer(
            etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"pub/k1"),
                ..Default::default()
            },
            &alice_tok,
            true,
        ))
        .await
        .expect_err("alice must be denied pub/k1");
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);

    // 7. Delete alice -> token immediately invalidated!
    auth.user_delete(with_bearer(
        etcdserverpb::AuthUserDeleteRequest {
            name: "alice".into(),
        },
        &root_tok,
        false,
    ))
    .await
    .expect("delete alice");
    let revoked = kv
        .range(with_bearer(
            etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"app/hello"),
                ..Default::default()
            },
            &alice_tok,
            true,
        ))
        .await
        .expect_err("deleted user token must be rejected");
    assert_eq!(revoked.code(), tonic::Code::Unauthenticated);

    // 8. Disable Auth -> unauthenticated path immediately resumes!
    auth.auth_disable(with_bearer(
        etcdserverpb::AuthDisableRequest {},
        &root_tok,
        true,
    ))
    .await
    .expect("auth disable");
    assert!(!node.is_auth_enabled());
    let ok_after = kv
        .range(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"app/hello"),
            ..Default::default()
        })
        .await
        .expect("unauth range after disable")
        .into_inner();
    assert_eq!(ok_after.kvs[0].value.as_ref(), b"world");

    let _ = sd_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn test_e2e_h2_watch_slow_consumer_zero_drop_and_compact_cancel() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (client_addr, node, sd_tx, srv_task) =
        start_test_node(&tmp, "watch-bp-node", TlsConfig::default(), true).await;

    // Standard 64 KiB HTTP/2 flow-control window on the slow watcher connection so blocking
    // client reads exerts genuine RFC 7540 TCP/H2 flow-control backpressure!
    let watch_ch = Endpoint::from_shared(format!("http://{client_addr}"))
        .expect("ep")
        .initial_connection_window_size(65_535)
        .initial_stream_window_size(65_535)
        .connect()
        .await
        .expect("watch connect");
    let write_ch = Endpoint::from_shared(format!("http://{client_addr}"))
        .expect("ep")
        .connect()
        .await
        .expect("write connect");

    let mut wc = WatchClient::new(watch_ch);
    let mut kv = KvClient::new(write_ch);

    // --- Part 1: Block client consumption across 2,200 Puts -> zero dropped events! ---
    let (req_tx, req_rx) = mpsc::channel(8);
    req_tx
        .send(etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::from_static(b"bp/"),
                    range_end: prefix_end(b"bp/"),
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("send create");
    let mut stream = wc
        .watch(ReceiverStream::new(req_rx))
        .await
        .expect("watch")
        .into_inner();
    let created = stream
        .next()
        .await
        .expect("created msg")
        .expect("created ok");
    assert!(created.created);

    let total_puts = 2_200usize;
    let pad = "P".repeat(900);
    for i in 1..=total_puts {
        kv.put(etcdserverpb::PutRequest {
            key: Bytes::from(format!("bp/item-{:04}", i % 100)),
            value: Bytes::from(format!("{i:05}:{pad}")),
            ..Default::default()
        })
        .await
        .expect("put");
    }

    for _ in 0..50 {
        if node.watch_hub.unsynced_count() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        node.watch_hub.unsynced_count() >= 1,
        "slow watcher must be demoted to unsynced under H2 flow-control backpressure"
    );

    let mut got_seq = Vec::with_capacity(total_puts);
    let mut prev_rev = 0i64;
    while got_seq.len() < total_puts {
        let resp = tokio::time::timeout(Duration::from_secs(15), stream.next())
            .await
            .expect("watch recv timeout")
            .expect("stream open")
            .expect("resp ok");
        assert!(!resp.canceled, "unexpected cancel during catchup");
        for ev in resp.events {
            let kv_pb = ev.kv.expect("kv");
            assert!(
                kv_pb.mod_revision > prev_rev,
                "revisions must be strictly increasing"
            );
            prev_rev = kv_pb.mod_revision;
            let s = std::str::from_utf8(&kv_pb.value).expect("utf8");
            let num: usize = s[..5].parse().expect("seq prefix");
            got_seq.push(num);
        }
    }
    for (idx, &seq) in got_seq.iter().enumerate() {
        assert_eq!(seq, idx + 1, "missing or out-of-order event at index {idx}");
    }
    for _ in 0..50 {
        if node.watch_hub.unsynced_count() == 0 && node.watch_hub.slow_recoveries_total() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(node.watch_hub.unsynced_count(), 0);
    assert!(node.watch_hub.slow_recoveries_total() >= 1);

    // --- Part 2: Slow watcher overtaken by Compact -> receives exact compact_revision cancel! ---
    let mut last_rev = 0i64;
    for i in 1..=1_500usize {
        let pr = kv
            .put(etcdserverpb::PutRequest {
                key: Bytes::from(format!("bp/comp-{:04}", i % 50)),
                value: Bytes::from(format!("{i:05}:{pad}")),
                ..Default::default()
            })
            .await
            .expect("put comp")
            .into_inner();
        last_rev = pr.header.expect("hdr").revision;
    }
    for _ in 0..50 {
        if node.watch_hub.unsynced_count() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(node.watch_hub.unsynced_count() >= 1);

    let compact_rev = last_rev - 5;
    kv.compact(etcdserverpb::CompactionRequest {
        revision: compact_rev,
        physical: false,
    })
    .await
    .expect("compact");

    let mut saw_compact_cancel = false;
    for _ in 0..2_000 {
        let resp = tokio::time::timeout(Duration::from_secs(10), stream.next())
            .await
            .expect("cancel recv timeout")
            .expect("stream open")
            .expect("resp ok");
        if resp.canceled {
            assert_eq!(resp.compact_revision, compact_rev);
            saw_compact_cancel = true;
            break;
        }
    }
    assert!(
        saw_compact_cancel,
        "slow watcher overtaken by Compact must receive compact_revision cancellation"
    );

    drop(req_tx);
    drop(stream);
    let _ = sd_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn test_mtls_client_cert_cn_auto_rbac_without_bearer_token() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ext_file = tmp.path().join("ext.cnf");
    std::fs::write(
        &ext_file,
        "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth,clientAuth\n",
    )
    .expect("write ext");
    let run_ssl = |args: &[&str]| {
        let out = Command::new("openssl")
            .args(args)
            .output()
            .expect("run openssl");
        assert!(
            out.status.success(),
            "openssl failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let p = |path: &std::path::Path| path.to_str().expect("utf8").to_string();

    let ca_key = tmp.path().join("ca.key");
    let ca_crt = tmp.path().join("ca.crt");
    let srv_key = tmp.path().join("srv.key");
    let srv_csr = tmp.path().join("srv.csr");
    let srv_crt = tmp.path().join("srv.crt");
    let root_key = tmp.path().join("root.key");
    let root_csr = tmp.path().join("root.csr");
    let root_crt = tmp.path().join("root.crt");
    let alice_key = tmp.path().join("alice.key");
    let alice_csr = tmp.path().join("alice.csr");
    let alice_crt = tmp.path().join("alice.crt");
    let ghost_key = tmp.path().join("ghost.key");
    let ghost_csr = tmp.path().join("ghost.csr");
    let ghost_crt = tmp.path().join("ghost.crt");

    run_ssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        &p(&ca_key),
        "-out",
        &p(&ca_crt),
        "-days",
        "1",
        "-subj",
        "/CN=kvox-rbac-ca",
    ]);
    for (cn, k, csr, crt) in [
        ("127.0.0.1", &srv_key, &srv_csr, &srv_crt),
        ("root", &root_key, &root_csr, &root_crt),
        ("alice", &alice_key, &alice_csr, &alice_crt),
        ("ghost", &ghost_key, &ghost_csr, &ghost_crt),
    ] {
        run_ssl(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &p(k),
            "-out",
            &p(csr),
            "-subj",
            &format!("/CN={cn}"),
        ]);
        run_ssl(&[
            "x509",
            "-req",
            "-in",
            &p(csr),
            "-CA",
            &p(&ca_crt),
            "-CAkey",
            &p(&ca_key),
            "-CAcreateserial",
            "-out",
            &p(crt),
            "-days",
            "1",
            "-extfile",
            &p(&ext_file),
        ]);
    }

    let srv_tls = TlsConfig {
        cert_file: Some(srv_crt),
        key_file: Some(srv_key),
        trusted_ca_file: Some(ca_crt.clone()),
        client_cert_auth: true,
    };
    let (client_addr, _node, sd_tx, srv_task) =
        start_test_node(&tmp, "mtls-rbac-node", srv_tls, true).await;

    let connect_as = |cert: std::path::PathBuf, key: std::path::PathBuf| {
        let ca = ca_crt.clone();
        async move {
            let tcfg = TlsConfig {
                cert_file: Some(cert),
                key_file: Some(key),
                trusted_ca_file: Some(ca),
                client_cert_auth: false,
            };
            let client_tls = build_tonic_client_tls(&tcfg, "127.0.0.1")
                .expect("tls")
                .expect("some");
            Endpoint::from_shared(format!("https://{client_addr}"))
                .expect("ep")
                .tls_config(client_tls)
                .expect("tls_config")
                .connect()
                .await
                .expect("connect")
        }
    };

    let root_ch = connect_as(root_crt, root_key).await;
    let mut root_auth = AuthClient::new(root_ch.clone());
    let mut root_kv = KvClient::new(root_ch);

    root_kv
        .put(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"secret/top"),
            value: Bytes::from_static(b"classified"),
            ..Default::default()
        })
        .await
        .expect("seed secret");

    root_auth
        .user_add(etcdserverpb::AuthUserAddRequest {
            name: "root".into(),
            password: "rpw".into(),
            ..Default::default()
        })
        .await
        .expect("add root");
    root_auth
        .role_add(etcdserverpb::AuthRoleAddRequest {
            name: "root".into(),
        })
        .await
        .expect("add root role");
    root_auth
        .user_grant_role(etcdserverpb::AuthUserGrantRoleRequest {
            user: "root".into(),
            role: "root".into(),
        })
        .await
        .expect("grant root");
    root_auth
        .role_add(etcdserverpb::AuthRoleAddRequest {
            name: "app-role".into(),
        })
        .await
        .expect("add app-role");
    root_auth
        .role_grant_permission(etcdserverpb::AuthRoleGrantPermissionRequest {
            name: "app-role".into(),
            perm: Some(authpb::Permission {
                perm_type: authpb::permission::Type::Readwrite as i32,
                key: Bytes::from_static(b"app/"),
                range_end: Bytes::from_static(b"app0"),
            }),
        })
        .await
        .expect("grant perm");
    root_auth
        .user_add(etcdserverpb::AuthUserAddRequest {
            name: "alice".into(),
            options: Some(authpb::UserAddOptions { no_password: true }),
            ..Default::default()
        })
        .await
        .expect("add alice");
    root_auth
        .user_grant_role(etcdserverpb::AuthUserGrantRoleRequest {
            user: "alice".into(),
            role: "app-role".into(),
        })
        .await
        .expect("grant alice");
    root_auth
        .auth_enable(etcdserverpb::AuthEnableRequest {})
        .await
        .expect("auth enable");

    let alice_ch = connect_as(alice_crt, alice_key).await;
    let mut alice_kv = KvClient::new(alice_ch);
    alice_kv
        .put(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"app/k1"),
            value: Bytes::from_static(b"mtls-cn-ok"),
            ..Default::default()
        })
        .await
        .expect("alice mTLS CN put app/k1");
    let got = alice_kv
        .range(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"app/k1"),
            ..Default::default()
        })
        .await
        .expect("alice mTLS CN get app/k1")
        .into_inner();
    assert_eq!(got.kvs[0].value.as_ref(), b"mtls-cn-ok");

    let denied_get = alice_kv
        .range(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"secret/top"),
            ..Default::default()
        })
        .await
        .expect_err("alice must be denied secret/top");
    assert_eq!(denied_get.code(), tonic::Code::PermissionDenied);

    let denied_put = alice_kv
        .put(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"secret/pwn"),
            value: Bytes::from_static(b"no"),
            ..Default::default()
        })
        .await
        .expect_err("alice must be denied put secret/pwn");
    assert_eq!(denied_put.code(), tonic::Code::PermissionDenied);

    let ghost_ch = connect_as(ghost_crt, ghost_key).await;
    let mut ghost_kv = KvClient::new(ghost_ch);
    let ghost_err = ghost_kv
        .range(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"app/k1"),
            ..Default::default()
        })
        .await
        .expect_err("unknown CN ghost must be rejected");
    assert_eq!(ghost_err.code(), tonic::Code::Unauthenticated);

    let _ = sd_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn test_p1_range_stream_rpc_proto_chunk_contract() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (addr, _node, sd_tx, srv_task) =
        start_test_node(&tmp, "rs-node", TlsConfig::default(), false).await;

    let ch = Endpoint::from_shared(format!("http://{addr}"))
        .expect("ep")
        .connect()
        .await
        .expect("connect");
    let mut kv = KvClient::new(ch);

    // Insert 600 keys (> PAGE_SIZE=512 so RangeStream MUST produce >= 2 chunks).
    for i in 0..600u32 {
        kv.put(etcdserverpb::PutRequest {
            key: Bytes::from(format!("rs/{i:04}")),
            value: Bytes::from(format!("val-{i:04}")),
            ..Default::default()
        })
        .await
        .expect("put");
    }

    // 1. Full stream (no limit): intermediate chunks have header=None, count=0, more=false;
    //    final chunk has header=Some, count=600, more=false.
    let mut stream = kv
        .range_stream(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"rs/"),
            range_end: prefix_end(b"rs/"),
            ..Default::default()
        })
        .await
        .expect("range_stream")
        .into_inner();
    let mut chunks = Vec::new();
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk").range_response.expect("resp"));
    }
    assert!(
        chunks.len() >= 2,
        "600 keys must stream across >= 2 chunks, got {}",
        chunks.len()
    );
    let mut total_kvs = 0usize;
    for (idx, c) in chunks.iter().enumerate() {
        total_kvs += c.kvs.len();
        if idx + 1 < chunks.len() {
            assert!(c.header.is_none(), "intermediate chunk must omit header");
            assert_eq!(c.count, 0, "intermediate chunk must have count=0");
            assert!(!c.more, "intermediate chunk must have more=false");
        } else {
            assert!(c.header.is_some(), "final chunk must carry header");
            assert_eq!(c.count, 600, "final chunk must carry total count");
            assert!(!c.more, "unbounded stream final chunk must have more=false");
        }
    }
    assert_eq!(total_kvs, 600);

    // 2. Bounded stream (limit=550 < 600): final chunk MUST report more=true and 550 kvs!
    let mut stream2 = kv
        .range_stream(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"rs/"),
            range_end: prefix_end(b"rs/"),
            limit: 550,
            ..Default::default()
        })
        .await
        .expect("range_stream limit")
        .into_inner();
    let mut chunks2 = Vec::new();
    while let Some(item) = stream2.next().await {
        chunks2.push(item.expect("chunk").range_response.expect("resp"));
    }
    assert!(chunks2.len() >= 2);
    let delivered: usize = chunks2.iter().map(|c| c.kvs.len()).sum();
    assert_eq!(delivered, 550);
    let last = chunks2.last().expect("last chunk");
    assert!(last.header.is_some());
    assert!(
        last.more,
        "limit=550 with 600 matching keys must set more=true"
    );

    let _ = sd_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn test_p1_watch_hasleader_validation_and_portable_snap_replay() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (addr, node, sd_tx, srv_task) =
        start_test_node(&tmp, "w-node", TlsConfig::default(), false).await;

    let ch = Endpoint::from_shared(format!("http://{addr}"))
        .expect("ep")
        .connect()
        .await
        .expect("connect");
    let mut kv = KvClient::new(ch.clone());
    let mut watch = WatchClient::new(ch.clone());

    let p1 = kv
        .put(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"w/k1"),
            value: Bytes::from_static(b"v1"),
            ..Default::default()
        })
        .await
        .expect("put 1")
        .into_inner();
    let rev1 = p1.header.expect("hdr").revision;
    kv.put(etcdserverpb::PutRequest {
        key: Bytes::from_static(b"w/k2"),
        value: Bytes::from_static(b"v2"),
        ..Default::default()
    })
    .await
    .expect("put 2");

    // 1. Portable snapshot (`MVCS`) restore MUST rebuild `rev_events` so historical Watch
    //    replays uncompacted events rather than silently returning empty!
    let snap = node.mvcc.snapshot_bytes();
    let tmp2 = tempfile::tempdir().expect("tempdir2");
    let (addr2, node2, sd_tx2, srv_task2) =
        start_test_node(&tmp2, "w-restored", TlsConfig::default(), false).await;
    node2.mvcc.restore_snapshot(&snap).expect("restore MVCS");
    let ch2 = Endpoint::from_shared(format!("http://{addr2}"))
        .expect("ep2")
        .connect()
        .await
        .expect("connect2");
    let mut w2 = WatchClient::new(ch2);
    let (tx2, rx2) = mpsc::channel(8);
    tx2.send(etcdserverpb::WatchRequest {
        request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
            etcdserverpb::WatchCreateRequest {
                key: Bytes::from_static(b"w/"),
                range_end: prefix_end(b"w/"),
                start_revision: rev1,
                ..Default::default()
            },
        )),
    })
    .await
    .expect("send create");
    let mut st2 = w2
        .watch(ReceiverStream::new(rx2))
        .await
        .expect("watch2")
        .into_inner();
    let created = st2.next().await.expect("created").expect("ok");
    assert!(created.created && !created.canceled);
    let mut replayed = Vec::new();
    while replayed.len() < 2 {
        let msg = tokio::time::timeout(Duration::from_secs(2), st2.next())
            .await
            .expect("replay timeout")
            .expect("item")
            .expect("ok");
        for ev in msg.events {
            replayed.push(ev.kv.expect("kv").key);
        }
    }
    assert_eq!(
        replayed,
        vec![Bytes::from_static(b"w/k1"), Bytes::from_static(b"w/k2")]
    );
    drop(tx2);
    let _ = sd_tx2.send(true);
    let _ = srv_task2.await;

    // 2. Watch validation: negative start_revision, inverted range, duplicate explicit watch_id,
    //    and monotonic ProgressRequest.
    let (w_tx, w_rx) = mpsc::channel(16);
    let mut req = Request::new(ReceiverStream::new(w_rx));
    req.metadata_mut()
        .insert("hasleader", MetadataValue::from_static("true"));
    let mut stream = watch.watch(req).await.expect("watch").into_inner();

    // Negative start_revision -> canceled watch_id = -1.
    w_tx.send(etcdserverpb::WatchRequest {
        request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
            etcdserverpb::WatchCreateRequest {
                key: Bytes::from_static(b"w/a"),
                start_revision: -5,
                ..Default::default()
            },
        )),
    })
    .await
    .expect("send neg");
    let neg = stream.next().await.expect("neg").expect("ok");
    assert!(neg.canceled && neg.watch_id == -1);

    // Inverted range -> canceled watch_id = -1.
    w_tx.send(etcdserverpb::WatchRequest {
        request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
            etcdserverpb::WatchCreateRequest {
                key: Bytes::from_static(b"z"),
                range_end: Bytes::from_static(b"a"),
                ..Default::default()
            },
        )),
    })
    .await
    .expect("send inv");
    let inv = stream.next().await.expect("inv").expect("ok");
    assert!(inv.canceled && inv.watch_id == -1);

    // Explicit watch_id = 77 succeeds, duplicate explicit watch_id = 77 is rejected without leaking!
    w_tx.send(etcdserverpb::WatchRequest {
        request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
            etcdserverpb::WatchCreateRequest {
                key: Bytes::from_static(b"w/"),
                range_end: prefix_end(b"w/"),
                watch_id: 77,
                ..Default::default()
            },
        )),
    })
    .await
    .expect("send 77");
    let ok77 = stream.next().await.expect("ok77").expect("ok");
    assert!(ok77.created && !ok77.canceled && ok77.watch_id == 77);

    w_tx.send(etcdserverpb::WatchRequest {
        request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
            etcdserverpb::WatchCreateRequest {
                key: Bytes::from_static(b"w/"),
                range_end: prefix_end(b"w/"),
                watch_id: 77,
                ..Default::default()
            },
        )),
    })
    .await
    .expect("send dup 77");
    let dup77 = stream.next().await.expect("dup77").expect("ok");
    assert!(dup77.canceled && dup77.watch_id == -1);

    // ProgressRequest returns monotonic revision on watch_id 77.
    w_tx.send(etcdserverpb::WatchRequest {
        request_union: Some(etcdserverpb::watch_request::RequestUnion::ProgressRequest(
            etcdserverpb::WatchProgressRequest {},
        )),
    })
    .await
    .expect("send prog");
    let prog = stream.next().await.expect("prog").expect("ok");
    assert_eq!(prog.watch_id, 77);
    assert!(prog.events.is_empty() && !prog.canceled);
    assert!(prog.header.expect("hdr").revision > rev1);

    // 3. Simulate leader loss on a no-leader 2-node cluster (peer 2 offline): `hasleader: true`
    //    MUST reject unary Range AND terminate active Watch streams with Unavailable("etcdserver: no leader")!
    let tmp_nl = tempfile::tempdir().expect("tempdir nl");
    let p1_sock = TcpListener::bind("127.0.0.1:0").await.expect("p1");
    let p1_addr = p1_sock.local_addr().expect("a");
    drop(p1_sock);
    let c1_sock = TcpListener::bind("127.0.0.1:0").await.expect("c1");
    let c1_addr = c1_sock.local_addr().expect("a");
    drop(c1_sock);
    let p2_sock = TcpListener::bind("127.0.0.1:0").await.expect("p2");
    let p2_addr = p2_sock.local_addr().expect("a");
    drop(p2_sock);
    let c2_sock = TcpListener::bind("127.0.0.1:0").await.expect("c2");
    let c2_addr = c2_sock.local_addr().expect("a");
    drop(c2_sock);
    let cfg_nl = ServerConfig {
        node_id: 1,
        name: "nl-1".into(),
        cluster_id: 9,
        listen_client_addr: c1_addr,
        listen_peer_addr: p1_addr,
        data_dir: tmp_nl.path().to_path_buf(),
        peers: vec![
            PeerSpec {
                id: 1,
                name: "nl-1".into(),
                peer_addr: p1_addr.into(),
                client_addr: c1_addr.into(),
            },
            PeerSpec {
                id: 2,
                name: "nl-2".into(),
                peer_addr: p2_addr.into(),
                client_addr: c2_addr.into(),
            },
        ],
        wal_sync_mode: SyncMode::None,
        ..ServerConfig::default()
    };
    let (nl_sd_tx, nl_sd_rx) = tokio_watch::channel(false);
    let nl_node = KvoxNode::start(cfg_nl, nl_sd_rx.clone()).expect("start nl");
    let nl_srv = tokio::spawn({
        let n = Arc::clone(&nl_node);
        async move {
            let _ = serve_h2_grpc(c1_addr, n, None, nl_sd_rx).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let nl_ch = Endpoint::from_shared(format!("http://{c1_addr}"))
        .expect("ep")
        .connect()
        .await
        .expect("connect nl");
    let mut nl_kv = KvClient::new(nl_ch.clone());
    let mut r_req = Request::new(etcdserverpb::RangeRequest {
        key: Bytes::from_static(b"k"),
        serializable: true,
        ..Default::default()
    });
    r_req
        .metadata_mut()
        .insert("hasleader", MetadataValue::from_static("true"));
    let r_err = nl_kv
        .range(r_req)
        .await
        .expect_err("hasleader:true must fail when no leader");
    assert_eq!(r_err.code(), tonic::Code::Unavailable);
    assert!(r_err.message().contains("no leader"));

    let mut nl_watch = WatchClient::new(nl_ch);
    let (_ntx, nrx) = mpsc::channel::<etcdserverpb::WatchRequest>(4);
    let mut w_req = Request::new(ReceiverStream::new(nrx));
    w_req
        .metadata_mut()
        .insert("hasleader", MetadataValue::from_static("true"));
    let w_err = nl_watch
        .watch(w_req)
        .await
        .expect_err("hasleader:true watch must fail when no leader");
    assert_eq!(w_err.code(), tonic::Code::Unavailable);

    // 4. Real 2-node quorum loss: open an active `hasleader: true` Watch on a healthy 2-node
    //    leader, then kill peer 2 so `CheckQuorum` strips leadership -> Watch MUST disconnect
    //    automatically with `Unavailable("etcdserver: no leader")`!
    let tmp_q1 = tempfile::tempdir().expect("q1");
    let tmp_q2 = tempfile::tempdir().expect("q2");
    let mut qaddrs = Vec::new();
    for _ in 0..4 {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        qaddrs.push(l.local_addr().expect("addr"));
        drop(l);
    }
    let (qp1, qc1, qp2, qc2) = (qaddrs[0], qaddrs[1], qaddrs[2], qaddrs[3]);
    let qpeers = vec![
        PeerSpec {
            id: 1,
            name: "q1".into(),
            peer_addr: qp1.into(),
            client_addr: qc1.into(),
        },
        PeerSpec {
            id: 2,
            name: "q2".into(),
            peer_addr: qp2.into(),
            client_addr: qc2.into(),
        },
    ];
    let (qsd1_tx, qsd1_rx) = tokio_watch::channel(false);
    let (qsd2_tx, qsd2_rx) = tokio_watch::channel(false);
    let qn1 = KvoxNode::start(
        ServerConfig {
            node_id: 1,
            name: "q1".into(),
            cluster_id: 88,
            listen_client_addr: qc1,
            listen_peer_addr: qp1,
            data_dir: tmp_q1.path().to_path_buf(),
            peers: qpeers.clone(),
            wal_sync_mode: SyncMode::None,
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            heartbeat_interval_ms: 30,
            ..ServerConfig::default()
        },
        qsd1_rx.clone(),
    )
    .expect("qn1");
    let qn2 = KvoxNode::start(
        ServerConfig {
            node_id: 2,
            name: "q2".into(),
            cluster_id: 88,
            listen_client_addr: qc2,
            listen_peer_addr: qp2,
            data_dir: tmp_q2.path().to_path_buf(),
            peers: qpeers,
            wal_sync_mode: SyncMode::None,
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            heartbeat_interval_ms: 30,
            ..ServerConfig::default()
        },
        qsd2_rx.clone(),
    )
    .expect("qn2");
    let qs1 = tokio::spawn({
        let n = Arc::clone(&qn1);
        async move {
            let _ = serve_h2_grpc(qc1, n, None, qsd1_rx).await;
        }
    });
    let qs2 = tokio::spawn({
        let n = Arc::clone(&qn2);
        async move {
            let _ = serve_h2_grpc(qc2, n, None, qsd2_rx).await;
        }
    });
    let mut q_leader_addr = None;
    let mut kill_peer_tx = None;
    for _ in 0..100 {
        if qn1.is_leader() && qn1.shared.term_ready.load(Ordering::Acquire) {
            q_leader_addr = Some(qc1);
            kill_peer_tx = Some(qsd2_tx.clone());
            break;
        }
        if qn2.is_leader() && qn2.shared.term_ready.load(Ordering::Acquire) {
            q_leader_addr = Some(qc2);
            kill_peer_tx = Some(qsd1_tx.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let q_leader_addr = q_leader_addr.expect("2-node cluster must elect leader");
    let q_ch = Endpoint::from_shared(format!("http://{q_leader_addr}"))
        .expect("ep")
        .connect()
        .await
        .expect("connect q leader");
    let mut q_watch = WatchClient::new(q_ch);
    let (qw_tx, qw_rx) = mpsc::channel(8);
    let mut qw_req = Request::new(ReceiverStream::new(qw_rx));
    qw_req
        .metadata_mut()
        .insert("hasleader", MetadataValue::from_static("true"));
    let mut qw_stream = q_watch
        .watch(qw_req)
        .await
        .expect("open q watch")
        .into_inner();
    qw_tx
        .send(etcdserverpb::WatchRequest {
            request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
                etcdserverpb::WatchCreateRequest {
                    key: Bytes::from_static(b"q/"),
                    range_end: prefix_end(b"q/"),
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("create q watch");
    let q_created = qw_stream.next().await.expect("q created").expect("ok");
    assert!(q_created.created && !q_created.canceled);

    // Kill follower -> CheckQuorum loses quorum -> leader steps down -> Watch disconnects!
    let _ = kill_peer_tx.expect("kill tx").send(true);
    let err_item = tokio::time::timeout(Duration::from_secs(4), qw_stream.next())
        .await
        .expect("watch must terminate on real quorum loss")
        .expect("stream item");
    let st = err_item.expect_err("expected Unavailable status on leader loss");
    assert_eq!(st.code(), tonic::Code::Unavailable);
    assert!(st.message().contains("no leader"));

    drop(qw_tx);
    let _ = qsd1_tx.send(true);
    let _ = qsd2_tx.send(true);
    let _ = qs1.await;
    let _ = qs2.await;
    drop(w_tx);
    let _ = nl_sd_tx.send(true);
    let _ = nl_srv.await;
    let _ = sd_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn test_p1_learner_guard_health_lock_election_and_member_url_validation() {
    use kvox_proto::etcdserverpb::cluster_client::ClusterClient;
    use kvox_proto::etcdserverpb::lease_client::LeaseClient;
    use kvox_proto::etcdserverpb::maintenance_client::MaintenanceClient;
    use kvox_proto::healthpb::health_client::HealthClient;
    use kvox_proto::v3electionpb::election_client::ElectionClient;
    use kvox_proto::v3lockpb::lock_client::LockClient;

    let tmp = tempfile::tempdir().expect("tempdir");
    let (addr, _node, sd_tx, srv_task) =
        start_test_node(&tmp, "aux-node", TlsConfig::default(), false).await;
    let ch = Endpoint::from_shared(format!("http://{addr}"))
        .expect("ep")
        .connect()
        .await
        .expect("connect");

    // 1. grpc.health.v1.Health (Check + Watch)
    let mut health = HealthClient::new(ch.clone());
    let h = health
        .check(kvox_proto::healthpb::HealthCheckRequest {
            service: String::new(),
        })
        .await
        .expect("health check")
        .into_inner();
    assert_eq!(
        h.status,
        kvox_proto::healthpb::health_check_response::ServingStatus::Serving as i32
    );
    let mut hw = health
        .watch(kvox_proto::healthpb::HealthCheckRequest {
            service: String::new(),
        })
        .await
        .expect("health watch")
        .into_inner();
    let hw0 = hw.next().await.expect("hw0").expect("ok");
    assert_eq!(
        hw0.status,
        kvox_proto::healthpb::health_check_response::ServingStatus::Serving as i32
    );

    // 2. v3lockpb.Lock (contention & Unlock handoff)
    let mut lease = LeaseClient::new(ch.clone());
    let l1 = lease
        .lease_grant(etcdserverpb::LeaseGrantRequest { ttl: 30, id: 0 })
        .await
        .expect("lease 1")
        .into_inner()
        .id;
    let l2 = lease
        .lease_grant(etcdserverpb::LeaseGrantRequest { ttl: 30, id: 0 })
        .await
        .expect("lease 2")
        .into_inner()
        .id;
    let mut lock = LockClient::new(ch.clone());
    let locked1 = lock
        .lock(kvox_proto::v3lockpb::LockRequest {
            name: Bytes::from_static(b"my-mutex"),
            lease: l1,
        })
        .await
        .expect("lock 1")
        .into_inner();
    assert!(locked1.key.starts_with(b"my-mutex/"));

    let mut lock2_client = LockClient::new(ch.clone());
    let waiter = tokio::spawn(async move {
        lock2_client
            .lock(kvox_proto::v3lockpb::LockRequest {
                name: Bytes::from_static(b"my-mutex"),
                lease: l2,
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(!waiter.is_finished(), "lock 2 must block while lock 1 held");

    lock.unlock(kvox_proto::v3lockpb::UnlockRequest { key: locked1.key })
        .await
        .expect("unlock 1");
    let locked2 = tokio::time::timeout(Duration::from_secs(3), waiter)
        .await
        .expect("lock 2 timeout")
        .expect("join")
        .expect("lock 2 ok")
        .into_inner();
    assert!(locked2.key.starts_with(b"my-mutex/"));
    lock.unlock(kvox_proto::v3lockpb::UnlockRequest { key: locked2.key })
        .await
        .expect("unlock 2");

    // 3. v3electionpb.Election (Leader -> Campaign -> Proclaim -> Observe -> Resign)
    let mut elec = ElectionClient::new(ch.clone());
    let no_l = elec
        .leader(kvox_proto::v3electionpb::LeaderRequest {
            name: Bytes::from_static(b"ctrl-elec"),
        })
        .await
        .expect_err("no leader initially");
    assert!(no_l.message().contains("no leader"));

    let c1 = elec
        .campaign(kvox_proto::v3electionpb::CampaignRequest {
            name: Bytes::from_static(b"ctrl-elec"),
            lease: l1,
            value: Bytes::from_static(b"cand-1"),
        })
        .await
        .expect("campaign 1")
        .into_inner();
    let leader_key = c1.leader.expect("leader key");
    let cur = elec
        .leader(kvox_proto::v3electionpb::LeaderRequest {
            name: Bytes::from_static(b"ctrl-elec"),
        })
        .await
        .expect("leader")
        .into_inner();
    assert_eq!(cur.kv.expect("kv").value.as_ref(), b"cand-1");

    let mut obs = elec
        .observe(kvox_proto::v3electionpb::LeaderRequest {
            name: Bytes::from_static(b"ctrl-elec"),
        })
        .await
        .expect("observe")
        .into_inner();
    let obs1 = obs.next().await.expect("obs1").expect("ok");
    assert_eq!(obs1.kv.expect("kv").value.as_ref(), b"cand-1");

    elec.proclaim(kvox_proto::v3electionpb::ProclaimRequest {
        leader: Some(leader_key.clone()),
        value: Bytes::from_static(b"cand-1-v2"),
    })
    .await
    .expect("proclaim");
    let obs2 = tokio::time::timeout(Duration::from_secs(2), obs.next())
        .await
        .expect("obs2 timeout")
        .expect("obs2")
        .expect("ok");
    assert_eq!(obs2.kv.expect("kv").value.as_ref(), b"cand-1-v2");

    elec.resign(kvox_proto::v3electionpb::ResignRequest {
        leader: Some(leader_key),
    })
    .await
    .expect("resign");
    assert!(elec
        .leader(kvox_proto::v3electionpb::LeaderRequest {
            name: Bytes::from_static(b"ctrl-elec"),
        })
        .await
        .is_err());

    // 4. MemberAdd URL validation: reject invalid schemes/ports, accept valid DNS URL!
    let mut cluster = ClusterClient::new(ch.clone());
    for bad in [
        "not-a-url",
        "ftp://127.0.0.1:2380",
        "127.0.0.1:2380",
        "http://127.0.0.1:0",
        "http://bad host:2380",
    ] {
        let err = cluster
            .member_add(etcdserverpb::MemberAddRequest {
                peer_ur_ls: vec![bad.into()],
                is_learner: true,
            })
            .await
            .expect_err("bad peer URL must be rejected");
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "url={bad}");
    }
    let added = cluster
        .member_add(etcdserverpb::MemberAddRequest {
            peer_ur_ls: vec!["https://kvox-3.kvox-headless.default.svc:2380".into()],
            is_learner: true,
        })
        .await
        .expect("valid DNS peer URL must be accepted")
        .into_inner();
    assert!(added.member.expect("member").is_learner);

    // 5. NotSupportedForLearner enforcement on a real Learner node!
    let tmp_l = tempfile::tempdir().expect("tempdir learner");
    let lp_sock = TcpListener::bind("127.0.0.1:0").await.expect("lp");
    let lp_addr = lp_sock.local_addr().expect("a");
    drop(lp_sock);
    let lc_sock = TcpListener::bind("127.0.0.1:0").await.expect("lc");
    let lc_addr = lc_sock.local_addr().expect("a");
    drop(lc_sock);
    let lcfg = ServerConfig {
        node_id: 99,
        name: "learner-99".into(),
        cluster_id: 1,
        listen_client_addr: lc_addr,
        listen_peer_addr: lp_addr,
        data_dir: tmp_l.path().to_path_buf(),
        peers: vec![PeerSpec {
            id: 99,
            name: "learner-99".into(),
            peer_addr: lp_addr.into(),
            client_addr: lc_addr.into(),
        }],
        initial_cluster_state_existing: true,
        wal_sync_mode: SyncMode::None,
        ..ServerConfig::default()
    };
    let (lsd_tx, lsd_rx) = tokio_watch::channel(false);
    let lnode = KvoxNode::start(lcfg, lsd_rx.clone()).expect("start learner");
    assert!(lnode.is_learner());
    let lsrv = tokio::spawn({
        let n = Arc::clone(&lnode);
        async move {
            let _ = serve_h2_grpc(lc_addr, n, None, lsd_rx).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    let lch = Endpoint::from_shared(format!("http://{lc_addr}"))
        .expect("ep")
        .connect()
        .await
        .expect("connect learner");

    // Allowed on Learner: Status, Range(serializable=true), Health.Check.
    let mut lmaint = MaintenanceClient::new(lch.clone());
    let st = lmaint
        .status(etcdserverpb::StatusRequest {})
        .await
        .expect("learner Status allowed")
        .into_inner();
    assert!(st.is_learner);
    let mut lkv = KvClient::new(lch.clone());
    lkv.range(etcdserverpb::RangeRequest {
        key: Bytes::from_static(b"k"),
        serializable: true,
        ..Default::default()
    })
    .await
    .expect("learner serializable Range allowed");
    HealthClient::new(lch.clone())
        .check(kvox_proto::healthpb::HealthCheckRequest {
            service: String::new(),
        })
        .await
        .expect("learner Health.Check allowed");

    // Rejected on Learner: linearizable Range, Put, LeaseGrant, MemberList, Lock!
    let lin_err = lkv
        .range(etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"k"),
            serializable: false,
            ..Default::default()
        })
        .await
        .expect_err("learner linearizable Range rejected");
    assert_eq!(lin_err.code(), tonic::Code::FailedPrecondition);
    assert!(lin_err.message().contains("learner"));

    let put_err = lkv
        .put(etcdserverpb::PutRequest {
            key: Bytes::from_static(b"k"),
            value: Bytes::from_static(b"v"),
            ..Default::default()
        })
        .await
        .expect_err("learner Put rejected");
    assert_eq!(put_err.code(), tonic::Code::FailedPrecondition);

    let lg_err = LeaseClient::new(lch.clone())
        .lease_grant(etcdserverpb::LeaseGrantRequest { ttl: 10, id: 0 })
        .await
        .expect_err("learner LeaseGrant rejected");
    assert_eq!(lg_err.code(), tonic::Code::FailedPrecondition);

    let ml_err = ClusterClient::new(lch.clone())
        .member_list(etcdserverpb::MemberListRequest {
            linearizable: false,
        })
        .await
        .expect_err("learner MemberList rejected");
    assert_eq!(ml_err.code(), tonic::Code::FailedPrecondition);

    let lk_err = LockClient::new(lch)
        .lock(kvox_proto::v3lockpb::LockRequest {
            name: Bytes::from_static(b"x"),
            lease: 1,
        })
        .await
        .expect_err("learner Lock rejected");
    assert_eq!(lk_err.code(), tonic::Code::FailedPrecondition);

    let _ = lsd_tx.send(true);
    let _ = lsrv.await;
    let _ = sd_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn test_p1_remove_leader_safe_handoff_in_2node_cluster() {
    use kvox_proto::etcdserverpb::cluster_client::ClusterClient;

    let tmp1 = tempfile::tempdir().expect("t1");
    let tmp2 = tempfile::tempdir().expect("t2");
    let mut addrs = Vec::new();
    for _ in 0..4 {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        addrs.push(l.local_addr().expect("addr"));
        drop(l);
    }
    let (p1, c1, p2, c2) = (addrs[0], addrs[1], addrs[2], addrs[3]);
    let peers = vec![
        PeerSpec {
            id: 1,
            name: "n1".into(),
            peer_addr: p1.into(),
            client_addr: c1.into(),
        },
        PeerSpec {
            id: 2,
            name: "n2".into(),
            peer_addr: p2.into(),
            client_addr: c2.into(),
        },
    ];

    let (sd1_tx, sd1_rx) = tokio_watch::channel(false);
    let (sd2_tx, sd2_rx) = tokio_watch::channel(false);
    let n1 = KvoxNode::start(
        ServerConfig {
            node_id: 1,
            name: "n1".into(),
            cluster_id: 77,
            listen_client_addr: c1,
            listen_peer_addr: p1,
            data_dir: tmp1.path().to_path_buf(),
            peers: peers.clone(),
            wal_sync_mode: SyncMode::None,
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            heartbeat_interval_ms: 30,
            ..ServerConfig::default()
        },
        sd1_rx.clone(),
    )
    .expect("n1");
    let n2 = KvoxNode::start(
        ServerConfig {
            node_id: 2,
            name: "n2".into(),
            cluster_id: 77,
            listen_client_addr: c2,
            listen_peer_addr: p2,
            data_dir: tmp2.path().to_path_buf(),
            peers,
            wal_sync_mode: SyncMode::None,
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            heartbeat_interval_ms: 30,
            ..ServerConfig::default()
        },
        sd2_rx.clone(),
    )
    .expect("n2");

    let s1 = tokio::spawn({
        let n = Arc::clone(&n1);
        async move {
            let _ = serve_h2_grpc(c1, n, None, sd1_rx).await;
        }
    });
    let s2 = tokio::spawn({
        let n = Arc::clone(&n2);
        async move {
            let _ = serve_h2_grpc(c2, n, None, sd2_rx).await;
        }
    });

    let mut leader_id = 0u64;
    for _ in 0..100 {
        if n1.is_leader() && n1.shared.term_ready.load(Ordering::Acquire) {
            leader_id = 1;
            break;
        }
        if n2.is_leader() && n2.shared.term_ready.load(Ordering::Acquire) {
            leader_id = 2;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        leader_id == 1 || leader_id == 2,
        "2-node cluster must elect leader"
    );
    // Allow heartbeats to settle so both voters are confirmed active.
    tokio::time::sleep(Duration::from_millis(120)).await;

    let (leader_addr, survivor_addr) = if leader_id == 1 { (c1, c2) } else { (c2, c1) };
    let lch = Endpoint::from_shared(format!("http://{leader_addr}"))
        .expect("ep")
        .connect()
        .await
        .expect("connect leader");
    let mut cluster = ClusterClient::new(lch);

    // Removing the LEADER directly on a 2-node cluster MUST safely transfer leadership first
    // and complete 2 -> 1 without stalling!
    let rem_resp = tokio::time::timeout(
        Duration::from_secs(5),
        cluster.member_remove(etcdserverpb::MemberRemoveRequest { id: leader_id }),
    )
    .await
    .expect("MemberRemove(leader) must not stall")
    .expect("MemberRemove(leader) must succeed")
    .into_inner();
    assert_eq!(rem_resp.members.len(), 1);
    assert_ne!(rem_resp.members[0].id, leader_id);

    // Surviving 1-node cluster MUST continue serving linearizable writes!
    let sch = Endpoint::from_shared(format!("http://{survivor_addr}"))
        .expect("ep")
        .connect()
        .await
        .expect("connect survivor");
    let mut skv = KvClient::new(sch);
    skv.put(etcdserverpb::PutRequest {
        key: Bytes::from_static(b"after-shrink"),
        value: Bytes::from_static(b"alive"),
        ..Default::default()
    })
    .await
    .expect("put on surviving 1-node cluster");

    let _ = sd1_tx.send(true);
    let _ = sd2_tx.send(true);
    let _ = s1.await;
    let _ = s2.await;
}

#[test]
fn test_zero_alloc_proto_encoders_match_prost_byte_exact() {
    let cid = 0x1234_5678_9abc_def0u64;
    let mid = 3u64;
    let term = 7u64;
    let kv = StoredKv {
        key: Bytes::from_static(b"bench/key/0001"),
        value: Bytes::from_static(b"hello-world-payload"),
        create_revision: 12,
        mod_revision: 45,
        version: 3,
        lease: 99,
    };
    let hdr = etcdserverpb::ResponseHeader {
        cluster_id: cid,
        member_id: mid,
        revision: 45,
        raft_term: term,
    };
    let mut buf = BytesMut::new();

    // 1. RangeResponse (single present, full + keys_only + absent)
    for (present, keys_only) in [(true, false), (true, true), (false, false)] {
        let f = encode_range_single_grpc_frame(
            cid,
            mid,
            45,
            term,
            present.then_some(&kv),
            keys_only,
            &mut buf,
        );
        let expected_msg = etcdserverpb::RangeResponse {
            header: Some(hdr),
            kvs: if present {
                vec![kv.to_proto(keys_only)]
            } else {
                Vec::new()
            },
            more: false,
            count: i64::from(present),
        };
        let expected = expected_msg.encode_to_vec();
        assert_eq!(f[0], 0);
        assert_eq!(
            u32::from_be_bytes([f[1], f[2], f[3], f[4]]) as usize,
            expected.len()
        );
        assert_eq!(&f[5..], expected.as_slice());
    }

    // 2. RangeOutput (multi-kv + more=true + count)
    let rout = RangeOutput {
        revision: 45,
        kvs: vec![kv.clone()],
        more: true,
        count: 42,
    };
    let f = encode_range_output_grpc_frame(cid, mid, term, &rout, false, &mut buf);
    let exp = etcdserverpb::RangeResponse {
        header: Some(hdr),
        kvs: vec![kv.to_proto(false)],
        more: true,
        count: 42,
    }
    .encode_to_vec();
    assert_eq!(&f[5..], exp.as_slice());

    // 3. PutOutput (with & without prev_kv)
    for prev in [None, Some(kv.clone())] {
        let pout = PutOutput {
            revision: 45,
            prev_kv: prev.clone(),
        };
        let f = encode_put_output_grpc_frame(cid, mid, term, &pout, &mut buf);
        let exp = etcdserverpb::PutResponse {
            header: Some(hdr),
            prev_kv: prev.map(|p| p.to_proto(false)),
        }
        .encode_to_vec();
        assert_eq!(&f[5..], exp.as_slice());
    }

    // 4. DeleteRangeOutput
    let dout = DeleteRangeOutput {
        revision: 45,
        deleted: 2,
        prev_kvs: vec![kv.clone()],
    };
    let f = encode_delete_output_grpc_frame(cid, mid, term, &dout, &mut buf);
    let exp = etcdserverpb::DeleteRangeResponse {
        header: Some(hdr),
        deleted: 2,
        prev_kvs: vec![kv.to_proto(false)],
    }
    .encode_to_vec();
    assert_eq!(&f[5..], exp.as_slice());

    // 5. TxnOutput (nested + mixed ops)
    let tout = TxnOutput {
        revision: 45,
        succeeded: true,
        responses: vec![
            TxnOpResult::Range(rout),
            TxnOpResult::Put(PutOutput {
                revision: 45,
                prev_kv: Some(kv.clone()),
            }),
            TxnOpResult::DeleteRange(dout),
            TxnOpResult::Txn(TxnOutput {
                revision: 45,
                succeeded: false,
                responses: vec![],
            }),
        ],
    };
    let f = encode_txn_output_grpc_frame(cid, mid, term, &tout, &mut buf);
    let decoded = etcdserverpb::TxnResponse::decode(&f[5..]).expect("decode TxnResponse");
    assert!(decoded.succeeded);
    assert_eq!(decoded.responses.len(), 4);
    assert_eq!(decoded.header, Some(hdr));
}

#[test]
fn test_parse_simple_range_payload_exact_parity() {
    let simple = etcdserverpb::RangeRequest {
        key: Bytes::from_static(b"/registry/pods/default/nginx"),
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(
        parse_simple_range_payload(&simple),
        Some((&b"/registry/pods/default/nginx"[..], false, false))
    );

    let with_flags = etcdserverpb::RangeRequest {
        key: Bytes::from_static(b"k1"),
        serializable: true,
        keys_only: true,
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(
        parse_simple_range_payload(&with_flags),
        Some((&b"k1"[..], true, true))
    );

    // Single-key requests with non-negative `limit` (such as kube-apiserver GET with limit=1)
    // produce byte-identical output and use the zero-alloc fast path.
    for lim in [0i64, 1, 10] {
        let req = etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"a"),
            limit: lim,
            ..Default::default()
        };
        let wire = req.encode_to_vec();
        assert_eq!(
            parse_simple_range_payload(&wire),
            Some((b"a".as_slice(), false, false))
        );
    }

    // Complex queries MUST return None to trigger canonical prost decode.
    for complex in [
        etcdserverpb::RangeRequest::default(),
        etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"a"),
            range_end: Bytes::from_static(b"z"),
            ..Default::default()
        },
        etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"a"),
            revision: 5,
            ..Default::default()
        },
        etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"a"),
            count_only: true,
            ..Default::default()
        },
        etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"a"),
            limit: -1,
            ..Default::default()
        },
        etcdserverpb::RangeRequest {
            key: Bytes::from_static(b"a"),
            min_mod_revision: 2,
            ..Default::default()
        },
    ] {
        let wire = complex.encode_to_vec();
        assert_eq!(parse_simple_range_payload(&wire), None);
    }
    // Truncated wire must return None cleanly.
    assert_eq!(parse_simple_range_payload(&[0x0a, 0x10, b'a']), None);
}

#[test]
fn test_r16_encode_range_slices_into_matches_prost_byte_exact() {
    let cid = 0x1234_5678_9abc_def0;
    let mid = 3;
    let term = 7;
    let rev = 250;
    let hdr = etcdserverpb::ResponseHeader {
        cluster_id: cid,
        member_id: mid,
        revision: rev,
        raft_term: term,
    };

    let keys: Vec<Vec<u8>> = (0..50)
        .map(|i| format!("/registry/configmaps/bench/cm-{i:03}").into_bytes())
        .collect();
    let vals: Vec<Vec<u8>> = (0..50)
        .map(|i| format!("val-{i:03}-{}", "v".repeat(64)).into_bytes())
        .collect();
    let slices: Vec<kvox_mvcc::KvSliceRef<'_>> = (0..50)
        .map(|i| kvox_mvcc::KvSliceRef {
            key: &keys[i],
            value: &vals[i],
            create_revision: (i + 1) as i64,
            mod_revision: (i + 10) as i64,
            version: (i % 4 + 1) as i64,
            lease: if i % 5 == 0 { (i + 100) as i64 } else { 0 },
        })
        .collect();

    let mut buf = BytesMut::new();
    for (keys_only, more, count, sub) in [
        (false, false, 0i64, &slices[..0]),
        (false, true, 250i64, &slices[..]),
        (true, true, 250i64, &slices[..10]),
    ] {
        buf.clear();
        encode_range_slices_into(cid, mid, term, rev, sub, more, count, keys_only, &mut buf);
        let expected = etcdserverpb::RangeResponse {
            header: Some(hdr),
            kvs: sub
                .iter()
                .map(|s| kvox_proto::mvccpb::KeyValue {
                    key: Bytes::copy_from_slice(s.key),
                    value: if keys_only {
                        Bytes::new()
                    } else {
                        Bytes::copy_from_slice(s.value)
                    },
                    create_revision: s.create_revision,
                    mod_revision: s.mod_revision,
                    version: s.version,
                    lease: s.lease,
                })
                .collect(),
            more,
            count,
        }
        .encode_to_vec();
        assert_eq!(buf[0], 0, "gRPC frame must be uncompressed");
        assert_eq!(
            u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize,
            expected.len()
        );
        assert_eq!(
            &buf[5..],
            expected.as_slice(),
            "encode_range_slices_into wire mismatch (keys_only={keys_only}, len={})",
            sub.len()
        );
    }
}

#[tokio::test]
async fn test_r16_auth_enabled_follower_read_index_and_peer_forward_linearizable_rbac() {
    async fn free_addr() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let a = l.local_addr().expect("addr");
        drop(l);
        a
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let p1 = free_addr().await;
    let c1 = free_addr().await;
    let p2 = free_addr().await;
    let c2 = free_addr().await;
    let p3 = free_addr().await;
    let c3 = free_addr().await;
    let peers = vec![
        PeerSpec {
            id: 1,
            name: "n1".into(),
            peer_addr: p1.into(),
            client_addr: c1.into(),
        },
        PeerSpec {
            id: 2,
            name: "n2".into(),
            peer_addr: p2.into(),
            client_addr: c2.into(),
        },
        PeerSpec {
            id: 3,
            name: "n3".into(),
            peer_addr: p3.into(),
            client_addr: c3.into(),
        },
    ];

    let mut nodes = Vec::new();
    let mut sd_txs = Vec::new();
    let mut srv_tasks = Vec::new();
    let addrs = [c1, c2, c3];
    for (idx, (id, pa, ca)) in [(1u64, p1, c1), (2, p2, c2), (3, p3, c3)]
        .into_iter()
        .enumerate()
    {
        let (sd_tx, sd_rx) = tokio_watch::channel(false);
        let node = KvoxNode::start(
            ServerConfig {
                node_id: id,
                name: format!("n{id}"),
                cluster_id: 0x2026_0600,
                listen_peer_addr: pa,
                listen_client_addr: ca,
                metrics_addr: None,
                data_dir: tmp.path().join(format!("n{id}")),
                peers: peers.clone(),
                wal_sync_mode: SyncMode::None,
                lease_read_enabled: false,
                ..ServerConfig::default()
            },
            sd_rx.clone(),
        )
        .expect("start node");
        let n = Arc::clone(&node);
        let t = tokio::spawn(async move {
            let _ = serve_h2_grpc(ca, n, None, sd_rx).await;
        });
        nodes.push((id, addrs[idx], node));
        sd_txs.push(sd_tx);
        srv_tasks.push(t);
    }

    // Wait for leader election and term readiness + peer capability handshake.
    let mut leader_idx = None;
    for _ in 0..150 {
        if let Some(pos) = nodes
            .iter()
            .position(|(_, _, n)| n.is_leader() && n.shared.term_ready.load(Ordering::Acquire))
        {
            let followers_ready = nodes
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != pos)
                .all(|(_, (_, _, n))| n.can_follower_read_index() && n.can_peer_forward_writes());
            if followers_ready {
                leader_idx = Some(pos);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let leader_idx = leader_idx.expect("3-node cluster must elect leader and negotiate R16 caps");
    let follower_idx = (leader_idx + 1) % 3;
    let leader_addr = nodes[leader_idx].1;
    let follower_addr = nodes[follower_idx].1;
    let follower_node = Arc::clone(&nodes[follower_idx].2);

    let l_ch = Endpoint::from_shared(format!("http://{leader_addr}"))
        .expect("ep")
        .connect()
        .await
        .expect("connect leader");
    let f_ch = Endpoint::from_shared(format!("http://{follower_addr}"))
        .expect("ep")
        .connect()
        .await
        .expect("connect follower");
    let mut l_auth = AuthClient::new(l_ch.clone());
    let mut l_kv = KvClient::new(l_ch);
    let mut f_kv = KvClient::new(f_ch);

    fn with_tok<T>(msg: T, tok: &str) -> Request<T> {
        let mut req = Request::new(msg);
        req.metadata_mut().insert(
            "authorization",
            MetadataValue::try_from(format!("Bearer {tok}")).expect("hdr"),
        );
        req
    }

    // Bootstrap root + alice (read/write on `app/`) and enable Auth.
    l_auth
        .user_add(etcdserverpb::AuthUserAddRequest {
            name: "root".into(),
            password: "root-pw".into(),
            ..Default::default()
        })
        .await
        .expect("add root");
    l_auth
        .role_add(etcdserverpb::AuthRoleAddRequest {
            name: "root".into(),
        })
        .await
        .expect("add root role");
    l_auth
        .user_grant_role(etcdserverpb::AuthUserGrantRoleRequest {
            user: "root".into(),
            role: "root".into(),
        })
        .await
        .expect("grant root");
    l_auth
        .auth_enable(etcdserverpb::AuthEnableRequest {})
        .await
        .expect("enable auth");

    let root_tok = l_auth
        .authenticate(etcdserverpb::AuthenticateRequest {
            name: "root".into(),
            password: "root-pw".into(),
        })
        .await
        .expect("auth root")
        .into_inner()
        .token;

    l_auth
        .user_add(with_tok(
            etcdserverpb::AuthUserAddRequest {
                name: "alice".into(),
                password: "alice-pw".into(),
                ..Default::default()
            },
            &root_tok,
        ))
        .await
        .expect("add alice");
    l_auth
        .role_add(with_tok(
            etcdserverpb::AuthRoleAddRequest {
                name: "app-rw".into(),
            },
            &root_tok,
        ))
        .await
        .expect("add role");
    l_auth
        .role_grant_permission(with_tok(
            etcdserverpb::AuthRoleGrantPermissionRequest {
                name: "app-rw".into(),
                perm: Some(kvox_proto::authpb::Permission {
                    perm_type: kvox_proto::authpb::permission::Type::Readwrite as i32,
                    key: Bytes::from_static(b"app/"),
                    range_end: prefix_end(b"app/"),
                }),
            },
            &root_tok,
        ))
        .await
        .expect("grant perm");
    l_auth
        .user_grant_role(with_tok(
            etcdserverpb::AuthUserGrantRoleRequest {
                user: "alice".into(),
                role: "app-rw".into(),
            },
            &root_tok,
        ))
        .await
        .expect("grant alice role");

    let alice_tok = l_auth
        .authenticate(etcdserverpb::AuthenticateRequest {
            name: "alice".into(),
            password: "alice-pw".into(),
        })
        .await
        .expect("auth alice")
        .into_inner()
        .token;

    // Seed secret key as root on leader.
    l_kv.put(with_tok(
        etcdserverpb::PutRequest {
            key: Bytes::from_static(b"secret/k"),
            value: Bytes::from_static(b"top-secret"),
            ..Default::default()
        },
        &root_tok,
    ))
    .await
    .expect("seed secret");

    // Wait briefly for follower to apply auth enable & role grant.
    for _ in 0..80 {
        if follower_node.is_auth_enabled() && follower_node.mvcc.auth_revision() >= 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 1. Authorized Put & Range directly on FOLLOWER -> MUST use binary PeerForward + local ReadIndex!
    f_kv.put(with_tok(
        etcdserverpb::PutRequest {
            key: Bytes::from_static(b"app/k1"),
            value: Bytes::from_static(b"v1"),
            ..Default::default()
        },
        &alice_tok,
    ))
    .await
    .expect("alice put on follower");

    let got = f_kv
        .range(with_tok(
            etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"app/k1"),
                ..Default::default()
            },
            &alice_tok,
        ))
        .await
        .expect("alice linearizable range on follower")
        .into_inner();
    assert_eq!(got.kvs.len(), 1);
    assert_eq!(got.kvs[0].value.as_ref(), b"v1");

    // 2. Unauthorized key on FOLLOWER MUST be denied immediately.
    let err = f_kv
        .range(with_tok(
            etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"secret/k"),
                ..Default::default()
            },
            &alice_tok,
        ))
        .await
        .expect_err("alice must not read secret/k on follower");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    // 3. Revoke alice's permission on LEADER -> subsequent Follower Range & Put MUST immediately
    //    return PermissionDenied (strict linearizable RBAC re-check after applied_index >= read_index
    //    and Leader auth_rev guard on PeerForward)!
    l_auth
        .role_revoke_permission(with_tok(
            etcdserverpb::AuthRoleRevokePermissionRequest {
                role: "app-rw".into(),
                key: Bytes::from_static(b"app/"),
                range_end: prefix_end(b"app/"),
            },
            &root_tok,
        ))
        .await
        .expect("revoke perm on leader");

    let err_r = f_kv
        .range(with_tok(
            etcdserverpb::RangeRequest {
                key: Bytes::from_static(b"app/k1"),
                ..Default::default()
            },
            &alice_tok,
        ))
        .await
        .expect_err("revoked alice Range on follower MUST fail linearizably");
    assert_eq!(err_r.code(), tonic::Code::PermissionDenied);

    let err_w = f_kv
        .put(with_tok(
            etcdserverpb::PutRequest {
                key: Bytes::from_static(b"app/k2"),
                value: Bytes::from_static(b"v2"),
                ..Default::default()
            },
            &alice_tok,
        ))
        .await
        .expect_err("revoked alice Put on follower MUST fail linearizably");
    assert_eq!(err_w.code(), tonic::Code::PermissionDenied);

    // 4. Verify R16 Follower ReadIndex & binary PeerForward counters incremented on follower!
    //    Wait briefly for the h2core connection's idle metrics flush.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let prom = follower_node
        .metrics
        .render_prometheus(&kvox_storage::WalMetrics::default());
    assert!(
        follower_node
            .metrics
            .follower_read_index_total
            .load(Ordering::Relaxed)
            >= 1,
        "expected follower_read_index_total >= 1"
    );
    assert!(
        follower_node
            .metrics
            .peer_forward_writes_total
            .load(Ordering::Relaxed)
            >= 1,
        "expected peer_forward_writes_total >= 1"
    );
    assert!(prom.contains("kvox_follower_read_index_total"));
    assert!(prom.contains("kvox_peer_forward_writes_total"));
    assert!(prom.contains("kvox_h2_active_connections"));

    for tx in sd_txs {
        let _ = tx.send(true);
    }
    for t in srv_tasks {
        let _ = t.await;
    }
}
