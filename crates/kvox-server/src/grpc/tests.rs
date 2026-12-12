use super::*;
use crate::config::{PeerSpec, ServerConfig};
use bytes::Bytes;
use futures::StreamExt;
use kvox_proto::etcdserverpb::watch_client::WatchClient;
use kvox_proto::etcdserverpb::watch_server::WatchServer;
use std::net::{SocketAddr, TcpListener};
use tokio::sync::watch as tokio_watch;

fn free_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    l.local_addr().expect("local addr")
}

fn req_with_token<T>(msg: T, token: &str) -> Request<T> {
    let mut r = Request::new(msg);
    r.metadata_mut().insert(
        "token",
        MetadataValue::try_from(token).expect("valid token"),
    );
    r
}

#[tokio::test]
async fn test_p0_rbac_exhaustive_enforcement_and_auth_hardening() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer_addr = free_addr();
    let client_addr = free_addr();
    let (sd_tx, sd_rx) = tokio_watch::channel(false);

    let cfg = ServerConfig {
        node_id: 1,
        name: "n1".into(),
        cluster_id: 1,
        data_dir: dir.path().to_path_buf(),
        listen_client_addr: client_addr,
        listen_peer_addr: peer_addr,
        advertise_client_urls: vec![format!("http://{client_addr}")],
        advertise_peer_urls: vec![format!("http://{peer_addr}")],
        peers: vec![PeerSpec {
            id: 1,
            name: "n1".into(),
            peer_addr: peer_addr.into(),
            client_addr: client_addr.into(),
        }],
        wal_sync_mode: kvox_storage::SyncMode::None,
        wal_segment_size: 4 * 1024 * 1024,
        election_timeout_min_ms: 150,
        election_timeout_max_ms: 300,
        heartbeat_interval_ms: 30,
        enable_curp: true,
        ..ServerConfig::default()
    };

    let node = KvoxNode::start(cfg, sd_rx).expect("start node");
    for _ in 0..100 {
        if node.is_leader() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(node.is_leader());

    let svc = GrpcService::new(Arc::clone(&node));

    // 1. Seed root + pre-hashed user (`pbkdf2-sha256:`), write-only user (`writer`), and app user (`alice`).
    svc.user_add(Request::new(etcdserverpb::AuthUserAddRequest {
        name: "root".into(),
        password: "rootpass".into(),
        ..Default::default()
    }))
    .await
    .expect("add root");
    svc.role_add(Request::new(etcdserverpb::AuthRoleAddRequest {
        name: "root".into(),
    }))
    .await
    .expect("add root role");
    svc.user_grant_role(Request::new(etcdserverpb::AuthUserGrantRoleRequest {
        user: "root".into(),
        role: "root".into(),
    }))
    .await
    .expect("grant root");

    // Pre-hashed password with valid `pbkdf2-sha256:` prefix must be accepted; bogus `"v1:"` rejected!
    let valid_hash = GrpcService::hash_plaintext_password("prehashed-secret");
    assert!(valid_hash.starts_with("pbkdf2-sha256:"));
    svc.user_add(Request::new(etcdserverpb::AuthUserAddRequest {
        name: "alice".into(),
        hashed_password: valid_hash,
        ..Default::default()
    }))
    .await
    .expect("pre-hashed pbkdf2-sha256 password must be accepted");

    let bad_hash = svc
        .user_add(Request::new(etcdserverpb::AuthUserAddRequest {
            name: "badhash".into(),
            hashed_password: "v1:legacy-bogus".into(),
            ..Default::default()
        }))
        .await;
    assert!(
        bad_hash.is_err(),
        "invalid hashed_password prefix must be rejected"
    );

    svc.role_add(Request::new(etcdserverpb::AuthRoleAddRequest {
        name: "app-rw".into(),
    }))
    .await
    .expect("add app-rw");
    svc.role_grant_permission(Request::new(etcdserverpb::AuthRoleGrantPermissionRequest {
        name: "app-rw".into(),
        perm: Some(kvox_proto::authpb::Permission {
            perm_type: kvox_proto::authpb::permission::Type::Readwrite as i32,
            key: b"/app/".to_vec().into(),
            range_end: b"/app0".to_vec().into(),
        }),
    }))
    .await
    .expect("grant /app/ rw");
    svc.user_grant_role(Request::new(etcdserverpb::AuthUserGrantRoleRequest {
        user: "alice".into(),
        role: "app-rw".into(),
    }))
    .await
    .expect("grant alice app-rw");

    // Write-only user on `/app/` (to verify `prev_kv=true` requires READ!)
    svc.user_add(Request::new(etcdserverpb::AuthUserAddRequest {
        name: "writer".into(),
        password: "wpass".into(),
        ..Default::default()
    }))
    .await
    .expect("add writer");
    svc.role_add(Request::new(etcdserverpb::AuthRoleAddRequest {
        name: "app-wo".into(),
    }))
    .await
    .expect("add app-wo");
    svc.role_grant_permission(Request::new(etcdserverpb::AuthRoleGrantPermissionRequest {
        name: "app-wo".into(),
        perm: Some(kvox_proto::authpb::Permission {
            perm_type: kvox_proto::authpb::permission::Type::Write as i32,
            key: b"/app/".to_vec().into(),
            range_end: b"/app0".to_vec().into(),
        }),
    }))
    .await
    .expect("grant /app/ write-only");
    svc.user_grant_role(Request::new(etcdserverpb::AuthUserGrantRoleRequest {
        user: "writer".into(),
        role: "app-wo".into(),
    }))
    .await
    .expect("grant writer app-wo");

    // Seed a lease attached to `/secret/k` BEFORE enabling auth
    let secret_lease = svc
        .lease_grant(Request::new(etcdserverpb::LeaseGrantRequest {
            ttl: 60,
            id: 0,
        }))
        .await
        .expect("grant secret lease")
        .into_inner()
        .id;
    svc.put(Request::new(etcdserverpb::PutRequest {
        key: Bytes::from_static(b"/secret/k"),
        value: Bytes::from_static(b"sval"),
        lease: secret_lease,
        ..Default::default()
    }))
    .await
    .expect("seed /secret/k");

    svc.auth_enable(Request::new(etcdserverpb::AuthEnableRequest {}))
        .await
        .expect("auth enable");

    // 2. Authenticate all 3 users (proving pre-hashed alice works!)
    let root_tok = svc
        .authenticate(Request::new(etcdserverpb::AuthenticateRequest {
            name: "root".into(),
            password: "rootpass".into(),
        }))
        .await
        .expect("root login")
        .into_inner()
        .token;
    let alice_tok = svc
        .authenticate(Request::new(etcdserverpb::AuthenticateRequest {
            name: "alice".into(),
            password: "prehashed-secret".into(),
        }))
        .await
        .expect("alice prehashed login")
        .into_inner()
        .token;
    let writer_tok = svc
        .authenticate(Request::new(etcdserverpb::AuthenticateRequest {
            name: "writer".into(),
            password: "wpass".into(),
        }))
        .await
        .expect("writer login")
        .into_inner()
        .token;

    // 3. `Put(prev_kv=true)` & `DeleteRange(prev_kv=true)` require READ!
    assert!(svc
        .put(req_with_token(
            etcdserverpb::PutRequest {
                key: Bytes::from_static(b"/app/a"),
                value: Bytes::from_static(b"1"),
                prev_kv: false,
                ..Default::default()
            },
            &writer_tok
        ))
        .await
        .is_ok());
    assert_eq!(
        svc.put(req_with_token(
            etcdserverpb::PutRequest {
                key: Bytes::from_static(b"/app/a"),
                value: Bytes::from_static(b"2"),
                prev_kv: true,
                ..Default::default()
            },
            &writer_tok
        ))
        .await
        .unwrap_err()
        .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        svc.delete_range(req_with_token(
            etcdserverpb::DeleteRangeRequest {
                key: Bytes::from_static(b"/app/a"),
                prev_kv: true,
                ..Default::default()
            },
            &writer_tok
        ))
        .await
        .unwrap_err()
        .code(),
        tonic::Code::PermissionDenied
    );

    // 4. `Put(lease != 0)` attaching a lease bound to `/secret/k` MUST be denied for alice!
    assert_eq!(
        svc.put(req_with_token(
            etcdserverpb::PutRequest {
                key: Bytes::from_static(b"/app/lease-hijack"),
                value: Bytes::from_static(b"x"),
                lease: secret_lease,
                ..Default::default()
            },
            &alice_tok
        ))
        .await
        .unwrap_err()
        .code(),
        tonic::Code::PermissionDenied
    );

    // 5. LeaseRevoke, LeaseTimeToLive(keys=true), LeaseLeases RBAC enforcement
    assert_eq!(
        svc.lease_revoke(req_with_token(
            etcdserverpb::LeaseRevokeRequest { id: secret_lease },
            &alice_tok
        ))
        .await
        .unwrap_err()
        .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        svc.lease_time_to_live(req_with_token(
            etcdserverpb::LeaseTimeToLiveRequest {
                id: secret_lease,
                keys: true,
            },
            &alice_tok
        ))
        .await
        .unwrap_err()
        .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        svc.lease_leases(Request::new(etcdserverpb::LeaseLeasesRequest {}))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );

    // 6. Maintenance.Status, Alarm(GET vs ACTIVATE), Curp.FetchCluster / WaitSynced
    assert_eq!(
        svc.status(Request::new(etcdserverpb::StatusRequest {}))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    assert!(svc
        .status(req_with_token(etcdserverpb::StatusRequest {}, &alice_tok))
        .await
        .is_ok());
    assert_eq!(
        svc.alarm(Request::new(etcdserverpb::AlarmRequest {
            action: etcdserverpb::alarm_request::AlarmAction::Get as i32,
            ..Default::default()
        }))
        .await
        .unwrap_err()
        .code(),
        tonic::Code::Unauthenticated
    );
    assert!(svc
        .alarm(req_with_token(
            etcdserverpb::AlarmRequest {
                action: etcdserverpb::alarm_request::AlarmAction::Get as i32,
                ..Default::default()
            },
            &alice_tok
        ))
        .await
        .is_ok());
    assert_eq!(
        svc.alarm(req_with_token(
            etcdserverpb::AlarmRequest {
                action: etcdserverpb::alarm_request::AlarmAction::Activate as i32,
                member_id: 1,
                alarm: etcdserverpb::AlarmType::Nospace as i32,
            },
            &alice_tok
        ))
        .await
        .unwrap_err()
        .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        svc.fetch_cluster(Request::new(curppb::FetchClusterRequest {}))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    assert_eq!(
        svc.wait_synced(Request::new(curppb::CurpWaitSyncedRequest {
            client_id: 1,
            seq_num: 1,
        }))
        .await
        .unwrap_err()
        .code(),
        tonic::Code::Unauthenticated
    );

    // 7. UserChangePassword requires root permission (stock etcd semantics)
    assert_eq!(
        svc.user_change_password(req_with_token(
            etcdserverpb::AuthUserChangePasswordRequest {
                name: "alice".into(),
                password: "newpass".into(),
                ..Default::default()
            },
            &alice_tok
        ))
        .await
        .unwrap_err()
        .code(),
        tonic::Code::PermissionDenied
    );

    // 8. Watch: `key: "", range_end: "\0"` RBAC bypass blocked without killing multiplexed stream,
    //    AND active authorized watch is cancelled immediately when permission is revoked!
    let watch_svc = svc.clone();
    let watch_srv = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(WatchServer::new(watch_svc))
            .serve(client_addr)
            .await;
    });
    let ch = loop {
        match tonic::transport::Endpoint::from_shared(format!("http://{client_addr}"))
            .expect("uri")
            .connect()
            .await
        {
            Ok(c) => break c,
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    let mut wc = WatchClient::new(ch);
    let (w_tx, w_rx) = tokio::sync::mpsc::channel(16);
    let w_req = req_with_token(
        tokio_stream::wrappers::ReceiverStream::new(w_rx),
        &alice_tok,
    );
    let mut w_stream = wc
        .watch(w_req)
        .await
        .expect("open watch stream")
        .into_inner();

    // 8a. Unauthorized full-cluster Watch("", "\0") must be rejected with canceled=true!
    w_tx.send(etcdserverpb::WatchRequest {
        request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
            etcdserverpb::WatchCreateRequest {
                key: Bytes::new(),
                range_end: Bytes::from_static(b"\0"),
                watch_id: 10,
                ..Default::default()
            },
        )),
    })
    .await
    .expect("send bad watch");
    let bad_resp = tokio::time::timeout(Duration::from_secs(2), w_stream.next())
        .await
        .expect("bad watch resp timeout")
        .expect("stream open")
        .expect("watch resp ok");
    assert!(
        bad_resp.canceled,
        "Watch(\"\", \"\\0\") must be canceled for non-root"
    );

    // 8b. Stream is STILL alive: create valid watch on `/app/`!
    w_tx.send(etcdserverpb::WatchRequest {
        request_union: Some(etcdserverpb::watch_request::RequestUnion::CreateRequest(
            etcdserverpb::WatchCreateRequest {
                key: Bytes::from_static(b"/app/"),
                range_end: Bytes::from_static(b"/app0"),
                watch_id: 20,
                ..Default::default()
            },
        )),
    })
    .await
    .expect("send good watch");
    let good_resp = tokio::time::timeout(Duration::from_secs(2), w_stream.next())
        .await
        .expect("good watch resp timeout")
        .expect("stream open")
        .expect("watch resp ok");
    assert!(good_resp.created && !good_resp.canceled && good_resp.watch_id == 20);

    // 8c. Revoke alice's `/app/` permission as root -> active watch MUST be canceled!
    svc.role_revoke_permission(req_with_token(
        etcdserverpb::AuthRoleRevokePermissionRequest {
            role: "app-rw".into(),
            key: b"/app/".to_vec().into(),
            range_end: b"/app0".to_vec().into(),
        },
        &root_tok,
    ))
    .await
    .expect("revoke /app/");
    // Trigger a write on `/app/` or wait for periodic auth re-check -> active watch must cancel!
    svc.put(req_with_token(
        etcdserverpb::PutRequest {
            key: Bytes::from_static(b"/app/after-revoke"),
            value: Bytes::from_static(b"secret-now"),
            ..Default::default()
        },
        &root_tok,
    ))
    .await
    .expect("root put /app/after-revoke");
    let cancel_resp = tokio::time::timeout(Duration::from_secs(3), w_stream.next())
        .await
        .expect("revoked watch cancel timeout")
        .expect("stream msg")
        .expect("cancel frame");
    assert!(
        cancel_resp.canceled && cancel_resp.events.is_empty(),
        "revoked watch MUST be canceled without leaking post-revoke events!"
    );

    watch_srv.abort();
    let _ = sd_tx.send(true);
}
