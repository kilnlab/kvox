use super::*;
use kvox_mvcc::PutCmd;
use tempfile::tempdir;

#[test]
fn test_p0_default_server_config_disables_lease_read() {
    let cfg = ServerConfig::default();
    assert!(
        !cfg.lease_read_enabled,
        "ServerConfig::default().lease_read_enabled must be false (opt-in)"
    );
}

#[tokio::test]
async fn test_p0_single_node_lease_read_requires_term_ready_and_readindex_default() {
    let dir = tempdir().expect("tempdir");
    let cfg = ServerConfig {
        node_id: 1,
        data_dir: dir.path().to_path_buf(),
        listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
        listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
        peers: vec![PeerSpec {
            id: 1,
            name: "kvox-1".into(),
            peer_addr: "127.0.0.1:0".parse().expect("addr"),
            client_addr: "127.0.0.1:0".parse().expect("addr"),
        }],
        wal_sync_mode: kvox_storage::SyncMode::Fsync,
        lease_read_enabled: true,
        ..Default::default()
    };

    let (sd_tx, sd_rx) = watch::channel(false);
    let node = KvoxNode::start(cfg, sd_rx).expect("start node");

    // Wait for single-node election + term_ready.
    for _ in 0..100 {
        if node.is_leader() && node.shared.term_ready.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(node.is_leader());
    assert!(node.shared.term_ready.load(Ordering::Acquire));

    // Simulate single-node before term_start_index commits: inline LeaseRead MUST refuse!
    node.shared.term_ready.store(false, Ordering::Release);
    assert!(
        node.try_inline_fast_get(b"k1", false).is_none(),
        "single-node LeaseRead must NOT serve inline reads when term_ready == false"
    );
    node.shared.term_ready.store(true, Ordering::Release);
    assert!(
        node.try_inline_fast_get(b"k1", false).is_some(),
        "single-node LeaseRead may serve once term_ready == true"
    );

    let _ = sd_tx.send(true);
}

#[cfg(unix)]
#[tokio::test]
async fn test_p0_wal_persist_failure_poisons_node_fail_closed() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().expect("tempdir");
    let cfg = ServerConfig {
        node_id: 1,
        data_dir: dir.path().to_path_buf(),
        listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
        listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
        peers: vec![PeerSpec {
            id: 1,
            name: "kvox-1".into(),
            peer_addr: "127.0.0.1:0".parse().expect("addr"),
            client_addr: "127.0.0.1:0".parse().expect("addr"),
        }],
        wal_sync_mode: kvox_storage::SyncMode::Fsync,
        wal_segment_size: 512, // tiny segment so next write rotates!
        ..Default::default()
    };

    let (sd_tx, sd_rx) = watch::channel(false);
    let node = KvoxNode::start(cfg, sd_rx).expect("start node");
    for _ in 0..100 {
        if node.is_leader() && node.shared.term_ready.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(node.is_leader());

    // Block WAL rotation even when tests run as root (CAP_DAC_OVERRIDE ignores chmod 0555):
    // placing directories at upcoming segment paths forces EISDIR on both rename() and open(),
    // paired with chmod 0555 for non-root EACCES coverage.
    let wal_dir = dir.path().join("wal");
    for seg_id in 2..=6u64 {
        let blocker = wal_dir.join(format!("{seg_id:020}.wal"));
        if !blocker.exists() {
            fs::create_dir(&blocker).expect("create WAL blocker dir");
        }
    }
    fs::set_permissions(&wal_dir, fs::Permissions::from_mode(0o555)).expect("chmod 0555");

    let mut saw_err = false;
    for i in 0..10 {
        let res = node
            .propose(StateMachineCommand::Put(PutCmd {
                key: Bytes::from(format!("k{i}")),
                value: Bytes::from(vec![b'z'; 400]),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .await;
        if res.is_err() {
            saw_err = true;
            break;
        }
    }

    // Restore perms so TempDir cleanup succeeds!
    let _ = fs::set_permissions(&wal_dir, fs::Permissions::from_mode(0o755));

    assert!(saw_err, "WAL failure must fail client proposal");
    // Node must be poisoned, unready, no longer leader, and fatal_rx populated!
    for _ in 0..50 {
        if node.is_poisoned() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        node.is_poisoned(),
        "node must poison fail-closed on WAL error"
    );
    assert!(!node.is_leader(), "poisoned node must revoke leadership");
    assert!(!node.is_ready(), "poisoned node must mark /readyz false");
    assert!(
        node.subscribe_fatal().borrow().is_some(),
        "fatal watch channel must report persistence failure reason"
    );

    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn test_p0_cluster_id_persisted_across_wal_and_snapshot_restart() {
    let dir = tempdir().expect("tempdir");
    let persisted_cid = 0xDEAD_BEEF_1234_5678u64;
    {
        let cfg = ServerConfig {
            node_id: 1,
            cluster_id: persisted_cid,
            data_dir: dir.path().to_path_buf(),
            listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
            listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
            peers: vec![PeerSpec {
                id: 1,
                name: "kvox-1".into(),
                peer_addr: "127.0.0.1:0".parse().expect("addr"),
                client_addr: "127.0.0.1:0".parse().expect("addr"),
            }],
            wal_sync_mode: kvox_storage::SyncMode::Fsync,
            snapshot_entries: 2,
            ..Default::default()
        };
        let (sd_tx, sd_rx) = watch::channel(false);
        let node = KvoxNode::start(cfg, sd_rx).expect("start node");
        for _ in 0..100 {
            if node.is_leader() && node.shared.term_ready.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for i in 0..5u32 {
            node.propose(StateMachineCommand::Put(PutCmd {
                key: Bytes::from(format!("cid-k{i}")),
                value: Bytes::from_static(b"v"),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .await
            .expect("put");
        }
        // Wait for background snapshot to complete.
        for _ in 0..100 {
            if node.metrics.snapshots_full_total.load(Ordering::Relaxed) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = sd_tx.send(true);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Restart with a DIFFERENT configured cluster_id -> durable persisted_cid MUST win!
    let cfg2 = ServerConfig {
        node_id: 1,
        cluster_id: 999_999,
        data_dir: dir.path().to_path_buf(),
        listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
        listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
        peers: vec![PeerSpec {
            id: 1,
            name: "kvox-1".into(),
            peer_addr: "127.0.0.1:0".parse().expect("addr"),
            client_addr: "127.0.0.1:0".parse().expect("addr"),
        }],
        wal_sync_mode: kvox_storage::SyncMode::Fsync,
        ..Default::default()
    };
    let (sd_tx2, sd_rx2) = watch::channel(false);
    let node2 = KvoxNode::start(cfg2, sd_rx2).expect("restart node");
    assert_eq!(
        node2.cfg.cluster_id, persisted_cid,
        "persisted ClusterID from WAL/snapshot must survive restarts!"
    );
    let _ = sd_tx2.send(true);
}

#[tokio::test]
async fn test_p0_defragment_disarms_only_own_member_alarm() {
    let dir = tempdir().expect("tempdir");
    let cfg = ServerConfig {
        node_id: 1,
        data_dir: dir.path().to_path_buf(),
        listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
        listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
        peers: vec![PeerSpec {
            id: 1,
            name: "kvox-1".into(),
            peer_addr: "127.0.0.1:0".parse().expect("addr"),
            client_addr: "127.0.0.1:0".parse().expect("addr"),
        }],
        wal_sync_mode: kvox_storage::SyncMode::Fsync,
        disk_min_free_bytes: 1024, // plenty of free space so defrag auto-disarms node 1
        ..Default::default()
    };
    let (sd_tx, sd_rx) = watch::channel(false);
    let node = KvoxNode::start(cfg, sd_rx).expect("start node");
    for _ in 0..100 {
        if node.is_leader() && node.shared.term_ready.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(node.is_leader());

    // Activate NoSpace alarms on BOTH node 1 (self) AND node 2 (another member).
    node.propose(StateMachineCommand::Alarm {
        action: AlarmAction::Activate,
        member_id: 1,
        alarm: AlarmType::NoSpace,
    })
    .await
    .expect("alarm 1");
    node.propose(StateMachineCommand::Alarm {
        action: AlarmAction::Activate,
        member_id: 2,
        alarm: AlarmType::NoSpace,
    })
    .await
    .expect("alarm 2");
    assert!(node.mvcc.has_alarm_for_member(1, AlarmType::NoSpace));
    assert!(node.mvcc.has_alarm_for_member(2, AlarmType::NoSpace));

    // Defragment on node 1 MUST disarm ONLY node 1's alarm, NEVER node 2's!
    node.defragment().await.expect("defragment");
    assert!(
        !node.mvcc.has_alarm_for_member(1, AlarmType::NoSpace),
        "defragment should auto-disarm own member_id=1 alarm"
    );
    assert!(
        node.mvcc.has_alarm_for_member(2, AlarmType::NoSpace),
        "defragment MUST NOT clear another member's (member_id=2) alarm with member_id=0!"
    );

    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn test_p0_curp_disabled_by_default_and_wait_synced_never_hangs() {
    assert!(
        !ServerConfig::default().enable_curp,
        "CURP must be disabled by default (opt-in --enable-curp)"
    );

    let dir = tempdir().expect("tempdir");
    let cfg = ServerConfig {
        node_id: 1,
        data_dir: dir.path().to_path_buf(),
        listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
        listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
        peers: vec![PeerSpec {
            id: 1,
            name: "kvox-1".into(),
            peer_addr: "127.0.0.1:0".parse().expect("addr"),
            client_addr: "127.0.0.1:0".parse().expect("addr"),
        }],
        wal_sync_mode: kvox_storage::SyncMode::Fsync,
        enable_curp: true,
        ..Default::default()
    };
    let (sd_tx, sd_rx) = watch::channel(false);
    let node = KvoxNode::start(cfg, sd_rx).expect("start node");
    for _ in 0..100 {
        if node.is_leader() && node.shared.term_ready.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(node.is_leader());

    // WaitSynced for an unknown ProposeId MUST return immediately (not hang forever!).
    let unknown = ProposeId {
        client_id: 999,
        seq_num: 42,
    };
    let res = tokio::time::timeout(Duration::from_secs(2), node.curp_wait_synced(unknown))
        .await
        .expect("WaitSynced for unknown ProposeId must not hang!");
    assert!(res.is_err());

    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn test_p1_lease_id_positive_63bit_for_fnv_node_id_and_no_collision_on_restart() {
    let dir = tempdir().expect("tempdir");
    // FNV-like node_id with bit 23 set (`(id as i64) << 40` would overflow negative!).
    let fnv_node_id: u64 = 0x9e37_79b9_7f80_0001;
    let make_cfg = || ServerConfig {
        node_id: fnv_node_id,
        data_dir: dir.path().to_path_buf(),
        listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
        listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
        peers: vec![PeerSpec {
            id: fnv_node_id,
            name: "kvox-fnv".into(),
            peer_addr: "127.0.0.1:0".parse().expect("addr"),
            client_addr: "127.0.0.1:0".parse().expect("addr"),
        }],
        wal_sync_mode: kvox_storage::SyncMode::Fsync,
        ..Default::default()
    };

    let first_id = {
        let (sd_tx, sd_rx) = watch::channel(false);
        let node = KvoxNode::start(make_cfg(), sd_rx).expect("start node 1");
        for _ in 0..100 {
            if node.is_leader() && node.shared.term_ready.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(node.is_leader());
        let id = node.alloc_lease_id();
        assert!(
            id > 0,
            "allocated lease ID must be positive 63-bit, got {id}"
        );
        node.propose(StateMachineCommand::LeaseGrant { id, ttl: 60 })
            .await
            .expect("grant lease");
        let _ = sd_tx.send(true);
        tokio::time::sleep(Duration::from_millis(50)).await;
        id
    };

    // Restart node on same data_dir: next allocated lease ID must NOT collide with persisted lease!
    let (sd_tx, sd_rx) = watch::channel(false);
    let node2 = KvoxNode::start(make_cfg(), sd_rx).expect("start node 2");
    for _ in 0..100 {
        if node2.is_leader() && node2.shared.term_ready.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(node2.is_leader());
    let second_id = node2.alloc_lease_id();
    assert!(
        second_id > 0,
        "restarted lease ID must be positive, got {second_id}"
    );
    assert_ne!(
        second_id, first_id,
        "restarted node must not collide with persisted lease ID {first_id}"
    );
    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn test_r16_concurrent_disjoint_curp_speculative_revisions_match_mvcc() {
    let dir = tempdir().expect("tempdir");
    let cfg = ServerConfig {
        node_id: 1,
        data_dir: dir.path().to_path_buf(),
        listen_client_addr: "127.0.0.1:0".parse().expect("addr"),
        listen_peer_addr: "127.0.0.1:0".parse().expect("addr"),
        peers: vec![PeerSpec {
            id: 1,
            name: "kvox-curp".into(),
            peer_addr: "127.0.0.1:0".parse().expect("addr"),
            client_addr: "127.0.0.1:0".parse().expect("addr"),
        }],
        wal_sync_mode: kvox_storage::SyncMode::Fsync,
        enable_curp: true,
        ..Default::default()
    };
    let (sd_tx, sd_rx) = watch::channel(false);
    let node = KvoxNode::start(cfg, sd_rx).expect("start node");
    for _ in 0..100 {
        if node.is_leader() && node.shared.term_ready.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(node.is_leader());

    // Launch 8 concurrent disjoint CURP fast-path Puts in parallel!
    let mut futs = Vec::with_capacity(8);
    for i in 1..=8u64 {
        let n = Arc::clone(&node);
        futs.push(tokio::spawn(async move {
            let key = Bytes::from(format!("curp/disjoint/{i:02}"));
            let val = Bytes::from(format!("val-{i:02}"));
            let cmd = StateMachineCommand::Put(kvox_mvcc::PutCmd {
                key: key.clone(),
                value: val,
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            });
            let pid = ProposeId {
                client_id: 777,
                seq_num: i,
            };
            let reply = n.curp_propose(pid, cmd).await.expect("curp propose");
            (key, reply)
        }));
    }

    let mut results = Vec::with_capacity(8);
    for h in futs {
        results.push(h.await.expect("join"));
    }

    let mut seen_revs = std::collections::HashSet::new();
    for (key, reply) in &results {
        assert!(
            reply.fast_ok && !reply.conflict,
            "disjoint concurrent CURP write must hit fast path: fast_ok={} conflict={}",
            reply.fast_ok,
            reply.conflict
        );
        let spec_rev = match reply.spec_result.as_ref() {
            Some(CommandResult::Put(po)) => po.revision,
            other => panic!("expected exact speculative PutOutput, got {other:?}"),
        };
        assert!(
            seen_revs.insert(spec_rev),
            "speculative revision {spec_rev} must be unique across concurrent CURP writes"
        );
        // Verify committed MVCC state matches the exact speculative revision!
        let range_out = node
            .linearizable_read_with(|| {
                node.mvcc
                    .range(&kvox_mvcc::RangeCmd {
                        key: key.clone(),
                        range_end: Bytes::new(),
                        limit: 0,
                        revision: 0,
                        sort_order: 0,
                        sort_target: 0,
                        keys_only: false,
                        count_only: false,
                        min_mod_revision: 0,
                        max_mod_revision: 0,
                        min_create_revision: 0,
                        max_create_revision: 0,
                    })
                    .map_err(NodeError::Mvcc)
            })
            .await
            .expect("linearizable read");
        assert_eq!(range_out.kvs.len(), 1);
        assert_eq!(
            range_out.kvs[0].mod_revision, spec_rev,
            "committed MVCC mod_revision MUST equal CURP speculative revision!"
        );
    }
    let _ = sd_tx.send(true);
}
