use super::*;
use crate::wire::{decode_message, encode_message};
use bytes::BytesMut;

fn make_3node_cores() -> Vec<RaftCore> {
    let peers = vec![1, 2, 3];
    peers
        .iter()
        .map(|&id| {
            let mut cfg = RaftConfig::new(id, peers.clone());
            cfg.rng_seed = id * 101;
            RaftCore::new(cfg, 0, None, None, Vec::new(), Vec::new())
        })
        .collect()
}

fn deliver_all(nodes: &mut [RaftCore], now_ms: u64) -> Vec<(NodeId, Vec<LogEntry>)> {
    let mut committed = Vec::new();
    let mut queue: VecDeque<OutboundMessage> = VecDeque::new();
    for _ in 0..32 {
        let mut progressed = false;
        for n in nodes.iter_mut() {
            let ready = n.take_ready();
            if let Some(batch) = ready.persist {
                n.on_persisted(batch.batch_id, now_ms);
                progressed = true;
            }
            if !ready.committed_entries.is_empty() {
                committed.push((n.node_id(), ready.committed_entries));
                progressed = true;
            }
            for m in ready.messages {
                // Roundtrip binary wire codec on every message!
                let mut buf = BytesMut::new();
                encode_message(&m.msg, &mut buf);
                let dec = decode_message(buf.freeze()).expect("wire decode");
                assert_eq!(m.msg, dec);
                queue.push_back(OutboundMessage { to: m.to, msg: dec });
                progressed = true;
            }
        }
        while let Some(om) = queue.pop_front() {
            if let Some(target) = nodes.iter_mut().find(|n| n.node_id() == om.to) {
                target.step(om.msg, now_ms);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    committed
}

#[test]
fn test_3node_election_pipelined_commit_and_lease_read() {
    let mut nodes = make_3node_cores();
    for n in &mut nodes {
        n.cfg.lease_read_enabled = true;
    }
    let mut now = 0u64;
    for _ in 0..40 {
        now += 25;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.is_leader()) {
            break;
        }
    }

    let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
    // Immediately after election (before 1 heartbeat interval calibrates peer clock rates),
    // linearizable reads safely fall back to Batched ReadIndex; after 1 healthy heartbeat
    // interval (~50ms), LeaseRead automatically activates!
    now += 60;
    for n in &mut nodes {
        n.tick(now);
    }
    deliver_all(&mut nodes, now);
    assert!(nodes[leader_idx].has_valid_lease(now));

    // Linearizable LeaseRead succeeds in 0 RTT!
    let read_dec = nodes[leader_idx]
        .request_linearizable_read(now)
        .expect("read");
    assert!(matches!(
        read_dec,
        LinearizableReadDecision::LeaseImmediate { .. }
    ));

    // Propose pipelined batch
    let idxs = nodes[leader_idx]
        .propose_batch(
            vec![
                (None, Bytes::from_static(b"cmd-1")),
                (None, Bytes::from_static(b"cmd-2")),
            ],
            now,
        )
        .expect("propose");
    assert_eq!(idxs.len(), 2);

    deliver_all(&mut nodes, now + 5);
    let commit = nodes[leader_idx].commit_index();
    assert_eq!(commit, idxs[1]);
    for n in &nodes {
        assert_eq!(n.commit_index(), commit);
    }
}

#[test]
fn test_curp_1rtt_fast_path_and_leader_crash_recovery() {
    let mut nodes = make_3node_cores();
    let mut now = 0u64;
    for _ in 0..40 {
        now += 25;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.is_leader()) {
            break;
        }
    }

    let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
    let w1_idx = (leader_idx + 1) % 3;
    let w2_idx = (leader_idx + 2) % 3;

    let pid = ProposeId {
        client_id: 99,
        seq_num: 1,
    };
    let span = smallvec::smallvec![KeySpan::Single(Bytes::from_static(b"wan-key"))];

    // Client broadcasts CURP propose to full N=3 fast superquorum (leader + BOTH witnesses) in parallel!
    let out_l =
        nodes[leader_idx].propose_curp(pid, Bytes::from_static(b"wan-val"), span.clone(), now);
    let out_w1 = nodes[w1_idx].propose_curp(pid, Bytes::from_static(b"wan-val"), span.clone(), now);
    let out_w2 = nodes[w2_idx].propose_curp(pid, Bytes::from_static(b"wan-val"), span, now);
    assert!(matches!(out_l, CurpProposeOutcome::FastPending { .. }));
    assert!(matches!(out_w1, CurpProposeOutcome::FastPending { .. }));
    assert!(matches!(out_w2, CurpProposeOutcome::FastPending { .. }));

    // Persist leader + BOTH witnesses locally WITHOUT delivering leader's AppendEntries!
    // (Simulates 1-RTT FastAck complete, THEN leader immediately crashes before Raft sync!)
    let rl = nodes[leader_idx].take_ready();
    nodes[leader_idx].on_persisted(rl.persist.expect("l persist").batch_id, now);
    let rl2 = nodes[leader_idx].take_ready();
    assert_eq!(rl2.curp_fast_acks.len(), 1);
    assert!(rl2.curp_fast_acks[0].is_leader);

    for wi in [w1_idx, w2_idx] {
        let rw = nodes[wi].take_ready();
        nodes[wi].on_persisted(rw.persist.expect("w persist").batch_id, now);
        let rw2 = nodes[wi].take_ready();
        assert_eq!(rw2.curp_fast_acks.len(), 1);
        assert!(!rw2.curp_fast_acks[0].is_leader);
    }

    // Now KILL the old leader (partition it permanently) and let the two surviving
    // followers elect a new leader — MUST recover `pid` from witness's spec_pool!
    let mut survivors: Vec<RaftCore> = nodes
        .into_iter()
        .enumerate()
        .filter(|(i, _)| *i != leader_idx)
        .map(|(_, n)| n)
        .collect();

    let mut recovered = false;
    for _ in 0..80 {
        now += 25;
        for n in &mut survivors {
            n.tick(now);
        }
        for (_nid, ents) in deliver_all(&mut survivors, now) {
            if ents.iter().any(|e| e.propose_id == Some(pid)) {
                recovered = true;
            }
        }
        if recovered {
            break;
        }
    }
    assert!(
        recovered,
        "CURP fast-path command MUST be recovered by new leader after old leader crash!"
    );
}

#[test]
fn test_membership_replace_via_learner_snapshot_promote_and_move_leader() {
    let mut nodes = make_3node_cores();
    let mut now = 0u64;
    for _ in 0..40 {
        now += 25;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.is_leader()) {
            break;
        }
    }
    let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
    let leader_id = nodes[leader_idx].node_id();
    // Pick a non-leader follower to destroy.
    let victim_idx = (leader_idx + 1) % 3;
    let victim_id = nodes[victim_idx].node_id();

    // Commit some writes & take a snapshot so the replacement learner MUST sync via InstallSnapshot!
    let idxs = nodes[leader_idx]
        .propose_batch(
            vec![
                (None, Bytes::from_static(b"k1=v1")),
                (None, Bytes::from_static(b"k2=v2")),
                (None, Bytes::from_static(b"k3=v3")),
            ],
            now,
        )
        .expect("propose");
    now += 10;
    deliver_all(&mut nodes, now);
    let snap_idx = idxs[2];
    assert!(nodes[leader_idx]
        .install_local_snapshot(snap_idx, Bytes::from_static(b"mvcc-snap-state"))
        .is_some());

    // 1. Permanently destroy victim node.
    nodes.remove(victim_idx);
    let leader_idx = nodes
        .iter()
        .position(|n| n.node_id() == leader_id)
        .expect("leader");

    // 2. Remove dead node via single-step ConfChange.
    let rem_idx = nodes[leader_idx]
        .propose_conf_change(ConfChange::RemoveNode { id: victim_id }, now)
        .expect("propose remove");
    // Single-step guard: proposing a second ConfChange before first commits must fail!
    assert!(matches!(
        nodes[leader_idx].propose_conf_change(
            ConfChange::AddNode {
                id: 4,
                name: "kvox-4".into(),
                peer_urls: vec!["http://127.0.0.1:24104".into()],
                client_urls: vec!["http://127.0.0.1:24204".into()],
                is_learner: true,
            },
            now,
        ),
        Err(ConsensusError::ConfChangeInProgress)
    ));
    now += 10;
    deliver_all(&mut nodes, now);
    assert!(nodes[leader_idx].commit_index() >= rem_idx);
    assert!(!nodes[leader_idx].cluster_config().contains(victim_id));
    assert_eq!(nodes[leader_idx].cluster_config().voter_count(), 2);

    // 3. Add node 4 as Learner while node 4 is NOT yet started!
    let add_idx = nodes[leader_idx]
        .propose_conf_change(
            ConfChange::AddNode {
                id: 4,
                name: "kvox-4".into(),
                peer_urls: vec!["http://127.0.0.1:24104".into()],
                client_urls: vec!["http://127.0.0.1:24204".into()],
                is_learner: true,
            },
            now,
        )
        .expect("propose add learner");
    now += 10;
    deliver_all(&mut nodes, now);
    assert!(nodes[leader_idx].commit_index() >= add_idx);
    assert!(nodes[leader_idx].cluster_config().is_learner(4));

    // Promoting learner 4 BEFORE it has synced MUST fail with LearnerNotReady!
    assert!(matches!(
        nodes[leader_idx].propose_conf_change(ConfChange::PromoteLearner { id: 4 }, now),
        Err(ConsensusError::LearnerNotReady { id: 4, .. })
    ));

    // 4. Start brand-new empty node 4 as a joining learner -> receives InstallSnapshot!
    let mut cfg4 = RaftConfig::new(4, vec![1, 2, 4]);
    cfg4.start_as_learner = true;
    cfg4.rng_seed = 404;
    let node4 = RaftCore::new(cfg4, now, None, None, Vec::new(), Vec::new());
    assert!(node4.is_learner());
    nodes.push(node4);

    for _ in 0..10 {
        now += 50;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
    }
    let n4 = nodes.iter().find(|n| n.node_id() == 4).expect("node 4");
    assert!(
        n4.commit_index() >= add_idx,
        "learner 4 must catch up via snapshot + log"
    );
    assert!(
        n4.is_learner(),
        "node 4 should adopt learner status from cluster"
    );

    // 5. Promote learner 4 -> voter!
    let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
    let prom_idx = nodes[leader_idx]
        .propose_conf_change(ConfChange::PromoteLearner { id: 4 }, now)
        .expect("promote learner 4");
    now += 10;
    deliver_all(&mut nodes, now);
    assert!(nodes[leader_idx].commit_index() >= prom_idx);
    for n in &nodes {
        assert_eq!(n.cluster_config().voter_count(), 3);
        assert!(n.cluster_config().is_voter(4));
    }

    // 6. Smooth MoveLeader -> transfer leadership directly to newly promoted node 4!
    let old_leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
    let old_term = nodes[old_leader_idx].term();
    nodes[old_leader_idx]
        .transfer_leadership(4, now)
        .expect("transfer leadership to 4");
    // Safety check: old leader MUST immediately revoke LeaseRead!
    assert!(!nodes[old_leader_idx].has_valid_lease(now));

    for _ in 0..10 {
        now += 15;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.node_id() == 4 && n.is_leader()) {
            break;
        }
    }
    let new_leader = nodes.iter().find(|n| n.node_id() == 4).expect("node 4");
    assert!(
        new_leader.is_leader(),
        "node 4 must become leader after MoveLeader"
    );
    assert!(new_leader.term() > old_term);

    // 7. New leader 4 removes ITSELF cleanly and steps down; remaining voters elect a leader!
    let n4_idx = nodes.iter().position(|n| n.node_id() == 4).expect("n4");
    // Ensure term no-op committed first.
    now += 20;
    deliver_all(&mut nodes, now);
    nodes[n4_idx]
        .propose_conf_change(ConfChange::RemoveNode { id: 4 }, now)
        .expect("leader self-remove");
    now += 20;
    deliver_all(&mut nodes, now);
    assert!(
        !nodes[n4_idx].is_leader(),
        "self-removed leader must step down"
    );
    for _ in 0..40 {
        now += 25;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.node_id() != 4 && n.is_leader()) {
            break;
        }
    }
    assert!(
        nodes.iter().any(|n| n.node_id() != 4 && n.is_leader()),
        "remaining voters must elect a new leader after old leader self-removal"
    );
}

#[test]
fn test_adaptive_lease_read_degrades_on_clock_drift_and_recovers() {
    let mut nodes = make_3node_cores();
    for n in &mut nodes {
        n.cfg.lease_read_enabled = true;
    }
    let mut clocks = [0u64; 3];
    // Elect a leader under healthy synchronized clocks.
    for _ in 0..40 {
        for c in &mut clocks {
            *c += 25;
        }
        for (i, n) in nodes.iter_mut().enumerate() {
            n.tick(clocks[i]);
        }
        deliver_all_skewed(&mut nodes, &clocks);
        if nodes.iter().any(|n| n.is_leader()) {
            break;
        }
    }
    let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");

    // Advance 2 healthy heartbeat intervals -> LeaseRead calibrates & activates.
    for _ in 0..3 {
        for c in &mut clocks {
            *c += 55;
        }
        for (i, n) in nodes.iter_mut().enumerate() {
            n.tick(clocks[i]);
        }
        deliver_all_skewed(&mut nodes, &clocks);
    }
    assert!(nodes[leader_idx].has_valid_lease(clocks[leader_idx]));
    assert_eq!(nodes[leader_idx].lease_degradations_total(), 0);

    // Now inject severe +40% clock drift on followers (1.4x speed vs leader 1.0x)!
    for _ in 0..4 {
        for (i, c) in clocks.iter_mut().enumerate() {
            *c += if i == leader_idx { 50 } else { 70 };
        }
        for (i, n) in nodes.iter_mut().enumerate() {
            n.tick(clocks[i]);
        }
        deliver_all_skewed(&mut nodes, &clocks);
    }
    assert!(
        nodes[leader_idx].lease_degradations_total() >= 1,
        "expected adaptive clock drift detector to trigger degradation"
    );
    assert!(
        !nodes[leader_idx].has_valid_lease(clocks[leader_idx]),
        "LeaseRead MUST be disabled during active >5% clock drift"
    );
    // Reads seamlessly degrade to Batched ReadIndex (0 errors!).
    let dec = nodes[leader_idx]
        .request_linearizable_read(clocks[leader_idx])
        .expect("read must succeed via ReadIndex");
    assert!(matches!(
        dec,
        LinearizableReadDecision::ReadIndexPending { .. }
    ));

    // Stabilize clocks back to 1.0x and advance past cooldown + clean streak -> auto-recover!
    for _ in 0..35 {
        for c in &mut clocks {
            *c += 50;
        }
        for (i, n) in nodes.iter_mut().enumerate() {
            n.tick(clocks[i]);
        }
        deliver_all_skewed(&mut nodes, &clocks);
    }
    assert!(
        nodes[leader_idx].has_valid_lease(clocks[leader_idx]),
        "LeaseRead should smoothly auto-recover after clocks stabilize"
    );
}

fn deliver_all_skewed(nodes: &mut [RaftCore], clocks: &[u64]) {
    let mut queue: VecDeque<OutboundMessage> = VecDeque::new();
    for _ in 0..32 {
        let mut progressed = false;
        for (i, n) in nodes.iter_mut().enumerate() {
            let ready = n.take_ready();
            if let Some(batch) = ready.persist {
                n.on_persisted(batch.batch_id, clocks[i]);
                progressed = true;
            }
            for m in ready.messages {
                queue.push_back(m);
                progressed = true;
            }
        }
        while let Some(om) = queue.pop_front() {
            if let Some(idx) = nodes.iter().position(|n| n.node_id() == om.to) {
                nodes[idx].step(om.msg, clocks[idx]);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
}

#[test]
fn test_raft_log_byte_tracking_eviction_and_wal_pread_hydration() {
    struct MockWalReader(FxHashMap<LogIndex, Bytes>);
    impl LogPayloadReader for MockWalReader {
        fn read_entry_data(&self, index: LogIndex) -> Option<Bytes> {
            self.0.get(&index).cloned()
        }
    }

    let mut log = RaftLog::default();
    let mut map = FxHashMap::default();
    for idx in 1..=20u64 {
        let payload = Bytes::from(vec![idx as u8; 4096]);
        map.insert(idx, payload.clone());
        log.append(LogEntry {
            index: idx,
            term: 1,
            entry_type: EntryType::Normal,
            propose_id: None,
            data: payload,
        });
    }
    assert!(log.total_bytes() >= 20 * 4096);
    assert_eq!(log.in_memory_bytes(), log.total_bytes());

    log.set_payload_reader(Arc::new(MockWalReader(map)));
    let freed = log.evict_persisted_payloads(15, 24 * 1024);
    assert!(freed >= 10 * 4096);
    assert!(log.in_memory_bytes() <= 32 * 1024);
    assert!(log.total_bytes() >= 20 * 4096);

    // Transparent hydration on `entry_at` and `slice` for evicted indices!
    let e3 = log.entry_at(3).expect("hydrated entry 3");
    assert_eq!(e3.data, Bytes::from(vec![3u8; 4096]));
    let sl = log.slice(1, 100 * 1024);
    assert_eq!(sl.len(), 20);
    assert_eq!(sl[0].data, Bytes::from(vec![1u8; 4096]));
    assert_eq!(sl[19].data, Bytes::from(vec![20u8; 4096]));
}

#[test]
fn test_peer_handshake_negotiation_and_stream_chunk_wire_roundtrip() {
    use crate::wire::{
        negotiate_handshake, PeerHandshake, PEER_FEAT_ALL, PEER_FEAT_STREAM_SNAPSHOT,
    };

    let h1 = PeerHandshake::current(1, 0x1234);
    let enc = h1.encode();
    let dec = PeerHandshake::decode(&enc).expect("decode handshake");
    assert_eq!(h1, dec);

    let h2 = PeerHandshake::current(2, 0x1234);
    let caps = negotiate_handshake(h1, h2).expect("negotiate");
    assert_eq!(caps.version, 2);
    assert_eq!(caps.features, PEER_FEAT_ALL);
    assert!(caps.supports_stream_snapshot());

    // Cluster ID mismatch must fail!
    let h_bad = PeerHandshake::current(3, 0x9999);
    assert!(negotiate_handshake(h1, h_bad).is_err());

    // Chunked InstallSnapshot wire roundtrip.
    let req = RaftMessage::InstallSnapshotChunkReq {
        term: 7,
        leader_id: 1,
        snapshot_id: 42,
        last_included_index: 999,
        last_included_term: 6,
        offset: 131_072,
        data: Bytes::from_static(b"chunk-payload"),
        done: false,
        send_ms: 12345,
    };
    let mut buf = BytesMut::new();
    encode_message(&req, &mut buf);
    assert_eq!(decode_message(buf.freeze()).expect("dec req"), req);

    let resp = RaftMessage::InstallSnapshotChunkResp {
        term: 7,
        from: 2,
        snapshot_id: 42,
        accepted: true,
        next_offset: 131_085,
        done: false,
        match_index: 0,
        echo_send_ms: 12345,
    };
    let mut buf2 = BytesMut::new();
    encode_message(&resp, &mut buf2);
    assert_eq!(decode_message(buf2.freeze()).expect("dec resp"), resp);
    assert_ne!(PEER_FEAT_STREAM_SNAPSHOT, 0);
}

#[test]
fn test_best_transfer_target_prefers_healthiest_up_to_date_voter() {
    let mut nodes = make_3node_cores();
    let mut now = 0u64;
    for _ in 0..40 {
        now += 25;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.is_leader()) {
            break;
        }
    }
    let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
    let target = nodes[leader_idx]
        .best_transfer_target(now)
        .expect("must pick a healthy voter follower");
    assert_ne!(target, nodes[leader_idx].node_id());
}

#[test]
fn test_p0_default_lease_read_is_disabled() {
    let cfg = RaftConfig::new(1, vec![1, 2, 3]);
    assert!(
        !cfg.lease_read_enabled,
        "LeaseRead must default to opt-in (false)"
    );
}

#[test]
fn test_p0_startup_term_at_least_snap_term() {
    let cfg = RaftConfig::new(1, vec![1, 2, 3]);
    let meta = SnapshotEnvelopeMeta {
        committed_curp: Vec::new(),
        cluster_config: None,
        hard_state: Some(HardState {
            term: 6,
            voted_for: Some(2),
        }),
        cluster_id: Some(99),
    };
    let env = encode_snapshot_envelope_v3(&meta, &Bytes::new());
    let core_env = RaftCore::new_with_cluster(
        cfg.clone(),
        0,
        None,
        Some((10, 5, env)),
        Vec::new(),
        Vec::new(),
        None,
    );
    assert_eq!(core_env.term(), 6);
    assert_eq!(core_env.hard_state().voted_for, Some(2));

    let core = RaftCore::new_with_cluster(
        cfg,
        0,
        Some(HardState {
            term: 2,
            voted_for: Some(1),
        }),
        Some((10, 5, Bytes::new())),
        Vec::new(),
        Vec::new(),
        None,
    );
    assert!(
        core.term() >= 5,
        "current_term ({}) must be >= snap_term (5) on recovery",
        core.term()
    );
}

#[test]
fn test_p0_retransmitted_and_rejected_votes_wait_for_wal_fsync() {
    let cfg = RaftConfig::new(1, vec![1, 2, 3]);
    let mut follower = RaftCore::new(cfg, 0, None, None, Vec::new(), Vec::new());

    // First RequestVoteReq(term=5, cand=2): emits PersistBatch(1), response deferred.
    follower.step(
        RaftMessage::RequestVoteReq {
            term: 5,
            candidate_id: 2,
            last_log_index: 10,
            last_log_term: 4,
            is_leader_transfer: false,
        },
        100,
    );
    let r1 = follower.take_ready();
    let b1 = r1.persist.expect("must persist term=5 vote");
    assert!(
        r1.messages.is_empty(),
        "first vote response must wait for WAL fsync"
    );

    // Retransmitted RequestVoteReq(term=5, cand=2) BEFORE on_persisted(b1)!
    follower.step(
        RaftMessage::RequestVoteReq {
            term: 5,
            candidate_id: 2,
            last_log_index: 10,
            last_log_term: 4,
            is_leader_transfer: false,
        },
        105,
    );
    let r2 = follower.take_ready();
    assert!(
        r2.messages.is_empty(),
        "retransmitted vote response MUST NOT be sent before WAL fsync completes!"
    );

    // Also: rejected RequestVoteReq that advances term to 6 (stale log) must defer until fsync!
    follower.step(
        RaftMessage::RequestVoteReq {
            term: 6,
            candidate_id: 3,
            last_log_index: 0,
            last_log_term: 0,
            is_leader_transfer: false,
        },
        110,
    );
    let r3 = follower.take_ready();
    let b2 = r3.persist.expect("must persist term=6");
    assert!(
        r3.messages.is_empty(),
        "rejected vote response after term bump MUST wait for WAL fsync!"
    );

    // Now complete persistence and verify deferred responses are released.
    follower.on_persisted(b2.batch_id, 120);
    let r4 = follower.take_ready();
    assert!(
        !r4.messages.is_empty(),
        "deferred vote responses should be released after WAL fsync"
    );
    let _ = b1;
}

#[test]
fn test_p0_retried_curp_witness_waits_for_wal_fsync() {
    let cfg = RaftConfig::new(2, vec![1, 2, 3]);
    let mut witness = RaftCore::new(cfg, 0, None, None, Vec::new(), Vec::new());
    let pid = ProposeId {
        client_id: 1,
        seq_num: 1,
    };
    let span = smallvec::smallvec![KeySpan::Single(Bytes::from_static(b"k1"))];

    let out1 = witness.propose_curp(pid, Bytes::from_static(b"v1"), span.clone(), 10);
    assert!(matches!(out1, CurpProposeOutcome::FastPending { .. }));
    let r1 = witness.take_ready();
    let b1 = r1.persist.expect("must persist CURP spec");
    assert!(r1.curp_fast_acks.is_empty());

    // Client retries identical CURP propose BEFORE witness WAL fsync finishes!
    let out2 = witness.propose_curp(pid, Bytes::from_static(b"v1"), span, 12);
    assert!(matches!(out2, CurpProposeOutcome::FastPending { .. }));
    let r2 = witness.take_ready();
    assert!(
        r2.curp_fast_acks.is_empty(),
        "retried CURP witness MUST NOT emit FastAck before WAL fsync completes!"
    );

    witness.on_persisted(b1.batch_id, 20);
    let r3 = witness.take_ready();
    assert!(
        !r3.curp_fast_acks.is_empty(),
        "CURP FastAck must release once WAL fsync finishes"
    );
}

#[test]
fn test_p0_on_persisted_after_truncation_does_not_mark_unpersisted_entries() {
    let cfg = RaftConfig::new(2, vec![1, 2, 3]);
    let mut follower = RaftCore::new(cfg, 0, None, None, Vec::new(), Vec::new());

    // Persist entries 1..=3 in term 1.
    follower.step(
        RaftMessage::AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: (1..=3)
                .map(|i| LogEntry {
                    index: i,
                    term: 1,
                    entry_type: EntryType::Normal,
                    propose_id: None,
                    data: Bytes::from_static(b"t1"),
                })
                .collect(),
            leader_commit: 3,
            send_ms: 10,
            read_round: 0,
        },
        10,
    );
    let r0 = follower.take_ready();
    follower.on_persisted(r0.persist.expect("b0").batch_id, 15);
    assert_eq!(follower.persisted_index(), 3);

    // Append entries 4..=5 in term 1 -> B1 inflight, NOT yet persisted!
    follower.step(
        RaftMessage::AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 3,
            prev_log_term: 1,
            entries: (4..=5)
                .map(|i| LogEntry {
                    index: i,
                    term: 1,
                    entry_type: EntryType::Normal,
                    propose_id: None,
                    data: Bytes::from_static(b"t1-old"),
                })
                .collect(),
            leader_commit: 3,
            send_ms: 20,
            read_round: 0,
        },
        20,
    );
    let r1 = follower.take_ready();
    let b1 = r1.persist.expect("b1");

    // BEFORE B1 finishes, new leader term 2 truncates 4..=5 and appends new term-2 4..=5!
    follower.step(
        RaftMessage::AppendEntriesReq {
            term: 2,
            leader_id: 3,
            prev_log_index: 3,
            prev_log_term: 1,
            entries: (4..=5)
                .map(|i| LogEntry {
                    index: i,
                    term: 2,
                    entry_type: EntryType::Normal,
                    propose_id: None,
                    data: Bytes::from_static(b"t2-new"),
                })
                .collect(),
            leader_commit: 3,
            send_ms: 25,
            read_round: 0,
        },
        25,
    );
    let r2 = follower.take_ready();
    let b2 = r2.persist.expect("b2");

    // Now B1 finishes (BEFORE B2)!
    follower.on_persisted(b1.batch_id, 30);
    assert_eq!(
        follower.persisted_index(),
        3,
        "stale batch B1 must NOT mark truncated/replaced term-2 entries 4..=5 as persisted!"
    );

    // Only after B2 finishes should persisted_index advance to 5.
    follower.on_persisted(b2.batch_id, 35);
    assert_eq!(follower.persisted_index(), 5);
}

#[test]
fn test_p0_append_entries_behind_snapshot_reports_snap_idx_not_uncommitted_tail() {
    let cfg = RaftConfig::new(2, vec![1, 2, 3]);
    // Follower has snapshot at index 5 (term 1) + uncommitted persisted entries 6..=8 (term 1).
    let uncommitted: Vec<LogEntry> = (6..=8)
        .map(|i| LogEntry {
            index: i,
            term: 1,
            entry_type: EntryType::Normal,
            propose_id: None,
            data: Bytes::from_static(b"stale-uncommitted"),
        })
        .collect();
    let mut follower = RaftCore::new(
        cfg,
        0,
        Some(HardState {
            term: 1,
            voted_for: Some(1),
        }),
        Some((5, 1, Bytes::new())),
        uncommitted,
        Vec::new(),
    );
    assert_eq!(follower.persisted_index(), 8);
    assert_eq!(follower.last_log_index(), 8);

    // New leader (term 2) sends an old/reordered AppendEntries covered by snapshot (prev=2, entries=[3,4]).
    follower.step(
        RaftMessage::AppendEntriesReq {
            term: 2,
            leader_id: 3,
            prev_log_index: 2,
            prev_log_term: 1,
            entries: vec![
                LogEntry {
                    index: 3,
                    term: 1,
                    entry_type: EntryType::Normal,
                    propose_id: None,
                    data: Bytes::new(),
                },
                LogEntry {
                    index: 4,
                    term: 1,
                    entry_type: EntryType::Normal,
                    propose_id: None,
                    data: Bytes::new(),
                },
            ],
            leader_commit: 5,
            send_ms: 50,
            read_round: 0,
        },
        50,
    );
    let r1 = follower.take_ready();
    if let Some(b) = r1.persist {
        follower.on_persisted(b.batch_id, 55);
    }
    let r2 = follower.take_ready();
    let msgs: Vec<_> = r1.messages.into_iter().chain(r2.messages).collect();
    let resp = msgs
        .into_iter()
        .find_map(|om| match om.msg {
            RaftMessage::AppendEntriesResp {
                success,
                match_index,
                ..
            } => Some((success, match_index)),
            _ => None,
        })
        .expect("expected AppendEntriesResp");
    assert!(resp.0);
    assert_eq!(
        resp.1, 5,
        "snapshot-covered AppendEntries must report snap_idx (5), NEVER uncommitted log.last_index (8)!"
    );
}

#[test]
fn test_p0_append_entries_rejects_index_zero_and_non_contiguous() {
    let cfg = RaftConfig::new(2, vec![1, 2, 3]);
    let mut follower = RaftCore::new(cfg, 0, None, None, Vec::new(), Vec::new());

    // Malformed entry with index == 0 must NOT panic/underflow!
    follower.step(
        RaftMessage::AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![LogEntry {
                index: 0,
                term: 1,
                entry_type: EntryType::Normal,
                propose_id: None,
                data: Bytes::from_static(b"bad"),
            }],
            leader_commit: 0,
            send_ms: 10,
            read_round: 0,
        },
        10,
    );
    assert_eq!(follower.last_log_index(), 0);

    // Non-contiguous entries [1, 3] must be rejected without mutating log!
    follower.step(
        RaftMessage::AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![
                LogEntry {
                    index: 1,
                    term: 1,
                    entry_type: EntryType::Normal,
                    propose_id: None,
                    data: Bytes::from_static(b"ok1"),
                },
                LogEntry {
                    index: 3,
                    term: 1,
                    entry_type: EntryType::Normal,
                    propose_id: None,
                    data: Bytes::from_static(b"gap3"),
                },
            ],
            leader_commit: 0,
            send_ms: 15,
            read_round: 0,
        },
        15,
    );
    assert_eq!(
        follower.last_log_index(),
        0,
        "non-contiguous AppendEntries must be rejected cleanly"
    );
}

#[test]
fn test_p0_batched_read_index_never_reuses_already_sent_heartbeat_round() {
    let mut nodes = make_3node_cores();
    for n in &mut nodes {
        n.cfg.lease_read_enabled = false;
    }
    let mut now = 0u64;
    for _ in 0..40 {
        now += 25;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.is_leader()) {
            break;
        }
    }
    let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
    let follower_idx = (leader_idx + 1) % 3;
    let leader_term = nodes[leader_idx].term();

    // Read R1 arrives -> take_ready() emits heartbeat round 1!
    let LinearizableReadDecision::ReadIndexPending { read_id: r1_id } = nodes[leader_idx]
        .request_linearizable_read(now)
        .expect("r1")
    else {
        panic!("expected ReadIndexPending");
    };
    let ready1 = nodes[leader_idx].take_ready();
    let round1 = ready1
        .messages
        .iter()
        .find_map(|m| match m.msg {
            RaftMessage::AppendEntriesReq { read_round, .. } => Some(read_round),
            _ => None,
        })
        .expect("round 1 heartbeat");

    // AFTER round 1 heartbeat has ALREADY been emitted onto the network, Read R2 arrives!
    let LinearizableReadDecision::ReadIndexPending { read_id: r2_id } = nodes[leader_idx]
        .request_linearizable_read(now + 5)
        .expect("r2")
    else {
        panic!("expected ReadIndexPending");
    };
    let ready2 = nodes[leader_idx].take_ready();
    let round2 = ready2
        .messages
        .iter()
        .find_map(|m| match m.msg {
            RaftMessage::AppendEntriesReq { read_round, .. } => Some(read_round),
            _ => None,
        })
        .expect("R2 MUST trigger a fresh heartbeat round after round 1 was already sent!");
    assert!(
        round2 > round1,
        "round2 ({round2}) must be > round1 ({round1})"
    );

    // Deliver ONLY round 1 ack from one follower (quorum = leader + follower):
    // R1 may resolve, but R2 MUST NOT resolve on round 1!
    let follower_id = nodes[follower_idx].node_id();
    let leader_commit = nodes[leader_idx].commit_index();
    nodes[leader_idx].step(
        RaftMessage::AppendEntriesResp {
            term: leader_term,
            from: follower_id,
            success: true,
            match_index: leader_commit,
            conflict_term: 0,
            conflict_index: 0,
            echo_send_ms: now,
            echo_read_round: round1,
            peer_clock_ms: now,
        },
        now + 6,
    );
    let ready_after_r1 = nodes[leader_idx].take_ready();
    assert!(ready_after_r1
        .ready_reads
        .iter()
        .any(|(id, _)| *id == r1_id));
    assert!(
        !ready_after_r1
            .ready_reads
            .iter()
            .any(|(id, _)| *id == r2_id),
        "R2 MUST NOT resolve using a heartbeat round sent before R2 arrived!"
    );
}

#[test]
fn test_p0_healthy_leader_not_disrupted_by_partitioned_peer_vote() {
    let mut nodes = make_3node_cores();
    let mut now = 0u64;
    for _ in 0..40 {
        now += 25;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.is_leader()) {
            break;
        }
    }
    let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
    let leader_term = nodes[leader_idx].term();
    let peer_id = nodes[(leader_idx + 1) % 3].node_id();

    // Advance time well past election_timeout_max_ms while exchanging healthy heartbeats.
    for _ in 0..20 {
        now += 50;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
    }
    assert!(nodes[leader_idx].is_leader());
    assert_eq!(nodes[leader_idx].term(), leader_term);

    // Now a partitioned peer sends PreVoteReq & RequestVoteReq(term + 1) to the healthy leader!
    let leader_last_idx = nodes[leader_idx].last_log_index();
    nodes[leader_idx].step(
        RaftMessage::RequestVoteReq {
            term: leader_term + 1,
            candidate_id: peer_id,
            last_log_index: leader_last_idx,
            last_log_term: leader_term,
            is_leader_transfer: false,
        },
        now + 5,
    );
    assert!(
        nodes[leader_idx].is_leader(),
        "healthy leader with active quorum contact MUST NOT step down on disruptive RequestVoteReq!"
    );
    assert_eq!(nodes[leader_idx].term(), leader_term);
}

#[test]
fn test_p0_leader_sends_heartbeats_while_snapshot_inflight_to_lagging_follower() {
    let mut nodes = make_3node_cores();
    let mut now = 0u64;
    for _ in 0..40 {
        now += 25;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.is_leader()) {
            break;
        }
    }
    let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
    let follower_idx = (leader_idx + 1) % 3;
    let follower_id = nodes[follower_idx].node_id();

    // Partition follower, commit entries on leader+third node, compact leader log!
    let mut leader_and_other = vec![leader_idx, (leader_idx + 2) % 3];
    leader_and_other.sort_unstable();
    let idxs = nodes[leader_idx]
        .propose_batch(
            vec![
                (None, Bytes::from_static(b"e1")),
                (None, Bytes::from_static(b"e2")),
                (None, Bytes::from_static(b"e3")),
            ],
            now,
        )
        .expect("propose");
    // Deliver ONLY between leader and third node (drop messages to follower_id).
    for _ in 0..10 {
        now += 5;
        let mut msgs = Vec::new();
        for &i in &leader_and_other {
            let r = nodes[i].take_ready();
            if let Some(b) = r.persist {
                nodes[i].on_persisted(b.batch_id, now);
            }
            for m in r.messages {
                if m.to != follower_id {
                    msgs.push(m);
                }
            }
        }
        for m in msgs {
            if let Some(target) = nodes.iter_mut().find(|n| n.node_id() == m.to) {
                target.step(m.msg, now);
            }
        }
    }
    assert!(nodes[leader_idx].commit_index() >= idxs[2]);
    // Compact log without caching blob in RAM (streaming snapshot mode) and mark snapshot inflight.
    nodes[leader_idx].compact_log_only(idxs[2]);
    nodes[leader_idx].mark_snapshot_inflight(follower_id, true);
    // Set follower's next_index <= snapshot_index (simulating a lagging learner/follower).
    if let Some(p) = nodes[leader_idx].progress.get_mut(&follower_id) {
        p.next_index = 1;
        p.match_index = 0;
    }
    let _ = nodes[leader_idx].take_ready();

    // Advance past heartbeat_interval_ms: leader MUST STILL send empty heartbeat to follower!
    now += 100;
    nodes[leader_idx].tick(now);
    let ready = nodes[leader_idx].take_ready();
    let sent_hb = ready.messages.iter().any(|m| {
        m.to == follower_id
            && matches!(
                &m.msg,
                RaftMessage::AppendEntriesReq { entries, .. } if entries.is_empty()
            )
    });
    assert!(
        sent_hb,
        "leader MUST keep sending empty heartbeats to follower while streaming snapshot is inflight!"
    );
}

#[test]
fn test_p0_snapshot_captures_cluster_config_at_applied_index() {
    let mut node = RaftCore::new(RaftConfig::new(1, vec![1]), 0, None, None, vec![], vec![]);
    let mut now = 0u64;
    for _ in 0..20 {
        now += 50;
        node.tick(now);
        let r = node.take_ready();
        if let Some(b) = r.persist {
            node.on_persisted(b.batch_id, now);
        }
        if node.is_leader() {
            break;
        }
    }
    assert!(node.is_leader());
    let data_idx = node
        .propose_batch(vec![(None, Bytes::from_static(b"k1"))], now)
        .expect("propose data")[0];
    let r = node.take_ready();
    if let Some(b) = r.persist {
        node.on_persisted(b.batch_id, now);
    }
    assert!(node.commit_index() >= data_idx);

    // Now commit a ConfChange adding learner node 2 at a higher log index.
    let cc_idx = node
        .propose_conf_change(
            ConfChange::AddNode {
                id: 2,
                name: "n2".into(),
                peer_urls: vec!["http://127.0.0.1:2380".into()],
                client_urls: vec![],
                is_learner: true,
            },
            now,
        )
        .expect("propose conf change");
    let r = node.take_ready();
    if let Some(b) = r.persist {
        node.on_persisted(b.batch_id, now);
    }
    assert!(node.commit_index() >= cc_idx);
    assert!(node.cluster_config().contains(2));

    // A snapshot taken at `data_idx` (< `cc_idx`) MUST NOT include node 2 yet!
    let cc_at_data = node.cluster_config_at(data_idx);
    assert!(
        !cc_at_data.contains(2),
        "cluster_config_at(applied_index) must reflect config BEFORE later committed ConfChange!"
    );
    let cc_at_cc = node.cluster_config_at(cc_idx);
    assert!(cc_at_cc.contains(2));
}

#[test]
fn test_p0_alarm_report_peer_wire_and_leader_dispatch() {
    let mut nodes = make_3node_cores();
    let mut now = 0u64;
    for _ in 0..40 {
        now += 50;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.is_leader()) {
            break;
        }
    }
    let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
    let follower_idx = (leader_idx + 1) % 3;
    let follower_id = nodes[follower_idx].node_id();
    assert!(nodes[follower_idx].queue_alarm_report(true, 1));
    let ready = nodes[follower_idx].take_ready();
    let report_msg = ready
        .messages
        .into_iter()
        .find(|m| matches!(m.msg, RaftMessage::AlarmReport { .. }))
        .expect("follower emitted AlarmReport");
    // Verify wire encode/decode round-trip.
    let mut wire_buf = bytes::BytesMut::new();
    crate::wire::encode_message(&report_msg.msg, &mut wire_buf);
    let decoded = crate::wire::decode_message(wire_buf.freeze()).expect("decode AlarmReport");
    assert_eq!(decoded, report_msg.msg);

    nodes[leader_idx].step(decoded, now);
    let leader_ready = nodes[leader_idx].take_ready();
    assert_eq!(leader_ready.alarm_reports, vec![(follower_id, true, 1)]);
}

#[test]
fn test_p0_curp_recovery_requires_superquorum_rejects_single_witness() {
    let mut nodes = make_3node_cores();
    let mut now = 0u64;
    for _ in 0..40 {
        now += 25;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.is_leader()) {
            break;
        }
    }
    let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
    let w1_idx = (leader_idx + 1) % 3;
    let w2_idx = (leader_idx + 2) % 3;

    // Conflicting commands A and B on same key "k":
    // - A only reached leader + w1 (only 1 surviving witness!) -> NOT fast-committed for N=3!
    // - B only reached w2 (1 witness!) -> NOT fast-committed!
    // - C on disjoint key "ok" reached ALL 3 replicas (2 surviving witnesses) -> fast-committed!
    let pid_a = ProposeId {
        client_id: 10,
        seq_num: 1,
    };
    let pid_b = ProposeId {
        client_id: 1, // deliberately smaller ID than A to expose arbitrary ProposeId sorting!
        seq_num: 1,
    };
    let pid_c = ProposeId {
        client_id: 20,
        seq_num: 1,
    };
    let span_k = smallvec::smallvec![KeySpan::Single(Bytes::from_static(b"k"))];
    let span_ok = smallvec::smallvec![KeySpan::Single(Bytes::from_static(b"ok"))];

    nodes[leader_idx].propose_curp(pid_a, Bytes::from_static(b"A"), span_k.clone(), now);
    nodes[w1_idx].propose_curp(pid_a, Bytes::from_static(b"A"), span_k.clone(), now);
    nodes[w2_idx].propose_curp(pid_b, Bytes::from_static(b"B"), span_k, now);

    nodes[leader_idx].propose_curp(pid_c, Bytes::from_static(b"C"), span_ok.clone(), now);
    nodes[w1_idx].propose_curp(pid_c, Bytes::from_static(b"C"), span_ok.clone(), now);
    nodes[w2_idx].propose_curp(pid_c, Bytes::from_static(b"C"), span_ok, now);

    for n in &mut nodes {
        let r = n.take_ready();
        if let Some(b) = r.persist {
            n.on_persisted(b.batch_id, now);
        }
        let _ = n.take_ready();
    }

    // Kill old leader; let survivors {w1, w2} elect a new leader!
    let mut survivors: Vec<RaftCore> = nodes
        .into_iter()
        .enumerate()
        .filter(|(i, _)| *i != leader_idx)
        .map(|(_, n)| n)
        .collect();

    let mut committed_pids = Vec::new();
    for _ in 0..80 {
        now += 25;
        for n in &mut survivors {
            n.tick(now);
        }
        for (_nid, ents) in deliver_all(&mut survivors, now) {
            for e in ents {
                if let Some(p) = e.propose_id {
                    committed_pids.push(p);
                }
            }
        }
        if survivors.iter().any(|n| n.is_leader_term_ready()) {
            break;
        }
    }
    assert!(
        committed_pids.contains(&pid_c),
        "fast-committed command C (present on 2/2 surviving voters) MUST be recovered!"
    );
    assert!(
        !committed_pids.contains(&pid_b),
        "single-witness conflicting command B MUST NOT be recovered!"
    );
    assert!(
        !committed_pids.contains(&pid_a),
        "single-surviving-witness command A (not fast-committed for N=3) MUST NOT be recovered!"
    );
}

#[test]
fn test_p0_curp_recovery_sets_term_start_index_to_last_recovered_entry() {
    let mut nodes = make_3node_cores();
    let mut now = 0u64;
    for _ in 0..40 {
        now += 25;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.is_leader()) {
            break;
        }
    }
    let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
    // Insert 3 disjoint CURP commands on ALL 3 nodes without delivering AppendEntries.
    for i in 1..=3u64 {
        let pid = ProposeId {
            client_id: 50,
            seq_num: i,
        };
        let span = smallvec::smallvec![KeySpan::Single(Bytes::from(format!("rk-{i}")))];
        for n in &mut nodes {
            n.propose_curp(pid, Bytes::from(format!("v-{i}")), span.clone(), now);
        }
    }
    for n in &mut nodes {
        let r = n.take_ready();
        if let Some(b) = r.persist {
            n.on_persisted(b.batch_id, now);
        }
        let _ = n.take_ready();
    }
    // Kill old leader; let survivors elect a new leader.
    let mut survivors: Vec<RaftCore> = nodes
        .into_iter()
        .enumerate()
        .filter(|(i, _)| *i != leader_idx)
        .map(|(_, n)| n)
        .collect();

    for _ in 0..80 {
        now += 25;
        for n in &mut survivors {
            n.tick(now);
        }
        deliver_all(&mut survivors, now);
        if survivors.iter().any(|n| n.is_leader()) {
            break;
        }
    }
    let new_leader = survivors
        .iter()
        .find(|n| n.is_leader())
        .expect("new leader");
    assert_eq!(
        new_leader.term_start_index,
        new_leader.log.last_index(),
        "term_start_index MUST be the LAST recovered entry index (not the first)!"
    );
    assert!(
        new_leader.last_non_curp_index >= new_leader.term_start_index,
        "last_non_curp_index must cover the recovery batch"
    );
}

#[test]
fn test_p0_curp_leader_retry_never_double_appends_log() {
    let mut nodes = make_3node_cores();
    let mut now = 0u64;
    for _ in 0..40 {
        now += 25;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.is_leader()) {
            break;
        }
    }
    let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
    let base_last = nodes[leader_idx].log.last_index();

    // 1. Conflict-free retry on leader before commit.
    let pid1 = ProposeId {
        client_id: 7,
        seq_num: 1,
    };
    let span1 = smallvec::smallvec![KeySpan::Single(Bytes::from_static(b"dedup-k"))];
    let o1 = nodes[leader_idx].propose_curp(pid1, Bytes::from_static(b"v1"), span1.clone(), now);
    let o2 = nodes[leader_idx].propose_curp(pid1, Bytes::from_static(b"v1"), span1.clone(), now);
    assert_eq!(
        nodes[leader_idx].log.last_index(),
        base_last + 1,
        "retrying conflict-free CURP propose on leader MUST NOT append a duplicate log entry!"
    );
    assert_eq!(o1, o2);

    // 2. Conflicting command retry on leader before commit.
    let pid2 = ProposeId {
        client_id: 8,
        seq_num: 1,
    };
    let c1 = nodes[leader_idx].propose_curp(pid2, Bytes::from_static(b"v2"), span1.clone(), now);
    let c2 = nodes[leader_idx].propose_curp(pid2, Bytes::from_static(b"v2"), span1, now);
    assert_eq!(
        nodes[leader_idx].log.last_index(),
        base_last + 2,
        "retrying conflicting CURP propose on leader MUST NOT append a duplicate log entry!"
    );
    assert_eq!(c1, c2);
}

#[test]
fn test_p1_strict_reconfig_check_protects_active_quorum() {
    let mut nodes = make_3node_cores();
    let mut now = 0u64;
    for _ in 0..80 {
        now += 25;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.is_leader() && n.commit_index() >= 1) {
            break;
        }
    }
    let leader_id = nodes
        .iter()
        .find(|n| n.is_leader())
        .expect("leader")
        .node_id();
    let dead_idx = nodes
        .iter()
        .position(|n| n.node_id() != leader_id)
        .expect("follower");
    let dead_id = nodes[dead_idx].node_id();
    nodes.remove(dead_idx);
    let survivor_id = nodes
        .iter()
        .find(|n| n.node_id() != leader_id)
        .expect("survivor")
        .node_id();

    // Advance time past election_timeout_max_ms so leader knows `dead_id` is unreachable.
    for _ in 0..35 {
        now += 25;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
    }
    let leader_idx = nodes
        .iter()
        .position(|n| n.node_id() == leader_id)
        .expect("leader");

    // 1. Adding a 4th voter when only 2/3 voters are active (new quorum = 3) MUST fail!
    assert!(matches!(
        nodes[leader_idx].propose_conf_change(
            ConfChange::AddNode {
                id: 4,
                name: "kvox-4".into(),
                peer_urls: vec!["http://127.0.0.1:24104".into()],
                client_urls: Vec::new(),
                is_learner: false,
            },
            now,
        ),
        Err(ConsensusError::UnhealthyCluster)
    ));

    // 2. Removing the HEALTHY survivor while `dead_id` is down leaves 1 < quorum(2)=2 -> MUST fail!
    assert!(matches!(
        nodes[leader_idx].propose_conf_change(ConfChange::RemoveNode { id: survivor_id }, now),
        Err(ConsensusError::UnhealthyCluster)
    ));

    // 3. Removing the DEAD member is safe (2 active >= quorum(2)=2) -> MUST succeed!
    assert!(nodes[leader_idx]
        .propose_conf_change(ConfChange::RemoveNode { id: dead_id }, now)
        .is_ok());
}

#[test]
fn test_r16_follower_read_index_strict_quorum_and_stepdown_safety() {
    let mut nodes = make_3node_cores();
    let mut now = 0u64;
    for _ in 0..40 {
        now += 25;
        for n in &mut nodes {
            n.tick(now);
        }
        deliver_all(&mut nodes, now);
        if nodes.iter().any(|n| n.is_leader() && n.commit_index() >= 1) {
            break;
        }
    }
    let leader_idx = nodes.iter().position(|n| n.is_leader()).expect("leader");
    let follower_idx = (leader_idx + 1) % 3;
    let _ = nodes[leader_idx]
        .propose_batch(vec![(None, Bytes::from_static(b"k=v"))], now)
        .expect("propose");
    deliver_all(&mut nodes, now);
    let committed = nodes[leader_idx].commit_index();
    assert!(committed >= 2);

    // 1. Voting follower requests local ReadIndex under strict --lease-read=false!
    let req_id = nodes[follower_idx]
        .request_follower_read_index(now)
        .expect("follower read index req");
    let follower_id = nodes[follower_idx].node_id();
    // Drive 1 round of ReadIndexReq -> Leader heartbeat -> AppendEntriesResp -> ReadIndexResp
    let mut got_ready = None;
    for _ in 0..6 {
        let mut msgs = Vec::new();
        for n in &mut nodes {
            let r = n.take_ready();
            if let Some(b) = r.persist {
                n.on_persisted(b.batch_id, now);
            }
            if n.node_id() == follower_id {
                for (rid, ridx) in r.ready_reads {
                    if rid == req_id {
                        got_ready = Some(ridx);
                    }
                }
            }
            msgs.extend(r.messages);
        }
        for m in msgs {
            if let Some(dst) = nodes.iter_mut().find(|n| n.node_id() == m.to) {
                dst.step(m.msg, now);
            }
        }
    }
    assert_eq!(
        got_ready,
        Some(committed),
        "follower ReadIndex must return exact quorum-confirmed leader commit_index"
    );
    assert!(
        nodes[follower_idx].commit_index() >= committed,
        "follower must also have received leader_commit >= read_index"
    );

    // 2. Partitioned follower request MUST time out via `failed_reads` (never hang!).
    let req2 = nodes[follower_idx]
        .request_follower_read_index(now)
        .expect("follower read req 2");
    let _ = nodes[follower_idx].take_ready(); // drop outbound ReadIndexReq!
    now += nodes[follower_idx].config().election_timeout_min_ms + 10;
    nodes[follower_idx].tick(now);
    let r2 = nodes[follower_idx].take_ready();
    assert!(
        r2.failed_reads.contains(&req2),
        "stale follower ReadIndex must fail cleanly on timeout"
    );
}
