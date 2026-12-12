use super::*;
use crate::key_range::prefix_end;
use kvox_storage::{ColdLogConfig, DiskColdLog, SyncMode};
use proptest::prelude::*;
use tempfile::tempdir;

fn put_cmd(k: &'static [u8], v: &'static [u8]) -> StateMachineCommand {
    StateMachineCommand::Put(PutCmd {
        key: Bytes::from_static(k),
        value: Bytes::from_static(v),
        lease: 0,
        prev_kv: true,
        ignore_value: false,
        ignore_lease: false,
    })
}

fn range_single(k: &'static [u8], rev: i64) -> RangeCmd {
    RangeCmd {
        key: Bytes::from_static(k),
        range_end: Bytes::new(),
        limit: 0,
        revision: rev,
        sort_order: 0,
        sort_target: 0,
        keys_only: false,
        count_only: false,
        min_mod_revision: 0,
        max_mod_revision: 0,
        min_create_revision: 0,
        max_create_revision: 0,
    }
}

#[test]
fn test_mvcc_put_range_history_compact_delete() {
    let store = MvccStore::new();
    assert_eq!(store.current_revision(), 1);

    let r1 = store.apply(&put_cmd(b"a", b"v1")).expect("put v1");
    assert_eq!(r1.revision, 2);
    let r2 = store.apply(&put_cmd(b"a", b"v2")).expect("put v2");
    assert_eq!(r2.revision, 3);
    let r3 = store.apply(&put_cmd(b"b", b"vb")).expect("put b");
    assert_eq!(r3.revision, 4);

    let hist = store.range(&range_single(b"a", 2)).expect("range rev 2");
    assert_eq!(hist.kvs.len(), 1);
    assert_eq!(hist.kvs[0].value, Bytes::from_static(b"v1"));
    assert_eq!(hist.kvs[0].version, 1);

    let latest = store.range(&range_single(b"a", 0)).expect("range latest");
    assert_eq!(latest.kvs[0].value, Bytes::from_static(b"v2"));
    assert_eq!(latest.kvs[0].version, 2);
    assert_eq!(latest.kvs[0].create_revision, 2);
    assert_eq!(latest.kvs[0].mod_revision, 3);

    let d0 = store
        .apply(&StateMachineCommand::DeleteRange(DeleteRangeCmd {
            key: Bytes::from_static(b"missing"),
            range_end: Bytes::new(),
            prev_kv: false,
        }))
        .expect("delete missing");
    assert_eq!(d0.revision, 4);

    store
        .apply(&StateMachineCommand::Compact { revision: 3 })
        .expect("compact 3");
    assert_eq!(
        store.range(&range_single(b"a", 2)).unwrap_err(),
        MvccError::Compacted(3)
    );
    let at3 = store.range(&range_single(b"a", 3)).expect("range rev 3");
    assert_eq!(at3.kvs[0].value, Bytes::from_static(b"v2"));

    let pref = store
        .range(&RangeCmd {
            key: Bytes::from_static(b"a"),
            range_end: prefix_end(b"a"),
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
        .expect("prefix");
    assert_eq!(pref.count, 1);
}

#[test]
fn test_tiered_cold_history_large_values_compact_defrag_and_delta_snap() {
    let dir = tempdir().expect("tempdir");
    let mut ccfg = ColdLogConfig::new(dir.path(), SyncMode::Fsync);
    ccfg.segment_bytes = 4096;
    ccfg.cache_bytes = 8192;
    let cold = Arc::new(DiskColdLog::open(ccfg.clone()).expect("open cold"));
    let mcfg = MvccConfig {
        large_value_threshold: 256,
        hot_history_spill_len: 4,
        hot_rev_events_limit: 8,
        rev_event_block_size: 4,
        ..MvccConfig::default()
    };
    let store = MvccStore::with_cold_backend(cold.clone(), mcfg.clone());

    // Write 50 versions of a hot key + 5 large values (>256B) to force cold spills & rotations.
    for i in 1..=50i64 {
        store
            .apply(&StateMachineCommand::Put(PutCmd {
                key: Bytes::from_static(b"hot/k"),
                value: Bytes::from(format!("val-{i:04}")),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .expect("put hot");
    }
    let big_payload = Bytes::from(vec![0x5Au8; 1024]);
    store
        .apply(&StateMachineCommand::Put(PutCmd {
            key: Bytes::from_static(b"big/obj"),
            value: big_payload.clone(),
            lease: 0,
            prev_kv: false,
            ignore_value: false,
            ignore_lease: false,
        }))
        .expect("put big");

    // Verify historical read from spilled cold chunks AND fast read of large cold value!
    let hist_10 = store.range(&range_single(b"hot/k", 11)).expect("rev 11");
    assert_eq!(hist_10.kvs[0].value, Bytes::from_static(b"val-0010"));
    let (_, big_got) = store.fast_point_read_slice(b"big/obj").expect("fast big");
    assert_eq!(big_got.expect("big some").value, big_payload);

    // Verify historical Watch replay across spilled rev_blocks!
    let (_, evs) = store
        .events_since(5, &KeyRange::single(Bytes::from_static(b"hot/k")))
        .expect("events_since");
    assert_eq!(evs.len(), 47); // revs 5..=51

    // Capture local full snapshot, mutate more keys, capture incremental local delta!
    let full_snap = store.snapshot_local_full().expect("local full");
    store.set_pinned_snapshot_segs(full_snap.referenced_cold_segs.clone());

    store.apply(&put_cmd(b"delta/k1", b"dv1")).expect("put d1");
    store
        .apply(&put_cmd(b"hot/k", b"val-after-full"))
        .expect("put d2");
    let delta_snap = store.snapshot_local_delta().expect("local delta");

    // Restore full + delta into a fresh MvccStore sharing the same DiskColdLog -> exact hash!
    let (h_orig, r_orig, _) = store.hash_kv(0).expect("hash orig");
    let restored = MvccStore::with_cold_backend(cold.clone(), mcfg.clone());
    restored
        .restore_snapshot(&full_snap.data)
        .expect("restore full");
    restored
        .apply_local_delta(&delta_snap.data)
        .expect("apply delta");
    let (h_rest, r_rest, _) = restored.hash_kv(0).expect("hash rest");
    assert_eq!(h_orig, h_rest);
    assert_eq!(r_orig, r_rest);
    assert_eq!(
        restored
            .range(&range_single(b"hot/k", 11))
            .expect("hist after restore")
            .kvs[0]
            .value,
        Bytes::from_static(b"val-0010")
    );
    assert_eq!(
        restored
            .range(&range_single(b"delta/k1", 0))
            .expect("delta k1")
            .kvs[0]
            .value,
        Bytes::from_static(b"dv1")
    );

    // Compact + Defragment must reclaim cold disk space while preserving latest keys!
    let cur = store.current_revision();
    let bytes_before = store.cold_disk_bytes();
    store
        .apply(&StateMachineCommand::Compact { revision: cur })
        .expect("compact");
    store.defragment().expect("defrag");
    let bytes_after = store.cold_disk_bytes();
    assert!(
        bytes_after < bytes_before,
        "expected defragment to shrink cold bytes ({bytes_before} -> {bytes_after})"
    );
    assert_eq!(
        store
            .range(&range_single(b"big/obj", 0))
            .expect("big after defrag")
            .kvs[0]
            .value,
        big_payload
    );
}

#[test]
fn test_k8s_txn_compare_value_missing_key_and_alarms() {
    let store = MvccStore::new();
    // Compare VALUE != "foo" on missing key MUST evaluate to FALSE (exact etcd semantics!).
    let txn = TxnCmd {
        compare: vec![CompareCmd {
            op: CompareOp::NotEqual,
            key: Bytes::from_static(b"nonexistent"),
            range_end: Bytes::new(),
            target: CompareTargetValue::Value(Bytes::from_static(b"foo")),
        }],
        success: vec![TxnOp::Range(range_single(b"nonexistent", 0))],
        failure: vec![TxnOp::Range(range_single(b"nonexistent", 0))],
    };
    assert!(txn.is_readonly());
    let ro_out = store.eval_readonly_txn(&txn).expect("readonly txn");
    assert!(!ro_out.succeeded);

    // Test Alarm activate -> get -> deactivate!
    assert!(!store.has_nospace_alarm());
    store
        .apply(&StateMachineCommand::Alarm {
            action: AlarmAction::Activate,
            member_id: 1,
            alarm: AlarmType::NoSpace,
        })
        .expect("activate");
    assert!(store.has_nospace_alarm());
    assert_eq!(store.alarms().len(), 1);
    store
        .apply(&StateMachineCommand::Alarm {
            action: AlarmAction::Deactivate,
            member_id: 0,
            alarm: AlarmType::NoSpace,
        })
        .expect("deactivate");
    assert!(!store.has_nospace_alarm());
    assert!(store.alarms().is_empty());
}

#[test]
fn test_txn_cas_and_single_revision_and_lease_revoke() {
    let store = MvccStore::new();
    store
        .apply(&StateMachineCommand::LeaseGrant { id: 42, ttl: 10 })
        .expect("grant");

    let txn = StateMachineCommand::Txn(TxnCmd {
        compare: vec![CompareCmd {
            op: CompareOp::Equal,
            key: Bytes::from_static(b"k1"),
            range_end: Bytes::new(),
            target: CompareTargetValue::Version(0),
        }],
        success: vec![
            TxnOp::Put(PutCmd {
                key: Bytes::from_static(b"k1"),
                value: Bytes::from_static(b"1"),
                lease: 42,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }),
            TxnOp::Put(PutCmd {
                key: Bytes::from_static(b"k2"),
                value: Bytes::from_static(b"2"),
                lease: 42,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }),
        ],
        failure: vec![],
    });
    let out = store.apply(&txn).expect("txn");
    assert_eq!(out.revision, 2);
    assert_eq!(out.events.len(), 2);
    assert_eq!(
        store.range(&range_single(b"k1", 0)).expect("k1").kvs[0].mod_revision,
        2
    );
    assert_eq!(
        store.range(&range_single(b"k2", 0)).expect("k2").kvs[0].mod_revision,
        2
    );

    let rev_out = store
        .apply(&StateMachineCommand::LeaseRevoke { id: 42 })
        .expect("revoke");
    assert_eq!(rev_out.revision, 3);
    assert_eq!(rev_out.events.len(), 2);
    assert!(store
        .range(&range_single(b"k1", 0))
        .expect("k1")
        .kvs
        .is_empty());
    assert!(store
        .range(&range_single(b"k2", 0))
        .expect("k2")
        .kvs
        .is_empty());
}

#[test]
fn test_snapshot_restore_preserves_hash_and_fast_shards() {
    let store = MvccStore::new();
    store.apply(&put_cmd(b"k1", b"v1")).expect("p1");
    store.apply(&put_cmd(b"k2", b"v2")).expect("p2");
    store.apply(&put_cmd(b"k1", b"v1b")).expect("p3");

    let (h1, rev1, _) = store.hash_kv(0).expect("hash1");
    let snap = store.snapshot_bytes();

    let restored = MvccStore::new();
    restored.restore_snapshot(&snap).expect("restore");
    let (h2, rev2, _) = restored.hash_kv(0).expect("hash2");
    assert_eq!(h1, h2);
    assert_eq!(rev1, rev2);
    assert_eq!(
        restored.range(&range_single(b"k1", 0)).expect("r").kvs[0].value,
        Bytes::from_static(b"v1b")
    );
}

proptest! {
    #[test]
    fn prop_mvcc_point_shards_match_btree_and_snapshot(
        ops in prop::collection::vec((0u8..4, 0u8..8, 0u8..100), 1..80)
    ) {
        let cold = Arc::new(MemColdLog::new(2048));
        let cfg = MvccConfig {
            large_value_threshold: 32,
            hot_history_spill_len: 3,
            hot_rev_events_limit: 4,
            rev_event_block_size: 4,
            ..MvccConfig::default()
        };
        let store = MvccStore::with_cold_backend(cold, cfg.clone());
        let mut model: BTreeMap<Bytes, Bytes> = BTreeMap::new();

        for (op, kidx, v) in ops {
            let key = Bytes::from(format!("k{kidx}"));
            match op {
                0 | 1 => {
                    let val = if v % 5 == 0 {
                        Bytes::from(format!("big-{v:03}-{}", "z".repeat(48)))
                    } else {
                        Bytes::from(format!("v{v}"))
                    };
                    store.apply(&StateMachineCommand::Put(PutCmd {
                        key: key.clone(),
                        value: val.clone(),
                        lease: 0,
                        prev_kv: false,
                        ignore_value: false,
                        ignore_lease: false,
                    })).expect("put");
                    model.insert(key, val);
                }
                2 => {
                    store.apply(&StateMachineCommand::DeleteRange(DeleteRangeCmd {
                        key: key.clone(),
                        range_end: Bytes::new(),
                        prev_kv: false,
                    })).expect("del");
                    model.remove(&key);
                }
                _ => {
                    let cur = store.current_revision();
                    if cur > 1 {
                        let _ = store.apply(&StateMachineCommand::Compact { revision: cur - 1 });
                    }
                }
            }
        }

        // Verify fast shards match model for every key!
        for kidx in 0..8u8 {
            let key = Bytes::from(format!("k{kidx}"));
            let got = store.fast_point_read_slice(&key).expect("fast").1.map(|kv| kv.value);
            prop_assert_eq!(got, model.get(&key).cloned());
        }

        // Verify portable snapshot roundtrip preserves exact state & hash!
        let (h1, r1, _) = store.hash_kv(0).expect("h1");
        let snap = store.snapshot_bytes();
        let restored = MvccStore::with_cold_backend(Arc::new(MemColdLog::new(2048)), cfg);
        restored.restore_snapshot(&snap).expect("restore");
        let (h2, r2, _) = restored.hash_kv(0).expect("h2");
        prop_assert_eq!(h1, h2);
        prop_assert_eq!(r1, r2);
    }
}

#[test]
fn test_adaptive_paged_index_bounded_cache_spill_compact_defrag_and_streaming_snaps() {
    let dir = tempdir().expect("tempdir");
    let mut ccfg = ColdLogConfig::new(dir.path(), SyncMode::Fsync);
    ccfg.segment_bytes = 64 * 1024;
    ccfg.cache_bytes = 32 * 1024;
    let cold = Arc::new(DiskColdLog::open(ccfg).expect("open cold"));

    // Tight 256 KiB memory budget so 2,000 keys with 512 B values (~1 MiB dataset)
    // MUST trigger 0 B value spilling, bounded point_shards eviction, and Hybrid PagedIndex flushes!
    let mcfg = MvccConfig {
        large_value_threshold: 4096,
        hot_history_spill_len: 4,
        hot_rev_events_limit: 64,
        rev_event_block_size: 16,
        memory_budget_bytes: 256 * 1024,
        point_cache_max_bytes: 48 * 1024,
        paged_block_cache_bytes: 32 * 1024,
        paged_block_target_bytes: 4 * 1024,
        max_range_response_bytes: 16 * 1024,
    };
    let store = MvccStore::with_cold_backend(cold.clone(), mcfg.clone());
    let mut expected: BTreeMap<Bytes, Bytes> = BTreeMap::new();

    for i in 0..2_000usize {
        let key = Bytes::from(format!("paged/k/{i:05}"));
        let val = Bytes::from(format!("v-{i:05}-{}", "x".repeat(480)));
        store
            .apply(&StateMachineCommand::Put(PutCmd {
                key: key.clone(),
                value: val.clone(),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .expect("put");
        expected.insert(key, val);
    }

    // Verify all 3 OOM protections triggered automatically!
    assert!(
        store.paged_flushes_total() > 0,
        "expected Hybrid PagedIndex flush under tight RAM budget"
    );
    assert!(
        store.paged_block_count() > 0,
        "expected on-disk SST index blocks"
    );
    assert!(
        store.value_spills_under_pressure_total() > 0,
        "expected 0B pressure value spilling for 490B values (< 4KiB normal threshold)"
    );
    assert!(
        store.point_cache_bytes() <= mcfg.point_cache_max_bytes,
        "point cache exceeded cap: {} > {}",
        store.point_cache_bytes(),
        mcfg.point_cache_max_bytes
    );
    assert!(
        store.hot_ram_bytes() < mcfg.memory_budget_bytes,
        "hot RAM must remain strictly capped below budget: {} >= {}",
        store.hot_ram_bytes(),
        mcfg.memory_budget_bytes
    );

    // Shadow overwrite + delete + range delete across paged & mem keys!
    for i in (0..200).step_by(2) {
        let key = Bytes::from(format!("paged/k/{i:05}"));
        let val = Bytes::from(format!("updated-{i:05}"));
        store
            .apply(&StateMachineCommand::Put(PutCmd {
                key: key.clone(),
                value: val.clone(),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .expect("update shadowed");
        expected.insert(key, val);
    }
    // Delete range [paged/k/00500, paged/k/00700)
    let del_out = store
        .apply(&StateMachineCommand::DeleteRange(DeleteRangeCmd {
            key: Bytes::from_static(b"paged/k/00500"),
            range_end: Bytes::from_static(b"paged/k/00700"),
            prev_kv: false,
        }))
        .expect("delete range across paged");
    if let CommandResult::DeleteRange(dro) = del_out.result {
        assert_eq!(dro.deleted, 200);
    } else {
        panic!("expected DeleteRange");
    }
    for i in 500..700 {
        expected.remove(&Bytes::from(format!("paged/k/{i:05}")));
    }

    // Verify point lookups (both cache hit & cache miss fallback to PagedIndex)!
    for i in [0usize, 1, 100, 499, 500, 699, 700, 1500, 1999] {
        let key = Bytes::from(format!("paged/k/{i:05}"));
        let got = store
            .fast_point_read_slice(&key)
            .expect("fast")
            .1
            .map(|kv| kv.value);
        assert_eq!(got, expected.get(&key).cloned(), "mismatch at key {i}");
    }

    // Verify multi-key Range response byte fuse trips on unbounded range (16 KiB limit),
    // while paginated range & single-key large value succeed!
    let full_range = RangeCmd {
        key: Bytes::from_static(b"paged/"),
        range_end: prefix_end(b"paged/"),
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
    };
    assert!(matches!(
        store.range(&full_range),
        Err(MvccError::ResponseTooLarge(_))
    ));
    let unlimited = store
        .range_with_byte_limit(&full_range, 0)
        .expect("unlimited range");
    assert_eq!(unlimited.kvs.len(), expected.len());
    for (kv, (ek, ev)) in unlimited.kvs.iter().zip(expected.iter()) {
        assert_eq!(&kv.key, ek);
        assert_eq!(&kv.value, ev);
    }

    // Verify streaming MVC3 local full snapshot roundtrip!
    let (h_before, rev_before, _) = store.hash_kv(0).expect("hash before");
    let mut local_v3 = Vec::new();
    let (srev, segs) = store
        .stream_local_full(&mut local_v3)
        .expect("stream local v3");
    assert_eq!(srev, rev_before);
    assert_eq!(&local_v3[0..4], b"MVC3");
    store.set_pinned_snapshot_segs(segs);

    let local_restored = MvccStore::with_cold_backend(cold.clone(), mcfg.clone());
    local_restored
        .restore_snapshot_reader(&mut Cursor::new(&local_v3))
        .expect("restore mvc3");
    let (h_local, rev_local, _) = local_restored.hash_kv(0).expect("hash local");
    assert_eq!(h_local, h_before);
    assert_eq!(rev_local, rev_before);

    // Verify streaming MVCS portable snapshot + exact kv_hash + mid-restore PagedIndex flush!
    let mut portable_stream = Vec::new();
    let meta = store
        .stream_portable_snapshot(&mut portable_stream)
        .expect("stream portable");
    assert_eq!(&portable_stream[0..4], b"MVCS");
    assert_eq!(meta.revision, rev_before);
    assert_eq!(meta.key_count as usize, expected.len());
    assert_eq!(meta.kv_hash, h_before);

    let dir2 = tempdir().expect("tempdir2");
    let cold2 = Arc::new(
        DiskColdLog::open(ColdLogConfig::new(dir2.path(), SyncMode::Fsync)).expect("cold2"),
    );
    let portable_restored = MvccStore::with_cold_backend(cold2, mcfg.clone());
    portable_restored
        .restore_snapshot_reader(&mut Cursor::new(&portable_stream))
        .expect("restore mvcs");
    let (h_port, rev_port, _) = portable_restored.hash_kv(0).expect("hash port");
    assert_eq!(h_port, h_before);
    assert_eq!(rev_port, rev_before);
    assert!(
        portable_restored.paged_flushes_total() > 0,
        "expected mid-restore PagedIndex flush under tight budget"
    );

    // Verify Compact + Defragment on Hybrid PagedIndex reclaims dead deleted keys & remaps pointers cleanly!
    let cur = store.current_revision();
    store
        .apply(&StateMachineCommand::Compact { revision: cur })
        .expect("compact paged");
    let (h_after_compact, _, _) = store.hash_kv(0).expect("hash after compact");
    store.defragment().expect("defrag paged");
    let (h_after_defrag, _, _) = store.hash_kv(0).expect("hash after defrag");
    assert_eq!(h_after_defrag, h_after_compact);
    // Verify deleted key is truly gone even after compact + defrag!
    assert!(store
        .fast_point_read_slice(b"paged/k/00550")
        .expect("deleted check")
        .1
        .is_none());
    // Verify surviving paged key (including cached ColdPtr!) reads cleanly after defrag!
    assert_eq!(
        store
            .fast_point_read_slice(b"paged/k/01500")
            .expect("surviving check")
            .1
            .expect("some")
            .value,
        expected[&Bytes::from_static(b"paged/k/01500")]
    );
}

#[test]
fn test_p0_async_snapshot_concurrent_compact_no_paged_zombie_resurrection() {
    let cold = Arc::new(MemColdLog::new(1024 * 1024));
    let store = Arc::new(MvccStore::with_cold_backend(
        Arc::clone(&cold) as Arc<dyn ColdBackend>,
        MvccConfig::default(),
    ));

    // 1. Put "zombie" and flush it into PagedIndex.
    store
        .apply(&StateMachineCommand::Put(PutCmd {
            key: Bytes::from_static(b"zombie"),
            value: Bytes::from_static(b"must-stay-dead"),
            lease: 0,
            prev_kv: false,
            ignore_value: false,
            ignore_lease: false,
        }))
        .expect("put");
    store.relieve_memory_pressure(true).expect("flush to paged");
    assert!(store.paged_block_count() > 0);

    // 2. Delete "zombie" (lives as tombstone in `inner.keys` shadowing `paged`).
    store
        .apply(&StateMachineCommand::DeleteRange(DeleteRangeCmd {
            key: Bytes::from_static(b"zombie"),
            range_end: Bytes::new(),
            prev_kv: false,
        }))
        .expect("delete");
    let rev_after_del = store.current_revision();

    // 3. Begin async MVC3 snapshot at `rev_after_del` (pins `paged_runs` containing "zombie"!).
    let pit = store.begin_snapshot(true, false);

    // 4. CONCURRENT Compact runs while snapshot is active!
    store
        .apply(&StateMachineCommand::Compact {
            revision: rev_after_del,
        })
        .expect("concurrent compact");

    // 5. Finish streaming MVC3 snapshot and restore into fresh store.
    let mut snap_bytes = Vec::new();
    store
        .stream_local_full_pinned(pit, &mut snap_bytes)
        .expect("stream local full");

    let restored = MvccStore::with_cold_backend(cold, MvccConfig::default());
    restored
        .restore_snapshot_reader(&mut Cursor::new(&snap_bytes))
        .expect("restore");

    let out = restored
        .range(&RangeCmd {
            key: Bytes::from_static(b"zombie"),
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
        .expect("range");
    assert!(
        out.kvs.is_empty(),
        "deleted key MUST NOT resurrect as a zombie from paged_runs after concurrent Compact during async MVC3 snapshot!"
    );
}

#[test]
fn test_p0_delta_snapshot_remove_clears_paged_key() {
    let cold = Arc::new(MemColdLog::new(1024 * 1024));
    let store = Arc::new(MvccStore::with_cold_backend(
        Arc::clone(&cold) as Arc<dyn ColdBackend>,
        MvccConfig::default(),
    ));

    // 1. Put "k_paged" and flush it to PagedIndex, then take base MVC3 snapshot.
    store
        .apply(&StateMachineCommand::Put(PutCmd {
            key: Bytes::from_static(b"k_paged"),
            value: Bytes::from_static(b"stale-paged-val"),
            lease: 0,
            prev_kv: false,
            ignore_value: false,
            ignore_lease: false,
        }))
        .expect("put");
    store.relieve_memory_pressure(true).expect("flush to paged");
    let base = store.snapshot_local_full().expect("base snap");

    // 2. Delete + Compact so "k_paged" is completely removed -> build local delta.
    store
        .apply(&StateMachineCommand::DeleteRange(DeleteRangeCmd {
            key: Bytes::from_static(b"k_paged"),
            range_end: Bytes::new(),
            prev_kv: false,
        }))
        .expect("del");
    let rev = store.current_revision();
    store
        .apply(&StateMachineCommand::Compact { revision: rev })
        .expect("compact");
    let delta = store.snapshot_local_delta().expect("delta snap");

    // 3. Restore base + apply delta into fresh store -> "k_paged" MUST NOT resurrect!
    let restored = MvccStore::with_cold_backend(cold, MvccConfig::default());
    restored.restore_snapshot(&base.data).expect("restore base");
    restored
        .apply_local_delta(&delta.data)
        .expect("apply delta");
    let (_, got) = restored
        .fast_point_read_slice(b"k_paged")
        .expect("point read");
    assert!(
        got.is_none(),
        "DeltaOp::Remove MUST clear shadowed key from PagedIndex, not resurrect it!"
    );
}

#[test]
fn test_p0_paged_index_flush_rollback_on_cold_error() {
    struct FailingCold {
        inner: MemColdLog,
        fail_append: AtomicBool,
    }
    impl ColdBackend for FailingCold {
        fn append(&self, payload: &[u8]) -> kvox_storage::Result<kvox_storage::ColdPtr> {
            if self.fail_append.load(Ordering::Acquire) {
                return Err(kvox_storage::StorageError::Io(std::io::Error::other(
                    "simulated ENOSPC on cold append",
                )));
            }
            self.inner.append(payload)
        }
        fn read(&self, ptr: kvox_storage::ColdPtr) -> kvox_storage::Result<Bytes> {
            self.inner.read(ptr)
        }
        fn sync(&self) -> kvox_storage::Result<()> {
            self.inner.sync()
        }
        fn reclaim_unreferenced(
            &self,
            referenced_segs: &FxHashSet<u32>,
        ) -> kvox_storage::Result<u64> {
            self.inner.reclaim_unreferenced(referenced_segs)
        }
        fn defragment_rewrite(
            &self,
            live_ptrs: &[kvox_storage::ColdPtr],
        ) -> kvox_storage::Result<FxHashMap<kvox_storage::ColdPtr, kvox_storage::ColdPtr>> {
            self.inner.defragment_rewrite(live_ptrs)
        }
        fn disk_bytes(&self) -> u64 {
            self.inner.disk_bytes()
        }
        fn clear(&self) -> kvox_storage::Result<()> {
            self.inner.clear()
        }
    }

    let cold = Arc::new(FailingCold {
        inner: MemColdLog::new(1024 * 1024),
        fail_append: AtomicBool::new(false),
    });
    let store = MvccStore::with_cold_backend(
        Arc::clone(&cold) as Arc<dyn ColdBackend>,
        MvccConfig::default(),
    );
    store
        .apply(&StateMachineCommand::Put(PutCmd {
            key: Bytes::from_static(b"must-survive"),
            value: Bytes::from_static(b"precious-value"),
            lease: 0,
            prev_kv: false,
            ignore_value: false,
            ignore_lease: false,
        }))
        .expect("put");

    // Fail cold append during `relieve_memory_pressure(true)` (which calls `flush_mem_map`).
    cold.fail_append.store(true, Ordering::Release);
    let res = store.relieve_memory_pressure(true);
    assert!(res.is_err(), "flush_mem_map should fail on cold ENOSPC");

    // Live key MUST STILL BE INTACT (NOT wiped out by `std::mem::take` before I/O)!
    // Use a range scan (`range_end = "\0"`) which reads `inner.keys` + `inner.paged` directly!
    cold.fail_append.store(false, Ordering::Release);
    let out = store
        .range(&RangeCmd {
            key: Bytes::from_static(b"must-"),
            range_end: Bytes::from_static(b"must."),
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
        .expect("range after failed flush");
    assert_eq!(
        out.kvs.len(),
        1,
        "live keys MUST NOT be lost when PagedIndex::flush_mem_map encounters I/O error!"
    );
    assert_eq!(out.kvs[0].value, Bytes::from_static(b"precious-value"));
}

#[test]
fn test_p0_mvc3_snapshot_syncs_cold_after_scanning_keys() {
    struct SyncOrderCold {
        inner: MemColdLog,
        append_seq: AtomicU64,
        last_sync_seq: AtomicU64,
    }
    impl ColdBackend for SyncOrderCold {
        fn append(&self, payload: &[u8]) -> kvox_storage::Result<kvox_storage::ColdPtr> {
            let ptr = self.inner.append(payload)?;
            self.append_seq.fetch_add(1, Ordering::AcqRel);
            Ok(ptr)
        }
        fn read(&self, ptr: kvox_storage::ColdPtr) -> kvox_storage::Result<Bytes> {
            self.inner.read(ptr)
        }
        fn sync(&self) -> kvox_storage::Result<()> {
            self.inner.sync()?;
            let cur = self.append_seq.load(Ordering::Acquire);
            self.last_sync_seq.store(cur, Ordering::Release);
            Ok(())
        }
        fn reclaim_unreferenced(
            &self,
            referenced_segs: &FxHashSet<u32>,
        ) -> kvox_storage::Result<u64> {
            self.inner.reclaim_unreferenced(referenced_segs)
        }
        fn defragment_rewrite(
            &self,
            live_ptrs: &[kvox_storage::ColdPtr],
        ) -> kvox_storage::Result<FxHashMap<kvox_storage::ColdPtr, kvox_storage::ColdPtr>> {
            self.inner.defragment_rewrite(live_ptrs)
        }
        fn disk_bytes(&self) -> u64 {
            self.inner.disk_bytes()
        }
        fn clear(&self) -> kvox_storage::Result<()> {
            self.inner.clear()
        }
    }

    let cold = Arc::new(SyncOrderCold {
        inner: MemColdLog::new(1024 * 1024),
        append_seq: AtomicU64::new(0),
        last_sync_seq: AtomicU64::new(0),
    });
    let store = Arc::new(MvccStore::with_cold_backend(
        Arc::clone(&cold) as Arc<dyn ColdBackend>,
        MvccConfig::default(),
    ));
    // Write a key with a large value so it lands in cold storage, then take a local MVC3 snapshot.
    let large_val = Bytes::from(vec![b'z'; 4096]);
    for i in 0..32u32 {
        store
            .apply(&StateMachineCommand::Put(PutCmd {
                key: Bytes::from(format!("k-{i:03}")),
                value: large_val.clone(),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .expect("put");
    }
    let pin = store.begin_snapshot(false, false);
    let mut buf = Vec::new();
    let (rev, _) = store
        .stream_local_full_pinned(pin, &mut buf)
        .expect("stream_local_full_pinned");
    assert!(rev > 0);
    // Every cold append issued up through scanning `inner.keys` MUST have been synced.
    assert_eq!(
        cold.last_sync_seq.load(Ordering::Acquire),
        cold.append_seq.load(Ordering::Acquire),
        "MVC3 snapshot MUST call cold.sync() AFTER scanning inner.keys so no ColdPtr is unsynced"
    );
}

#[test]
fn test_p0_defragment_rollback_cleans_up_segments_and_preserves_data() {
    struct FailDefragCold {
        inner: MemColdLog,
        fail_after_appends: AtomicU64,
        append_count: AtomicU64,
        aborted_from_seg: AtomicU64,
    }
    impl ColdBackend for FailDefragCold {
        fn append(&self, payload: &[u8]) -> kvox_storage::Result<kvox_storage::ColdPtr> {
            let n = self.append_count.fetch_add(1, Ordering::AcqRel);
            let limit = self.fail_after_appends.load(Ordering::Acquire);
            if limit > 0 && n >= limit {
                return Err(kvox_storage::StorageError::Io(std::io::Error::other(
                    "simulated ENOSPC mid-defrag",
                )));
            }
            self.inner.append(payload)
        }
        fn read(&self, ptr: kvox_storage::ColdPtr) -> kvox_storage::Result<Bytes> {
            self.inner.read(ptr)
        }
        fn sync(&self) -> kvox_storage::Result<()> {
            self.inner.sync()
        }
        fn reclaim_unreferenced(
            &self,
            referenced_segs: &FxHashSet<u32>,
        ) -> kvox_storage::Result<u64> {
            self.inner.reclaim_unreferenced(referenced_segs)
        }
        fn defragment_rewrite(
            &self,
            live_ptrs: &[kvox_storage::ColdPtr],
        ) -> kvox_storage::Result<FxHashMap<kvox_storage::ColdPtr, kvox_storage::ColdPtr>> {
            self.inner.defragment_rewrite(live_ptrs)
        }
        fn begin_defrag_session(&self) -> kvox_storage::Result<u32> {
            self.inner.begin_defrag_session()
        }
        fn abort_defrag_session(&self, start_seg: u32) {
            self.aborted_from_seg
                .store(u64::from(start_seg), Ordering::Release);
            self.inner.abort_defrag_session(start_seg);
        }
        fn disk_bytes(&self) -> u64 {
            self.inner.disk_bytes()
        }
        fn clear(&self) -> kvox_storage::Result<()> {
            self.inner.clear()
        }
    }

    let cold = Arc::new(FailDefragCold {
        inner: MemColdLog::new(16 * 1024),
        fail_after_appends: AtomicU64::new(0),
        append_count: AtomicU64::new(0),
        aborted_from_seg: AtomicU64::new(u64::MAX),
    });
    let store = MvccStore::with_cold_backend(
        Arc::clone(&cold) as Arc<dyn ColdBackend>,
        MvccConfig {
            large_value_threshold: 64,
            ..MvccConfig::default()
        },
    );
    for i in 0..16u32 {
        store
            .apply(&StateMachineCommand::Put(PutCmd {
                key: Bytes::from(format!("df-{i:02}")),
                value: Bytes::from(vec![b'a' + (i as u8); 256]),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .expect("put");
    }
    // Fail on the 3rd append inside defragment_rewrite.
    let cur = cold.append_count.load(Ordering::Acquire);
    cold.fail_after_appends.store(cur + 3, Ordering::Release);
    let res = store.defragment_rewrite();
    assert!(res.is_err(), "defrag should fail on mid-flight ENOSPC");
    assert_ne!(
        cold.aborted_from_seg.load(Ordering::Acquire),
        u64::MAX,
        "failed defrag MUST call abort_defrag_session to clean up half-written segments"
    );
    // Disable failure injection and confirm all 16 live keys are still intact and readable!
    cold.fail_after_appends.store(0, Ordering::Release);
    let out = store
        .range(&RangeCmd {
            key: Bytes::from_static(b"df-"),
            range_end: Bytes::from_static(b"df."),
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
        .expect("range after aborted defrag");
    assert_eq!(out.kvs.len(), 16);
    assert_eq!(out.kvs[0].value, Bytes::from(vec![b'a'; 256]));
}

#[test]
fn test_p0_relieve_memory_pressure_sheds_memory_during_active_snapshot() {
    let cold = Arc::new(MemColdLog::new(1024 * 1024));
    let store = Arc::new(MvccStore::with_cold_backend(
        cold,
        MvccConfig {
            large_value_threshold: 4096,
            ..MvccConfig::default()
        },
    ));
    for i in 0..64u32 {
        store
            .apply(&StateMachineCommand::Put(PutCmd {
                key: Bytes::from(format!("mem-{i:03}")),
                value: Bytes::from(vec![b'm'; 1024]),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .expect("put");
    }
    let before_ram = store.inner.read().hot_ram_bytes;
    // Hold an active snapshot pin while calling relieve_memory_pressure(true).
    let pin = store.begin_snapshot(false, false);
    store
        .relieve_memory_pressure(true)
        .expect("relieve during snapshot");
    let after_ram = store.inner.read().hot_ram_bytes;
    assert!(
        after_ram < before_ram,
        "relieve_memory_pressure must shed bounded memory (inline values + caches) even while snapshot is active: before={before_ram}, after={after_ram}"
    );
    // Snapshot still succeeds cleanly and all keys remain intact.
    let mut buf = Vec::new();
    store
        .stream_local_full_pinned(pin, &mut buf)
        .expect("snapshot completes cleanly");
    let (_, kv) = store.fast_point_read_slice(b"mem-010").expect("read");
    assert_eq!(kv.expect("present").value.len(), 1024);
}

#[test]
fn test_p0_txn_inverted_range_compare_does_not_panic() {
    let store = MvccStore::new();
    store
        .apply(&StateMachineCommand::Put(PutCmd {
            key: Bytes::from_static(b"m"),
            value: Bytes::from_static(b"v"),
            lease: 0,
            prev_kv: false,
            ignore_value: false,
            ignore_lease: false,
        }))
        .expect("put");
    // Inverted range compare `key="z" > range_end="a"` MUST NOT panic BTreeMap::range!
    let txn = StateMachineCommand::Txn(TxnCmd {
        compare: vec![CompareCmd {
            key: Bytes::from_static(b"z"),
            range_end: Bytes::from_static(b"a"),
            op: CompareOp::Equal,
            target: CompareTargetValue::Version(0),
        }],
        success: vec![TxnOp::Range(range_single(b"m", 0))],
        failure: vec![],
    });
    let out = store.apply(&txn).expect("inverted compare must not panic");
    match out.result {
        CommandResult::Txn(out) => assert!(
            out.succeeded,
            "empty inverted range has no keys so Version == 0 succeeds cleanly"
        ),
        other => panic!("unexpected result: {other:?}"),
    }
}

#[test]
fn test_p1_txn_prevalidates_range_no_half_commit() {
    let store = MvccStore::new();
    let rev_before = store.current_revision();
    let txn = StateMachineCommand::Txn(TxnCmd {
        compare: vec![],
        success: vec![
            TxnOp::Put(PutCmd {
                key: Bytes::from_static(b"half"),
                value: Bytes::from_static(b"must-not-commit"),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }),
            TxnOp::Range(range_single(b"half", 999_999)),
        ],
        failure: vec![],
    });
    let err = store
        .apply(&txn)
        .expect_err("Txn with FutureRev Range must fail atomically");
    assert!(matches!(err, MvccError::FutureRev(_)));
    assert_eq!(
        store.current_revision(),
        rev_before,
        "failed Txn MUST NOT advance MVCC revision!"
    );
    let r = store.range(&range_single(b"half", 0)).expect("range");
    assert!(
        r.kvs.is_empty(),
        "failed Txn MUST NOT half-commit preceding Put!"
    );
}

#[test]
fn test_p1_txn_nested_duplicate_key_order_independent() {
    let store = MvccStore::new();
    let make_put_txn = || {
        TxnOp::Txn(TxnCmd {
            compare: vec![],
            success: vec![TxnOp::Put(PutCmd {
                key: Bytes::from_static(b"dup"),
                value: Bytes::from_static(b"v"),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            })],
            failure: vec![],
        })
    };
    let make_del_txn = || {
        TxnOp::Txn(TxnCmd {
            compare: vec![],
            success: vec![TxnOp::DeleteRange(DeleteRangeCmd {
                key: Bytes::from_static(b"dup"),
                range_end: Bytes::new(),
                prev_kv: false,
            })],
            failure: vec![],
        })
    };
    // Order 1: [Del, Put]
    let err1 = store
        .apply(&StateMachineCommand::Txn(TxnCmd {
            compare: vec![],
            success: vec![make_del_txn(), make_put_txn()],
            failure: vec![],
        }))
        .expect_err("[Del, Put] must conflict");
    assert!(matches!(err1, MvccError::DuplicateKeyInTxn));
    // Order 2: [Put, Del] — MUST ALSO conflict (order-independent)!
    let err2 = store
        .apply(&StateMachineCommand::Txn(TxnCmd {
            compare: vec![],
            success: vec![make_put_txn(), make_del_txn()],
            failure: vec![],
        }))
        .expect_err("[Put, Del] must ALSO conflict (order-independent)");
    assert!(matches!(err2, MvccError::DuplicateKeyInTxn));
}

#[test]
fn test_p1_range_negative_rev_default_sort_ascend_and_txn_keys_only() {
    let store = MvccStore::new();
    for (k, v) in [(b"k1", b"z-val"), (b"k2", b"a-val"), (b"k3", b"m-val")] {
        store
            .apply(&StateMachineCommand::Put(PutCmd {
                key: Bytes::from_static(k),
                value: Bytes::from_static(v),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .expect("put");
    }
    // Negative revision MUST return ErrCompacted (not latest!)
    assert!(matches!(
        store.range(&range_single(b"k1", -1)),
        Err(MvccError::Compacted(_))
    ));
    // sort_target=VALUE(4), sort_order=NONE(0) MUST default to ASCEND!
    let sorted = store
        .range(&RangeCmd {
            key: Bytes::from_static(b"k"),
            range_end: Bytes::from_static(b"l"),
            limit: 0,
            revision: 0,
            sort_order: 0,  // NONE -> default ASCEND when sort_target != KEY
            sort_target: 4, // VALUE
            keys_only: false,
            count_only: false,
            min_mod_revision: 0,
            max_mod_revision: 0,
            min_create_revision: 0,
            max_create_revision: 0,
        })
        .expect("sorted range");
    let vals: Vec<&[u8]> = sorted.kvs.iter().map(|kv| kv.value.as_ref()).collect();
    assert_eq!(vals, vec![b"a-val".as_slice(), b"m-val", b"z-val"]);

    // Single-key Range with keys_only=true + sort_target=VALUE(4) MUST strip value!
    let single_ko = store
        .range(&RangeCmd {
            key: Bytes::from_static(b"k1"),
            range_end: Bytes::new(),
            limit: 0,
            revision: 0,
            sort_order: 1,
            sort_target: 4,
            keys_only: true,
            count_only: false,
            min_mod_revision: 0,
            max_mod_revision: 0,
            min_create_revision: 0,
            max_create_revision: 0,
        })
        .expect("single keys_only");
    assert_eq!(single_ko.kvs.len(), 1);
    assert!(
        single_ko.kvs[0].value.is_empty(),
        "keys_only=true MUST strip value even when sort_target=VALUE and matched.len()==1"
    );
}

#[test]
fn test_p1_compact_same_rev_returns_compacted_and_hash_covers_history_and_state() {
    let s1 = MvccStore::new();
    let s2 = MvccStore::new();
    // Both end up with k="final", but DIFFERENT uncompacted history at rev 2!
    for (st, first_val) in [(&s1, b"hist-A"), (&s2, b"hist-B")] {
        st.apply(&StateMachineCommand::Put(PutCmd {
            key: Bytes::from_static(b"k"),
            value: Bytes::from_static(first_val),
            lease: 0,
            prev_kv: false,
            ignore_value: false,
            ignore_lease: false,
        }))
        .expect("put 1");
        st.apply(&StateMachineCommand::Put(PutCmd {
            key: Bytes::from_static(b"k"),
            value: Bytes::from_static(b"final"),
            lease: 0,
            prev_kv: false,
            ignore_value: false,
            ignore_lease: false,
        }))
        .expect("put 2");
    }
    let (h1, _, _) = s1.hash_kv(0).expect("h1");
    let (h2, _, _) = s2.hash_kv(0).expect("h2");
    assert_ne!(
        h1, h2,
        "hash_kv MUST cover uncompacted history, not just latest value!"
    );

    // Compact rev 3 once succeeds; compacting rev 3 AGAIN MUST return ErrCompacted!
    let cur = s1.current_revision();
    s1.apply(&StateMachineCommand::Compact { revision: cur })
        .expect("first compact");
    let err = s1
        .apply(&StateMachineCommand::Compact { revision: cur })
        .expect_err("re-compacting same rev must return ErrCompacted");
    assert!(matches!(err, MvccError::Compacted(_)));
}

#[test]
fn test_r16_fast_range_with_exact_parity_and_fallbacks() {
    let store = MvccStore::new();
    for i in 0..80u32 {
        let key = Bytes::from(format!("/registry/configmaps/ns/cm-{i:03}"));
        let val = Bytes::from(format!("payload-{i:03}-{}", "x".repeat(48)));
        store
            .apply(&StateMachineCommand::Put(PutCmd {
                key,
                value: val,
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .expect("put");
    }

    let cases = [
        // Single key hit & miss
        RangeCmd {
            key: Bytes::from_static(b"/registry/configmaps/ns/cm-042"),
            range_end: Bytes::new(),
            limit: 1,
            revision: 0,
            sort_order: 0,
            sort_target: 0,
            keys_only: false,
            count_only: false,
            min_mod_revision: 0,
            max_mod_revision: 0,
            min_create_revision: 0,
            max_create_revision: 0,
        },
        RangeCmd {
            key: Bytes::from_static(b"/registry/configmaps/ns/missing"),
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
        },
        // Paginated K8s LIST limit=50
        RangeCmd {
            key: Bytes::from_static(b"/registry/configmaps/ns/"),
            range_end: Bytes::from_static(b"/registry/configmaps/ns0"),
            limit: 50,
            revision: 0,
            sort_order: 0,
            sort_target: 0,
            keys_only: false,
            count_only: false,
            min_mod_revision: 0,
            max_mod_revision: 0,
            min_create_revision: 0,
            max_create_revision: 0,
        },
        // Prefix keys_only + revision filter + explicit ASCEND KEY sort
        RangeCmd {
            key: Bytes::from_static(b"/registry/configmaps/ns/"),
            range_end: Bytes::from_static(b"/registry/configmaps/ns0"),
            limit: 20,
            revision: 0,
            sort_order: 1,
            sort_target: 0,
            keys_only: true,
            count_only: false,
            min_mod_revision: 10,
            max_mod_revision: 60,
            min_create_revision: 0,
            max_create_revision: 0,
        },
        // Empty inverted range
        RangeCmd {
            key: Bytes::from_static(b"z"),
            range_end: Bytes::from_static(b"a"),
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
        },
    ];

    for cmd in &cases {
        let expected = store.range(cmd).expect("canonical range");
        let fast = store
            .fast_range_with(cmd, |rev, slices, more, count| {
                let kvs: Vec<StoredKv> = slices
                    .iter()
                    .map(|s| StoredKv {
                        key: Bytes::copy_from_slice(s.key),
                        value: Bytes::copy_from_slice(s.value),
                        create_revision: s.create_revision,
                        mod_revision: s.mod_revision,
                        version: s.version,
                        lease: s.lease,
                    })
                    .collect();
                RangeOutput {
                    revision: rev,
                    kvs,
                    more,
                    count,
                }
            })
            .expect("fast_range_with ok")
            .expect("hot-resident case must hit fast_range_with");
        assert_eq!(fast.revision, expected.revision);
        assert_eq!(fast.more, expected.more);
        assert_eq!(fast.count, expected.count);
        assert_eq!(fast.kvs.len(), expected.kvs.len());
        for (a, b) in fast.kvs.iter().zip(expected.kvs.iter()) {
            assert_eq!(a.key, b.key);
            assert_eq!(a.value, b.value);
            assert_eq!(a.create_revision, b.create_revision);
            assert_eq!(a.mod_revision, b.mod_revision);
            assert_eq!(a.version, b.version);
            assert_eq!(a.lease, b.lease);
        }
    }

    // Complex / cold-spill queries MUST return Ok(None) so caller falls back to canonical range().
    let fallback_cases = [
        RangeCmd {
            key: Bytes::from_static(b"/registry/configmaps/ns/"),
            range_end: Bytes::from_static(b"/registry/configmaps/ns0"),
            limit: 0,
            revision: 10,
            sort_order: 0,
            sort_target: 0,
            keys_only: false,
            count_only: false,
            min_mod_revision: 0,
            max_mod_revision: 0,
            min_create_revision: 0,
            max_create_revision: 0,
        },
        RangeCmd {
            key: Bytes::from_static(b"/registry/configmaps/ns/"),
            range_end: Bytes::from_static(b"/registry/configmaps/ns0"),
            limit: 0,
            revision: 0,
            sort_order: 0,
            sort_target: 0,
            keys_only: false,
            count_only: true,
            min_mod_revision: 0,
            max_mod_revision: 0,
            min_create_revision: 0,
            max_create_revision: 0,
        },
        RangeCmd {
            key: Bytes::from_static(b"/registry/configmaps/ns/"),
            range_end: Bytes::from_static(b"/registry/configmaps/ns0"),
            limit: 0,
            revision: 0,
            sort_order: 2, // DESCEND
            sort_target: 0,
            keys_only: false,
            count_only: false,
            min_mod_revision: 0,
            max_mod_revision: 0,
            min_create_revision: 0,
            max_create_revision: 0,
        },
    ];
    for cmd in &fallback_cases {
        let res = store.fast_range_with(cmd, |_, _, _, _| ()).expect("ok");
        assert!(res.is_none(), "expected fallback None for {cmd:?}");
    }

    // Cold-log large value (> large_value_threshold) MUST return Ok(None) cleanly.
    let cold_cfg = MvccConfig {
        large_value_threshold: 64,
        ..MvccConfig::default()
    };
    let cold_store = MvccStore::with_cold_backend(Arc::new(MemColdLog::new(1024 * 1024)), cold_cfg);
    cold_store
        .apply(&StateMachineCommand::Put(PutCmd {
            key: Bytes::from_static(b"big/1"),
            value: Bytes::from(vec![b'Z'; 512]),
            lease: 0,
            prev_kv: false,
            ignore_value: false,
            ignore_lease: false,
        }))
        .expect("put cold");
    let cold_q = RangeCmd {
        key: Bytes::from_static(b"big/"),
        range_end: Bytes::from_static(b"big0"),
        limit: 10,
        revision: 0,
        sort_order: 0,
        sort_target: 0,
        keys_only: false,
        count_only: false,
        min_mod_revision: 0,
        max_mod_revision: 0,
        min_create_revision: 0,
        max_create_revision: 0,
    };
    assert!(
        cold_store
            .fast_range_with(&cold_q, |_, _, _, _| ())
            .expect("ok")
            .is_none(),
        "ColdLog value must return Ok(None) for canonical hydration"
    );
}
