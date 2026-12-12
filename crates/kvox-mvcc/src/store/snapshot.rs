use super::*;

impl MvccStore {
    /// Captures a **non-blocking local full snapshot (`MVC3`)** into a `Bytes` buffer by
    /// streaming through [`Self::stream_local_full`].
    pub fn snapshot_local_full(&self) -> Result<CapturedLocalSnapshot> {
        let mut buf = Vec::with_capacity(64 * 1024);
        let (rev, referenced_cold_segs) = self.stream_local_full(&mut buf)?;
        Ok(CapturedLocalSnapshot {
            data: Bytes::from(buf),
            referenced_cold_segs,
            rev,
        })
    }

    /// Pins an exact point-in-time MVCC snapshot synchronously on the Raft apply thread
    /// (typically < 10 µs) BEFORE spawning an async streaming snapshot writer on another thread.
    pub fn begin_snapshot(
        self: &Arc<Self>,
        clear_dirty: bool,
        capture_dirty: bool,
    ) -> SnapshotPointInTime {
        let prev_active = self.active_snapshots.fetch_add(1, Ordering::AcqRel);
        let (
            snap_rev,
            comp_rev,
            logical_bytes,
            paged_runs,
            leases,
            alarms,
            auth_snap,
            rev_blocks,
            rev_events,
        ) = {
            let inner = self.inner.read();
            let rev = self.current_rev.load(Ordering::Acquire);
            if prev_active == 0 {
                self.snapshot_pin_rev.store(rev, Ordering::Release);
            } else {
                self.snapshot_pin_rev.fetch_min(rev, Ordering::AcqRel);
            }
            let comp = self.compacted_rev.load(Ordering::Acquire);
            let logical = inner.logical_bytes as u64;
            let pruns = inner.paged.runs.clone();
            let leases = snapshot_leases_vec(&inner.leases);
            let alarms: Vec<AlarmMember> = inner.alarms.iter().copied().collect();
            let auth_snap = inner.auth.clone();
            let rbs: Vec<RevBlockMeta> = inner
                .rev_blocks
                .iter()
                .filter(|b| b.max_rev <= rev)
                .cloned()
                .collect();
            let revs: Vec<(i64, SmallVec<[RevEventRef; 1]>)> = inner
                .rev_events
                .iter()
                .filter(|(r, _)| *r <= rev)
                .cloned()
                .collect();
            (
                rev, comp, logical, pruns, leases, alarms, auth_snap, rbs, revs,
            )
        };
        let dirty_keys = if capture_dirty {
            self.dirty_since_snap.lock().drain().collect()
        } else {
            if clear_dirty {
                self.dirty_since_snap.lock().clear();
            }
            Vec::new()
        };
        SnapshotPointInTime {
            store: Arc::clone(self),
            snap_rev,
            comp_rev,
            logical_bytes,
            paged_runs,
            leases,
            alarms,
            auth_snap,
            rev_blocks,
            rev_events,
            dirty_keys,
        }
    }

    /// Streams a **non-blocking local full snapshot (`MVC3`)** from a pre-pinned
    /// [`SnapshotPointInTime`] directly to `w` using O(64 KiB) RAM.
    pub fn stream_local_full_pinned<W: Write>(
        &self,
        pit: SnapshotPointInTime,
        w: &mut W,
    ) -> Result<(i64, FxHashSet<u32>)> {
        let res = self.write_local_full_inner(
            pit.snap_rev,
            pit.comp_rev,
            pit.logical_bytes,
            &pit.paged_runs,
            &pit.leases,
            &pit.alarms,
            &pit.auth_snap,
            &pit.rev_blocks,
            &pit.rev_events,
            w,
        );
        drop(pit);
        res
    }

    /// Streams a **non-blocking local full snapshot (`MVC3`)** directly to `w` using O(64 KiB)
    /// RAM regardless of database size. Includes `PagedIndex` SST run metadata + sentinel-framed
    /// `inner.keys` + leases/alarms/revlog/auth.
    pub fn stream_local_full<W: Write>(&self, w: &mut W) -> Result<(i64, FxHashSet<u32>)> {
        let _guard = self.enter_snapshot_pin();
        let (
            snap_rev,
            comp_rev,
            logical_bytes,
            paged_runs,
            leases,
            alarms,
            auth_snap,
            rev_blocks,
            rev_events,
        ) = {
            let inner = self.inner.read();
            let rev = self.current_rev.load(Ordering::Acquire);
            self.pin_rev_min(rev);
            let comp = self.compacted_rev.load(Ordering::Acquire);
            let logical = inner.logical_bytes as u64;
            let pruns = inner.paged.runs.clone();
            let leases = snapshot_leases_vec(&inner.leases);
            let alarms: Vec<AlarmMember> = inner.alarms.iter().copied().collect();
            let auth_snap = inner.auth.clone();
            let rbs: Vec<RevBlockMeta> = inner
                .rev_blocks
                .iter()
                .filter(|b| b.max_rev <= rev)
                .cloned()
                .collect();
            let revs: Vec<(i64, SmallVec<[RevEventRef; 1]>)> = inner
                .rev_events
                .iter()
                .filter(|(r, _)| *r <= rev)
                .cloned()
                .collect();
            (
                rev, comp, logical, pruns, leases, alarms, auth_snap, rbs, revs,
            )
        };
        self.dirty_since_snap.lock().clear();
        self.write_local_full_inner(
            snap_rev,
            comp_rev,
            logical_bytes,
            &paged_runs,
            &leases,
            &alarms,
            &auth_snap,
            &rev_blocks,
            &rev_events,
            w,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn write_local_full_inner<W: Write>(
        &self,
        snap_rev: i64,
        comp_rev: i64,
        logical_bytes: u64,
        paged_runs: &[PagedRun],
        leases: &[SnapLease],
        alarms: &[AlarmMember],
        auth_snap: &AuthState,
        rev_blocks: &[RevBlockMeta],
        rev_events: &[(i64, SmallVec<[RevEventRef; 1]>)],
        w: &mut W,
    ) -> Result<(i64, FxHashSet<u32>)> {
        let mut referenced_segs = FxHashSet::default();
        for rb in rev_blocks {
            referenced_segs.insert(rb.ptr.seg_id);
        }
        for run in paged_runs {
            run.collect_referenced_segs(&mut referenced_segs);
        }

        w_raw(w, &SNAP_MAGIC_LOCAL_FULL_V3)?;
        w_i64(w, snap_rev)?;
        w_i64(w, comp_rev)?;
        w_u64(w, logical_bytes)?;
        write_paged_runs(paged_runs, w)?;

        // Micro-batch streaming scan of `inner.keys` (256 keys per lock grab, reused 16 KiB scratch!).
        let mut scratch = BytesMut::with_capacity(16 * 1024);
        let mut cursor: Option<Bytes> = None;

        loop {
            let chunk: Vec<(Bytes, KeyHistory)> = {
                let inner = self.inner.read();
                let range_iter = match &cursor {
                    None => inner.keys.range::<Bytes, _>(..),
                    Some(last) => inner
                        .keys
                        .range((Bound::Excluded(last.clone()), Bound::Unbounded)),
                };
                range_iter
                    .take(SNAP_MICRO_BATCH_KEYS)
                    .map(|(k, h)| (k.clone(), h.clone()))
                    .collect()
            };
            if chunk.is_empty() {
                break;
            }
            cursor = chunk.last().map(|(k, _)| k.clone());
            scratch.clear();
            for (k, hist) in chunk {
                let Some((chunks_at, hot_at)) =
                    filter_history_at_rev(&hist, snap_rev, self.cold.as_ref())?
                else {
                    continue;
                };
                for c in &chunks_at {
                    referenced_segs.insert(c.ptr.seg_id);
                    for ep in &c.external_val_ptrs {
                        referenced_segs.insert(ep.seg_id);
                    }
                }
                for e in &hot_at {
                    if let HistoryEntry::Put(hv) = e {
                        if let ValueSlot::Cold { ptr, .. } = hv.value {
                            referenced_segs.insert(ptr.seg_id);
                        }
                    }
                }
                scratch.put_u8(1); // key follows
                encode_local_key_history(&k, &chunks_at, &hot_at, &mut scratch);
            }
            if !scratch.is_empty() {
                w_raw(w, &scratch)?;
            }
        }
        w_u8(w, 0)?; // sentinel: end of mem_keys

        scratch.clear();
        encode_leases_alarms_revlog(leases, alarms, rev_blocks, rev_events, &mut scratch);
        if auth_snap.is_non_default() {
            auth_snap.encode_snapshot(&mut scratch);
        }
        encode_lease_checkpoints(leases, &mut scratch);
        w_raw(w, &scratch)?;

        // Sync cold log AFTER the micro-batch scan finishes so any `ColdChunkMeta` or
        // `ValueSlot::Cold` spilled concurrently during the scan is 100% durable on disk
        // BEFORE the caller finalizes & renames the `MVC3` snapshot file!
        self.cold
            .sync()
            .map_err(|e| MvccError::ColdStorage(e.to_string()))?;

        self.force_full_snapshot.store(false, Ordering::Release);
        Ok((snap_rev, referenced_segs))
    }

    /// Captures a **non-blocking incremental local delta snapshot** from a pre-pinned
    /// [`SnapshotPointInTime`] so the captured revision matches `snap_idx` 1-to-1!
    pub fn snapshot_local_delta_pinned(
        &self,
        pit: SnapshotPointInTime,
    ) -> Result<CapturedLocalSnapshot> {
        let res = self.build_local_delta_inner(
            &pit.dirty_keys,
            pit.snap_rev,
            pit.comp_rev,
            &pit.leases,
            &pit.alarms,
            &pit.auth_snap,
            &pit.rev_blocks,
            &pit.rev_events,
        );
        drop(pit);
        res
    }

    /// Captures a **non-blocking incremental local delta snapshot** containing ONLY keys
    /// mutated since the previous snapshot! Typical size ~50–250 KB, < 1ms CPU!
    pub fn snapshot_local_delta(&self) -> Result<CapturedLocalSnapshot> {
        let _guard = self.enter_snapshot_pin();
        let dirty_keys: Vec<Bytes> = {
            let mut d = self.dirty_since_snap.lock();
            d.drain().collect()
        };
        let (snap_rev, comp_rev, leases, alarms, auth_snap, rev_blocks, rev_events) = {
            let inner = self.inner.read();
            let rev = self.current_rev.load(Ordering::Acquire);
            self.pin_rev_min(rev);
            let comp = self.compacted_rev.load(Ordering::Acquire);
            let leases = snapshot_leases_vec(&inner.leases);
            let alarms: Vec<AlarmMember> = inner.alarms.iter().copied().collect();
            let auth_snap = inner.auth.clone();
            let rbs: Vec<RevBlockMeta> = inner
                .rev_blocks
                .iter()
                .filter(|b| b.max_rev <= rev)
                .cloned()
                .collect();
            let revs: Vec<(i64, SmallVec<[RevEventRef; 1]>)> = inner
                .rev_events
                .iter()
                .filter(|(r, _)| *r <= rev)
                .cloned()
                .collect();
            (rev, comp, leases, alarms, auth_snap, rbs, revs)
        };
        self.build_local_delta_inner(
            &dirty_keys,
            snap_rev,
            comp_rev,
            &leases,
            &alarms,
            &auth_snap,
            &rev_blocks,
            &rev_events,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_local_delta_inner(
        &self,
        dirty_keys: &[Bytes],
        snap_rev: i64,
        comp_rev: i64,
        leases: &[SnapLease],
        alarms: &[AlarmMember],
        auth_snap: &AuthState,
        rev_blocks: &[RevBlockMeta],
        rev_events: &[(i64, SmallVec<[RevEventRef; 1]>)],
    ) -> Result<CapturedLocalSnapshot> {
        let mut referenced_segs = self.pinned_snapshot_segs.read().clone();
        for rb in rev_blocks {
            referenced_segs.insert(rb.ptr.seg_id);
        }

        let mut serialized = BytesMut::with_capacity(dirty_keys.len() * 128 + 1024);
        let mut entry_count = 0u32;

        for batch in dirty_keys.chunks(SNAP_MICRO_BATCH_KEYS) {
            let fetched: Vec<(Bytes, Option<KeyHistory>)> = {
                let inner = self.inner.read();
                let mut out = Vec::with_capacity(batch.len());
                for k in batch {
                    let h = if let Some(mh) = inner.keys.get(k) {
                        Some(mh.clone())
                    } else if !inner.paged.is_empty() {
                        inner.paged.get(k, self.cold.as_ref())?.map(|(_, ph)| ph)
                    } else {
                        None
                    };
                    out.push((k.clone(), h));
                }
                out
            };
            for (k, hist_opt) in fetched {
                let filtered = match hist_opt {
                    Some(h) => filter_history_at_rev(&h, snap_rev, self.cold.as_ref())?,
                    None => None,
                };
                match filtered {
                    Some((chunks_at, hot_at)) => {
                        for c in &chunks_at {
                            referenced_segs.insert(c.ptr.seg_id);
                            for ep in &c.external_val_ptrs {
                                referenced_segs.insert(ep.seg_id);
                            }
                        }
                        for e in &hot_at {
                            if let HistoryEntry::Put(hv) = e {
                                if let ValueSlot::Cold { ptr, .. } = hv.value {
                                    referenced_segs.insert(ptr.seg_id);
                                }
                            }
                        }
                        serialized.put_u8(1); // Present
                        encode_local_key_history(&k, &chunks_at, &hot_at, &mut serialized);
                    }
                    None => {
                        serialized.put_u8(0); // Removed
                        serialized.put_u32_le(k.len() as u32);
                        serialized.put_slice(&k);
                    }
                }
                entry_count += 1;
            }
        }

        self.cold
            .sync()
            .map_err(|e| MvccError::ColdStorage(e.to_string()))?;

        let mut buf = BytesMut::with_capacity(serialized.len() + 4096);
        buf.put_slice(&SNAP_MAGIC_LOCAL_DELTA);
        buf.put_i64_le(snap_rev);
        buf.put_i64_le(comp_rev);
        buf.put_u32_le(entry_count);
        buf.put_slice(&serialized);
        encode_leases_alarms_revlog(leases, alarms, rev_blocks, rev_events, &mut buf);
        if auth_snap.is_non_default() {
            auth_snap.encode_snapshot(&mut buf);
        }
        encode_lease_checkpoints(leases, &mut buf);

        Ok(CapturedLocalSnapshot {
            data: buf.freeze(),
            referenced_cold_segs: referenced_segs,
            rev: snap_rev,
        })
    }

    /// Streams a deterministic **portable self-contained (`MVCS`)** snapshot from a pre-pinned
    /// [`SnapshotPointInTime`] so streaming Raft `InstallSnapshot` exports the exact state at
    /// `snap_idx` even while the Leader keeps applying new commits concurrently!
    pub fn stream_portable_snapshot_pinned<W: Write>(
        &self,
        pit: SnapshotPointInTime,
        w: &mut W,
    ) -> Result<PortableSnapMeta> {
        let res = self.write_portable_snapshot_inner(
            pit.snap_rev,
            pit.comp_rev,
            &pit.leases,
            &pit.alarms,
            &pit.auth_snap,
            w,
        );
        drop(pit);
        res
    }

    /// Streams a deterministic **portable self-contained (`MVCS`)** snapshot of the entire
    /// MVCC + Lease + Alarm + Auth state directly to `w` in O(64 KiB) RAM (resolving cold chunks
    /// and large values via `read_uncached` one entry at a time without polluting caches or
    /// building a full-DB `BytesMut`).
    ///
    /// Computes `PortableSnapMeta` (`revision`, `compact_revision`, live `key_count`, and
    /// `kv_hash` matching `hash_kv(revision)`) in the same single streaming pass.
    pub fn stream_portable_snapshot<W: Write>(&self, w: &mut W) -> Result<PortableSnapMeta> {
        let _guard = self.enter_snapshot_pin();
        let (snap_rev, comp_rev, leases, alarms, auth_snap) = {
            let inner = self.inner.read();
            let rev = self.current_rev.load(Ordering::Acquire);
            self.pin_rev_min(rev);
            let comp = self.compacted_rev.load(Ordering::Acquire);
            let leases = snapshot_leases_vec(&inner.leases);
            let alarms: Vec<AlarmMember> = inner.alarms.iter().copied().collect();
            let auth_snap = inner.auth.clone();
            (rev, comp, leases, alarms, auth_snap)
        };
        self.write_portable_snapshot_inner(snap_rev, comp_rev, &leases, &alarms, &auth_snap, w)
    }

    pub(super) fn write_portable_snapshot_inner<W: Write>(
        &self,
        snap_rev: i64,
        comp_rev: i64,
        leases: &[SnapLease],
        alarms: &[AlarmMember],
        auth_snap: &AuthState,
        w: &mut W,
    ) -> Result<PortableSnapMeta> {
        w_raw(w, &SNAP_MAGIC_PORTABLE_STREAM)?;
        w_i64(w, snap_rev)?;
        w_i64(w, comp_rev)?;

        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&comp_rev.to_le_bytes());
        let mut live_key_count = 0u64;
        let mut cursor: Option<Bytes> = None;

        loop {
            let chunk: Vec<(Bytes, KeyHistory)> = {
                let inner = self.inner.read();
                let start = match &cursor {
                    None => Bound::Unbounded,
                    Some(last) => Bound::Excluded(last.clone()),
                };
                if inner.paged.is_empty() {
                    inner
                        .keys
                        .range((start, Bound::Unbounded))
                        .take(SNAP_MICRO_BATCH_KEYS)
                        .map(|(k, h)| (k.clone(), h.clone()))
                        .collect()
                } else {
                    let mut iter = MergedPagedIter::new(
                        &inner.keys,
                        &inner.paged,
                        (start, Bound::Unbounded),
                        self.cold.as_ref(),
                        false,
                    )?;
                    let mut out = Vec::with_capacity(SNAP_MICRO_BATCH_KEYS);
                    while out.len() < SNAP_MICRO_BATCH_KEYS {
                        match iter.next_entry()? {
                            Some(item) => out.push(item),
                            None => break,
                        }
                    }
                    out
                }
            };
            if chunk.is_empty() {
                break;
            }
            cursor = chunk.last().map(|(k, _)| k.clone());

            for (k, hist) in chunk {
                let Some((chunks_at, hot_at)) =
                    filter_history_at_rev(&hist, snap_rev, self.cold.as_ref())?
                else {
                    continue;
                };
                let mut all_entries = Vec::new();
                for cm in &chunks_at {
                    let raw = self
                        .cold
                        .read_uncached(cm.ptr)
                        .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
                    let decoded = decode_history_chunk(&raw)?;
                    for e in decoded {
                        if e.mod_revision() <= snap_rev {
                            all_entries.push(e);
                        }
                    }
                }
                all_entries.extend(hot_at);
                if all_entries.is_empty() {
                    continue;
                }

                w_u8(w, 1)?; // key follows
                w_bytes(w, &k)?;
                w_u32(w, all_entries.len() as u32)?;
                let last_idx = all_entries.len() - 1;
                let split_idx = all_entries.partition_point(|e| e.mod_revision() <= comp_rev);
                let hash_start = if split_idx > 0 {
                    match &all_entries[split_idx - 1] {
                        HistoryEntry::Put(_) => split_idx - 1,
                        HistoryEntry::Delete { .. } => split_idx,
                    }
                } else {
                    0
                };
                for (i, e) in all_entries.iter().enumerate() {
                    match e {
                        HistoryEntry::Put(kv) => {
                            let val = kv.value.resolve_uncached(self.cold.as_ref())?;
                            w_u8(w, 1)?;
                            w_bytes(w, &val)?;
                            w_i64(w, kv.create_revision)?;
                            w_i64(w, kv.mod_revision)?;
                            w_i64(w, kv.version)?;
                            w_i64(w, kv.lease)?;
                            if i == last_idx {
                                live_key_count += 1;
                            }
                            if i >= hash_start {
                                hasher.update(&(k.len() as u32).to_le_bytes());
                                hasher.update(&k);
                                hasher.update(&[1u8]);
                                hasher.update(&(val.len() as u32).to_le_bytes());
                                hasher.update(&val);
                                hasher.update(&kv.create_revision.to_le_bytes());
                                hasher.update(&kv.mod_revision.to_le_bytes());
                                hasher.update(&kv.version.to_le_bytes());
                                hasher.update(&kv.lease.to_le_bytes());
                            }
                        }
                        HistoryEntry::Delete { mod_revision } => {
                            w_u8(w, 2)?;
                            w_i64(w, *mod_revision)?;
                            if i >= hash_start {
                                hasher.update(&(k.len() as u32).to_le_bytes());
                                hasher.update(&k);
                                hasher.update(&[2u8]);
                                hasher.update(&mod_revision.to_le_bytes());
                            }
                        }
                    }
                }
            }
        }
        w_u8(w, 0)?; // sentinel: end of keys

        let mut tail = BytesMut::with_capacity(1024);
        encode_leases(leases, &mut tail);
        encode_alarms(alarms, &mut tail);
        if auth_snap.is_non_default() {
            auth_snap.encode_snapshot(&mut tail);
        }
        encode_lease_checkpoints(leases, &mut tail);
        w_raw(w, &tail)?;

        Ok(PortableSnapMeta {
            revision: snap_rev,
            compact_revision: comp_rev,
            key_count: live_key_count,
            kv_hash: hasher.finalize(),
        })
    }

    /// Produces a deterministic **portable self-contained** binary snapshot of the entire
    /// MVCC + Lease + Alarm state (convenience wrapper over [`Self::stream_portable_snapshot`]).
    pub fn snapshot_bytes(&self) -> Bytes {
        let mut buf = Vec::with_capacity(64 * 1024);
        let _ = self.stream_portable_snapshot(&mut buf);
        Bytes::from(buf)
    }

    /// Builds a self-contained portable `MVCP` snapshot payload directly from an external
    /// point-in-time key-value export (e.g., `kvoxutl migrate` pulling from Go `etcd`).
    ///
    /// Returns `(mvcp_bytes, kv_hash)` where `kv_hash` matches `MvccStore::hash_kv(0)` once
    /// restored, and every key's `create_revision`, `mod_revision`, `version`, and active
    /// `lease` binding are preserved verbatim.
    pub fn build_portable_snapshot_from_kvs(
        revision: i64,
        compact_revision: i64,
        kvs: &[StoredKv],
        leases: &[(i64, i64)],
    ) -> Result<(Bytes, u32)> {
        Self::build_portable_snapshot_from_kvs_with_auth(
            revision,
            compact_revision,
            kvs,
            leases,
            None,
        )
    }

    /// Builds a self-contained portable `MVCP` snapshot payload with optional migrated RBAC
    /// [`AuthState`] (users, roles, permissions, and signing key).
    pub fn build_portable_snapshot_from_kvs_with_auth(
        revision: i64,
        compact_revision: i64,
        kvs: &[StoredKv],
        leases: &[(i64, i64)],
        auth: Option<&AuthState>,
    ) -> Result<(Bytes, u32)> {
        let snap_rev = revision.max(1);
        let comp_rev = compact_revision.clamp(0, snap_rev);

        // Build sorted unique key map (last occurrence wins if duplicate) and active lease map.
        let mut lease_map: BTreeMap<i64, (i64, Vec<Bytes>)> = BTreeMap::new();
        for &(id, ttl) in leases {
            if id != 0 && ttl > 0 {
                lease_map.insert(id, (ttl, Vec::new()));
            }
        }

        let mut sorted_kvs: BTreeMap<&[u8], &StoredKv> = BTreeMap::new();
        for kv in kvs {
            if !kv.key.is_empty() {
                sorted_kvs.insert(kv.key.as_ref(), kv);
            }
        }

        let mut keys_buf = BytesMut::with_capacity(sorted_kvs.len() * 64 + 256);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&comp_rev.to_le_bytes());

        for (&_kslice, &kv) in &sorted_kvs {
            // Only preserve lease attachment if the lease is still active in `lease_map`.
            let effective_lease = if kv.lease != 0 {
                if let Some((_ttl, attached)) = lease_map.get_mut(&kv.lease) {
                    attached.push(kv.key.clone());
                    kv.lease
                } else {
                    0
                }
            } else {
                0
            };

            let mod_rev = kv.mod_revision.clamp(1, snap_rev);
            let create_rev = kv.create_revision.clamp(1, mod_rev);
            let version = kv.version.max(1);

            keys_buf.put_u32_le(kv.key.len() as u32);
            keys_buf.put_slice(&kv.key);
            keys_buf.put_u32_le(1); // 1 history entry (point-in-time live value)
            keys_buf.put_u8(1); // Put
            keys_buf.put_u32_le(kv.value.len() as u32);
            keys_buf.put_slice(&kv.value);
            keys_buf.put_i64_le(create_rev);
            keys_buf.put_i64_le(mod_rev);
            keys_buf.put_i64_le(version);
            keys_buf.put_i64_le(effective_lease);

            // Compute exact `MvccStore::hash_kv` CRC32C digest over the restored live dataset.
            hasher.update(&(kv.key.len() as u32).to_le_bytes());
            hasher.update(&kv.key);
            hasher.update(&[1u8]);
            hasher.update(&(kv.value.len() as u32).to_le_bytes());
            hasher.update(&kv.value);
            hasher.update(&create_rev.to_le_bytes());
            hasher.update(&mod_rev.to_le_bytes());
            hasher.update(&version.to_le_bytes());
            hasher.update(&effective_lease.to_le_bytes());
        }

        let lease_vec: Vec<SnapLease> = lease_map
            .into_iter()
            .map(|(id, (ttl, mut attached))| {
                attached.sort();
                (id, ttl, None, attached)
            })
            .collect();

        let mut buf = BytesMut::with_capacity(keys_buf.len() + 1024);
        buf.put_slice(&SNAP_MAGIC_PORTABLE);
        buf.put_i64_le(snap_rev);
        buf.put_i64_le(comp_rev);
        buf.put_u32_le(sorted_kvs.len() as u32);
        buf.put_slice(&keys_buf);
        encode_leases(&lease_vec, &mut buf);
        encode_alarms(&[], &mut buf);
        if let Some(a) = auth {
            if a.is_non_default() {
                a.encode_snapshot(&mut buf);
            }
        }
        Ok((buf.freeze(), hasher.finalize()))
    }

    /// Restores MVCC + Lease + Alarm + Auth state from an in-memory snapshot slice
    /// (`MVCC`, `MVCP`, `MVCS`, `MVC2`, or `MVC3`).
    pub fn restore_snapshot(&self, raw: &[u8]) -> Result<()> {
        let mut cursor = Cursor::new(raw);
        self.restore_snapshot_reader(&mut cursor)
    }

    /// Streams and restores MVCC + Lease + Alarm + Auth state from any `Read` source
    /// (`MVCC`, `MVCP`, `MVCS`, `MVC2`, or `MVC3`) in bounded RAM — automatically spilling
    /// values and flushing `inner.keys` into `PagedIndex` mid-restore when the snapshot
    /// exceeds the node's adaptive memory budget.
    pub fn restore_snapshot_reader<R: Read>(&self, r: &mut R) -> Result<()> {
        let mut magic = [0u8; 4];
        r.read_exact(&mut magic)
            .map_err(|e| MvccError::InvalidSnapshot(format!("snapshot too short: {e}")))?;

        if magic == SNAP_MAGIC_LOCAL_FULL {
            return self.restore_local_full_reader(r, false);
        }
        if magic == SNAP_MAGIC_LOCAL_FULL_V3 {
            return self.restore_local_full_reader(r, true);
        }
        let (has_alarms, sentinel_framed) = if magic == SNAP_MAGIC_PORTABLE_STREAM {
            (true, true)
        } else if magic == SNAP_MAGIC_PORTABLE {
            (true, false)
        } else if magic == SNAP_MAGIC_V1 {
            (false, false)
        } else {
            return Err(MvccError::InvalidSnapshot("bad magic".into()));
        };

        // Crash-atomic invariant: NEVER call `self.cold.clear()` here! Old on-disk local
        // snapshots may still reference existing cold segments until the caller atomically
        // commits a fresh local V3 snapshot and calls `set_pinned_snapshot_segs(...)`, which
        // triggers deferred `gc_cold_segments()` via `pending_gc`.
        let cur_rev = r_i64(r)?;
        let mut comp_rev = r_i64(r)?;
        let fixed_key_count = if sentinel_framed {
            None
        } else {
            Some(r_u32(r)? as usize)
        };

        let mut new_inner = MvccInner::new_with_cfg(&self.cfg);
        let mut new_points: Vec<FxHashMap<Bytes, HotPointEntry>> =
            (0..NUM_SHARDS).map(|_| FxHashMap::default()).collect();
        let mut new_point_bytes = 0usize;
        let mut new_point_complete = true;
        let soft_thresh = self.soft_pressure_threshold_bytes();
        let flush_thresh = self.paged_flush_threshold_bytes();
        // Rebuild `rev_events` for all uncompacted history entries so historical Watch after
        // portable snapshot restore replays accurately instead of silently returning empty.
        // If uncompacted event count exceeds bounded RAM cap, advance `comp_rev = cur_rev` so
        // lagged historical Watchers explicitly receive `ErrCompacted`.
        const MAX_REBUILT_REV_EVENTS: usize = 65_536;
        let mut rebuilt_revs: BTreeMap<i64, SmallVec<[RevEventRef; 1]>> = BTreeMap::new();
        let mut rebuilt_ref_count = 0usize;
        let mut rev_overflow = false;

        let mut idx_read = 0usize;
        loop {
            if let Some(limit) = fixed_key_count {
                if idx_read >= limit {
                    break;
                }
            } else {
                let tag = r_u8(r)?;
                if tag == 0 {
                    break;
                }
                if tag != 1 {
                    return Err(MvccError::InvalidSnapshot(format!(
                        "unknown MVCS key tag {tag}"
                    )));
                }
            }
            idx_read += 1;

            let key = r_bytes(r)?;
            let entry_count = r_u32(r)? as usize;
            let mut hist = KeyHistory::default();
            new_inner.hot_ram_bytes += key.len() + 64;
            let spill_all_vals = new_inner.hot_ram_bytes + new_point_bytes >= soft_thresh;
            let eff_val_thresh = if spill_all_vals {
                0
            } else {
                self.cfg.large_value_threshold
            };

            for _ in 0..entry_count {
                match r_u8(r)? {
                    1 => {
                        let val_raw = r_bytes(r)?;
                        let create_revision = r_i64(r)?;
                        let mod_revision = r_i64(r)?;
                        let version = r_i64(r)?;
                        let lease = r_i64(r)?;
                        let value = if !val_raw.is_empty() && val_raw.len() > eff_val_thresh {
                            let ptr = self
                                .cold
                                .append(&val_raw)
                                .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
                            ValueSlot::Cold {
                                ptr,
                                len: val_raw.len(),
                            }
                        } else {
                            ValueSlot::Inline(val_raw)
                        };
                        let hv = HistValue {
                            value,
                            create_revision,
                            mod_revision,
                            version,
                            lease,
                        };
                        new_inner.logical_bytes += hv.logical_bytes();
                        new_inner.hot_ram_bytes += hv.ram_bytes();
                        if !rev_overflow && mod_revision >= comp_rev.max(1) {
                            if rebuilt_ref_count < MAX_REBUILT_REV_EVENTS {
                                rebuilt_revs
                                    .entry(mod_revision)
                                    .or_default()
                                    .push(RevEventRef {
                                        key: key.clone(),
                                        kind: EventKind::Put,
                                    });
                                rebuilt_ref_count += 1;
                            } else {
                                rev_overflow = true;
                                rebuilt_revs.clear();
                            }
                        }
                        hist.hot.push(HistoryEntry::Put(hv));
                    }
                    2 => {
                        let mod_revision = r_i64(r)?;
                        new_inner.logical_bytes += 16;
                        new_inner.hot_ram_bytes += 16;
                        if !rev_overflow && mod_revision >= comp_rev.max(1) {
                            if rebuilt_ref_count < MAX_REBUILT_REV_EVENTS {
                                rebuilt_revs
                                    .entry(mod_revision)
                                    .or_default()
                                    .push(RevEventRef {
                                        key: key.clone(),
                                        kind: EventKind::Delete,
                                    });
                                rebuilt_ref_count += 1;
                            } else {
                                rev_overflow = true;
                                rebuilt_revs.clear();
                            }
                        }
                        hist.hot.push(HistoryEntry::Delete { mod_revision });
                    }
                    other => {
                        return Err(MvccError::InvalidSnapshot(format!(
                            "unknown history entry tag {other}"
                        )));
                    }
                }
                let spilled =
                    hist.maybe_spill(self.cfg.hot_history_spill_len, self.cold.as_ref())?;
                new_inner.hot_ram_bytes = new_inner.hot_ram_bytes.saturating_sub(spilled);
            }
            if let Some(latest) = hist.latest() {
                let entry = HotPointEntry::from_hist(&key, latest);
                let sz = entry.approx_bytes();
                if new_point_bytes + sz <= self.point_cache_max_bytes {
                    new_point_bytes += sz;
                    new_points[Self::shard_index(&key)].insert(key.clone(), entry);
                } else {
                    new_point_complete = false;
                }
            }
            new_inner.keys.insert(key, hist);

            // Spill to Hybrid `PagedIndex` mid-restore so restoring a DB >> RAM never OOMs!
            if new_inner.hot_ram_bytes + new_point_bytes >= flush_thresh
                && new_inner.keys.len() >= 128
            {
                let (freed, added) = new_inner
                    .paged
                    .flush_mem_map(&mut new_inner.keys, self.cold.as_ref())?;
                new_inner.hot_ram_bytes = new_inner.hot_ram_bytes.saturating_sub(freed) + added;
                self.paged_flushes_total.fetch_add(1, Ordering::Relaxed);
            }
        }

        if rev_overflow {
            comp_rev = cur_rev;
        } else if !rebuilt_revs.is_empty() {
            new_inner.rev_events = rebuilt_revs.into_iter().collect();
        }
        new_inner.leases = r_leases(r)?;
        let mut tail = Vec::new();
        r.read_to_end(&mut tail)
            .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
        let mut pos = 0usize;
        if has_alarms && pos < tail.len() {
            new_inner.alarms = decode_alarms(&tail, &mut pos)?;
        }
        if pos + 4 <= tail.len() && tail[pos..pos + 4] == AUTH_SNAP_MAGIC {
            new_inner.auth = AuthState::decode_snapshot(&tail, &mut pos)?;
        }
        decode_lease_checkpoints(&tail, &mut pos, &mut new_inner.leases)?;
        let has_nospace = new_inner
            .alarms
            .iter()
            .any(|a| a.alarm == AlarmType::NoSpace);
        let auth_enabled = new_inner.auth.enabled;
        let auth_rev = new_inner.auth.auth_revision;

        self.cold
            .sync()
            .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
        let mut pinned = FxHashSet::default();
        for hist in new_inner.keys.values() {
            hist.collect_referenced_segs(&mut pinned);
        }
        new_inner.paged.collect_referenced_segs(&mut pinned);

        let mut inner = self.inner.write();
        self.apply_seq.fetch_add(1, Ordering::Release);
        *inner = new_inner;
        for (i, map) in new_points.into_iter().enumerate() {
            *self.point_shards[i].write() = map;
        }
        self.point_cache_bytes
            .store(new_point_bytes, Ordering::Release);
        self.point_cache_complete
            .store(new_point_complete, Ordering::Release);
        self.current_rev.store(cur_rev, Ordering::Release);
        self.compacted_rev.store(comp_rev, Ordering::Release);
        self.physical_compacted_rev
            .store(comp_rev, Ordering::Release);
        self.has_nospace_alarm.store(has_nospace, Ordering::Release);
        self.auth_enabled.store(auth_enabled, Ordering::Release);
        self.auth_revision.store(auth_rev, Ordering::Release);
        self.force_full_snapshot.store(true, Ordering::Release);
        self.pending_gc.store(true, Ordering::Release);
        self.dirty_since_snap.lock().clear();
        // Union old snapshot pins with newly written cold segments so a crash before the caller
        // persists the new local snapshot can STILL recover cleanly from the prior local snapshot!
        {
            let mut prev = self.pinned_snapshot_segs.write();
            prev.extend(pinned);
        }
        self.apply_seq.fetch_add(1, Ordering::Release);
        Ok(())
    }

    pub(super) fn restore_local_full_reader<R: Read>(&self, r: &mut R, is_v3: bool) -> Result<()> {
        let cur_rev = r_i64(r)?;
        let comp_rev = r_i64(r)?;

        let mut new_inner = MvccInner::new_with_cfg(&self.cfg);
        let mut new_points: Vec<FxHashMap<Bytes, HotPointEntry>> =
            (0..NUM_SHARDS).map(|_| FxHashMap::default()).collect();
        let mut new_point_bytes = 0usize;
        let mut new_point_complete = true;
        let mut pinned = FxHashSet::default();

        if is_v3 {
            let saved_logical_bytes = r_u64(r)? as usize;
            let (runs, _paged_logical) = read_paged_runs(r)?;
            if !runs.is_empty() {
                new_point_complete = false;
            }
            new_inner.paged.runs = runs;
            new_inner.paged.recompute_meta_ram();
            new_inner.paged.collect_referenced_segs(&mut pinned);
            new_inner.hot_ram_bytes += new_inner.paged.total_meta_ram_bytes;

            loop {
                let tag = r_u8(r)?;
                if tag == 0 {
                    break;
                }
                if tag != 1 {
                    return Err(MvccError::InvalidSnapshot(format!(
                        "unknown MVC3 key tag {tag}"
                    )));
                }
                let (key, hist, _log_b, ram_b) = r_local_key_history(r)?;
                hist.collect_referenced_segs(&mut pinned);
                new_inner.hot_ram_bytes += ram_b + key.len() + 64;
                if let Some(latest) = hist.latest() {
                    let entry = HotPointEntry::from_hist(&key, latest);
                    let sz = entry.approx_bytes();
                    if new_point_bytes + sz <= self.point_cache_max_bytes {
                        new_point_bytes += sz;
                        new_points[Self::shard_index(&key)].insert(key.clone(), entry);
                    } else {
                        new_point_complete = false;
                    }
                }
                new_inner.keys.insert(key, hist);
            }
            new_inner.logical_bytes = saved_logical_bytes;
        } else {
            let key_count = r_u32(r)? as usize;
            for _ in 0..key_count {
                let (key, hist, log_b, ram_b) = r_local_key_history(r)?;
                hist.collect_referenced_segs(&mut pinned);
                new_inner.logical_bytes += log_b;
                new_inner.hot_ram_bytes += ram_b + key.len() + 64;
                if let Some(latest) = hist.latest() {
                    let entry = HotPointEntry::from_hist(&key, latest);
                    let sz = entry.approx_bytes();
                    if new_point_bytes + sz <= self.point_cache_max_bytes {
                        new_point_bytes += sz;
                        new_points[Self::shard_index(&key)].insert(key.clone(), entry);
                    } else {
                        new_point_complete = false;
                    }
                }
                new_inner.keys.insert(key, hist);
            }
        }

        let mut tail = Vec::new();
        r.read_to_end(&mut tail)
            .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
        let mut pos = 0usize;
        let (leases, alarms, rev_blocks, rev_events) =
            decode_leases_alarms_revlog(&tail, &mut pos)?;
        for rb in &rev_blocks {
            pinned.insert(rb.ptr.seg_id);
        }
        new_inner.leases = leases;
        new_inner.alarms = alarms;
        new_inner.rev_blocks = rev_blocks;
        new_inner.rev_events = rev_events;
        if pos + 4 <= tail.len() && tail[pos..pos + 4] == AUTH_SNAP_MAGIC {
            new_inner.auth = AuthState::decode_snapshot(&tail, &mut pos)?;
        }
        decode_lease_checkpoints(&tail, &mut pos, &mut new_inner.leases)?;
        let has_nospace = new_inner
            .alarms
            .iter()
            .any(|a| a.alarm == AlarmType::NoSpace);
        let auth_enabled = new_inner.auth.enabled;
        let auth_rev = new_inner.auth.auth_revision;

        let mut inner = self.inner.write();
        self.apply_seq.fetch_add(1, Ordering::Release);
        *inner = new_inner;
        for (i, map) in new_points.into_iter().enumerate() {
            *self.point_shards[i].write() = map;
        }
        self.point_cache_bytes
            .store(new_point_bytes, Ordering::Release);
        self.point_cache_complete
            .store(new_point_complete, Ordering::Release);
        self.current_rev.store(cur_rev, Ordering::Release);
        self.compacted_rev.store(comp_rev, Ordering::Release);
        self.physical_compacted_rev
            .store(comp_rev, Ordering::Release);
        self.has_nospace_alarm.store(has_nospace, Ordering::Release);
        self.auth_enabled.store(auth_enabled, Ordering::Release);
        self.auth_revision.store(auth_rev, Ordering::Release);
        self.force_full_snapshot.store(false, Ordering::Release);
        self.dirty_since_snap.lock().clear();
        *self.pinned_snapshot_segs.write() = pinned;
        self.apply_seq.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Applies an incremental local delta snapshot (`MVD2`) on top of an already-restored
    /// local full base snapshot (used during fast crash recovery!).
    pub fn apply_local_delta(&self, raw: &[u8]) -> Result<()> {
        if raw.len() < 24 || raw[0..4] != SNAP_MAGIC_LOCAL_DELTA {
            return Err(MvccError::InvalidSnapshot(
                "bad delta snapshot magic".into(),
            ));
        }
        let mut pos = 4usize;
        let cur_rev = snap_i64(raw, &mut pos)?;
        let comp_rev = snap_i64(raw, &mut pos)?;
        let entry_count = snap_u32(raw, &mut pos)? as usize;

        enum DeltaOp {
            Remove(Bytes),
            Set(Bytes, Box<KeyHistory>),
        }
        let mut ops = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            match snap_u8(raw, &mut pos)? {
                0 => {
                    let key = snap_bytes(raw, &mut pos)?;
                    ops.push(DeltaOp::Remove(key));
                }
                1 => {
                    let (key, hist, _, _) = decode_local_key_history(raw, &mut pos)?;
                    ops.push(DeltaOp::Set(key, Box::new(hist)));
                }
                other => {
                    return Err(MvccError::InvalidSnapshot(format!(
                        "unknown delta op tag {other}"
                    )));
                }
            }
        }
        let (mut leases, alarms, rev_blocks, rev_events) =
            decode_leases_alarms_revlog(raw, &mut pos)?;
        let auth_opt = if pos + 4 <= raw.len() && raw[pos..pos + 4] == AUTH_SNAP_MAGIC {
            Some(AuthState::decode_snapshot(raw, &mut pos)?)
        } else {
            None
        };
        decode_lease_checkpoints(raw, &mut pos, &mut leases)?;
        let has_nospace = alarms.iter().any(|a| a.alarm == AlarmType::NoSpace);

        let mut inner = self.inner.write();
        self.apply_seq.fetch_add(1, Ordering::Release);
        let mut removed_keys: FxHashSet<Bytes> = FxHashSet::default();
        for op in ops {
            match op {
                DeltaOp::Remove(k) => {
                    inner.keys.remove(&k);
                    self.point_shard_remove_locked(&k);
                    removed_keys.insert(k);
                }
                DeltaOp::Set(k, hist) => {
                    removed_keys.remove(&k);
                    match hist.latest() {
                        Some(latest) => {
                            self.point_shard_insert_locked(
                                k.clone(),
                                HotPointEntry::from_hist(&k, latest),
                            );
                        }
                        None => {
                            self.point_shard_remove_locked(&k);
                        }
                    }
                    inner.keys.insert(k, *hist);
                }
            }
        }
        if !removed_keys.is_empty() && !inner.paged.is_empty() {
            if let Err(e) = inner.paged.remove_keys(&removed_keys, self.cold.as_ref()) {
                self.apply_seq.fetch_add(1, Ordering::Release);
                return Err(e);
            }
        }
        inner.leases = leases;
        inner.alarms = alarms;
        inner.rev_blocks = rev_blocks;
        inner.rev_events = rev_events;
        if let Some(auth_state) = auth_opt {
            self.auth_enabled
                .store(auth_state.enabled, Ordering::Release);
            self.auth_revision
                .store(auth_state.auth_revision, Ordering::Release);
            inner.auth = auth_state;
        }

        // Recompute exact accounting + pinned segments (including `PagedIndex`).
        let mut log_b = 0usize;
        let mut ram_b = inner.paged.total_meta_ram_bytes;
        let mut pinned = self.pinned_snapshot_segs.read().clone();
        inner.paged.collect_referenced_segs(&mut pinned);
        for run in &inner.paged.runs {
            for b in &run.blocks {
                log_b += b.logical_bytes;
            }
        }
        for (k, hist) in &inner.keys {
            hist.collect_referenced_segs(&mut pinned);
            ram_b += k.len() + 64 + hist.ram_bytes();
            log_b += hist.logical_bytes();
        }
        for rb in &inner.rev_blocks {
            pinned.insert(rb.ptr.seg_id);
        }
        inner.logical_bytes = log_b;
        inner.hot_ram_bytes = ram_b;

        self.current_rev.store(cur_rev, Ordering::Release);
        self.compacted_rev.store(comp_rev, Ordering::Release);
        self.physical_compacted_rev
            .store(comp_rev, Ordering::Release);
        self.has_nospace_alarm.store(has_nospace, Ordering::Release);
        *self.pinned_snapshot_segs.write() = pinned;
        self.apply_seq.fetch_add(1, Ordering::Release);
        Ok(())
    }

    pub(super) fn run_physical_compact_locked(
        &self,
        inner: &mut MvccInner,
        phys_compact_rev: i64,
    ) -> Result<()> {
        let mut empty_keys = Vec::new();
        let mut logical_freed_total = 0usize;
        let mut ram_freed_total = 0usize;
        let mut ram_added_total = 0usize;
        // IMPORTANT: compact `inner.paged` FIRST while `inner.keys` still holds every
        // shadowed key (so deleted-then-emptied keys are purged from `paged` too!).
        if !inner.paged.is_empty() {
            let MvccInner {
                ref keys,
                ref mut paged,
                ..
            } = *inner;
            let (plf, prf, pra) = paged.compact_runs(phys_compact_rev, keys, self.cold.as_ref())?;
            logical_freed_total += plf;
            ram_freed_total += prf;
            ram_added_total += pra;
        }
        for (k, hist) in &mut inner.keys {
            let (lf, rf) = hist.compact(phys_compact_rev, self.cold.as_ref())?;
            logical_freed_total += lf;
            ram_freed_total += rf;
            if hist.is_empty() {
                empty_keys.push(k.clone());
            }
        }
        for k in empty_keys {
            inner.keys.remove(&k);
            ram_freed_total += k.len() + 64;
        }
        inner.logical_bytes = inner.logical_bytes.saturating_sub(logical_freed_total);
        inner.hot_ram_bytes = inner.hot_ram_bytes.saturating_sub(ram_freed_total) + ram_added_total;

        while let Some(front) = inner.rev_blocks.front() {
            if front.max_rev < phys_compact_rev {
                inner.rev_blocks.pop_front();
            } else {
                break;
            }
        }
        inner.rev_blocks.shrink_to_fit();

        while let Some((ev_rev, _)) = inner.rev_events.front() {
            if *ev_rev < phys_compact_rev {
                inner.rev_events.pop_front();
            } else {
                break;
            }
        }
        inner.rev_events.shrink_to_fit();
        self.cold.clear_cache();
        self.physical_compacted_rev
            .fetch_max(phys_compact_rev, Ordering::Release);
        self.force_full_snapshot.store(true, Ordering::Release);
        Ok(())
    }

    /// Stages a portable snapshot (`MVCS`/`MVCP`/`MVCC`) into an isolated off-line
    /// [`StagedRestore`] WITHOUT mutating the live `MvccStore`, allowing the caller to persist
    /// a durable local V3 snapshot first and atomically swap ONLY after disk commit succeeds!
    pub fn stage_portable_restore_reader<R: Read>(&self, r: &mut R) -> Result<StagedRestore> {
        let mut magic = [0u8; 4];
        r.read_exact(&mut magic)
            .map_err(|e| MvccError::InvalidSnapshot(format!("snapshot too short: {e}")))?;
        let (has_alarms, sentinel_framed) = if magic == SNAP_MAGIC_PORTABLE_STREAM {
            (true, true)
        } else if magic == SNAP_MAGIC_PORTABLE {
            (true, false)
        } else if magic == SNAP_MAGIC_V1 {
            (false, false)
        } else {
            return Err(MvccError::InvalidSnapshot(
                "bad portable snapshot magic".into(),
            ));
        };

        let cur_rev = r_i64(r)?;
        let mut comp_rev = r_i64(r)?;
        let fixed_key_count = if sentinel_framed {
            None
        } else {
            Some(r_u32(r)? as usize)
        };

        let mut new_inner = MvccInner::new_with_cfg(&self.cfg);
        let mut new_points: Vec<FxHashMap<Bytes, HotPointEntry>> =
            (0..NUM_SHARDS).map(|_| FxHashMap::default()).collect();
        let mut new_point_bytes = 0usize;
        let mut new_point_complete = true;
        let soft_thresh = self.soft_pressure_threshold_bytes();
        let flush_thresh = self.paged_flush_threshold_bytes();
        // Rebuild `rev_events` for all uncompacted history entries so historical Watch after
        // portable snapshot restore replays accurately instead of silently returning empty.
        // If uncompacted event count exceeds bounded RAM cap, advance `comp_rev = cur_rev` so
        // lagged historical Watchers explicitly receive `ErrCompacted`.
        const MAX_REBUILT_REV_EVENTS: usize = 65_536;
        let mut rebuilt_revs: BTreeMap<i64, SmallVec<[RevEventRef; 1]>> = BTreeMap::new();
        let mut rebuilt_ref_count = 0usize;
        let mut rev_overflow = false;

        let mut idx_read = 0usize;
        loop {
            if let Some(limit) = fixed_key_count {
                if idx_read >= limit {
                    break;
                }
            } else {
                let tag = r_u8(r)?;
                if tag == 0 {
                    break;
                }
                if tag != 1 {
                    return Err(MvccError::InvalidSnapshot(format!(
                        "unknown MVCS key tag {tag}"
                    )));
                }
            }
            idx_read += 1;

            let key = r_bytes(r)?;
            let entry_count = r_u32(r)? as usize;
            let mut hist = KeyHistory::default();
            new_inner.hot_ram_bytes += key.len() + 64;
            let spill_all_vals = new_inner.hot_ram_bytes + new_point_bytes >= soft_thresh;
            let eff_val_thresh = if spill_all_vals {
                0
            } else {
                self.cfg.large_value_threshold
            };

            for _ in 0..entry_count {
                match r_u8(r)? {
                    1 => {
                        let val_raw = r_bytes(r)?;
                        let create_revision = r_i64(r)?;
                        let mod_revision = r_i64(r)?;
                        let version = r_i64(r)?;
                        let lease = r_i64(r)?;
                        let value = if !val_raw.is_empty() && val_raw.len() > eff_val_thresh {
                            let ptr = self
                                .cold
                                .append(&val_raw)
                                .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
                            ValueSlot::Cold {
                                ptr,
                                len: val_raw.len(),
                            }
                        } else {
                            ValueSlot::Inline(val_raw)
                        };
                        let hv = HistValue {
                            value,
                            create_revision,
                            mod_revision,
                            version,
                            lease,
                        };
                        new_inner.logical_bytes += hv.logical_bytes();
                        new_inner.hot_ram_bytes += hv.ram_bytes();
                        if !rev_overflow && mod_revision >= comp_rev.max(1) {
                            if rebuilt_ref_count < MAX_REBUILT_REV_EVENTS {
                                rebuilt_revs
                                    .entry(mod_revision)
                                    .or_default()
                                    .push(RevEventRef {
                                        key: key.clone(),
                                        kind: EventKind::Put,
                                    });
                                rebuilt_ref_count += 1;
                            } else {
                                rev_overflow = true;
                                rebuilt_revs.clear();
                            }
                        }
                        hist.hot.push(HistoryEntry::Put(hv));
                    }
                    2 => {
                        let mod_revision = r_i64(r)?;
                        new_inner.logical_bytes += 16;
                        new_inner.hot_ram_bytes += 16;
                        if !rev_overflow && mod_revision >= comp_rev.max(1) {
                            if rebuilt_ref_count < MAX_REBUILT_REV_EVENTS {
                                rebuilt_revs
                                    .entry(mod_revision)
                                    .or_default()
                                    .push(RevEventRef {
                                        key: key.clone(),
                                        kind: EventKind::Delete,
                                    });
                                rebuilt_ref_count += 1;
                            } else {
                                rev_overflow = true;
                                rebuilt_revs.clear();
                            }
                        }
                        hist.hot.push(HistoryEntry::Delete { mod_revision });
                    }
                    other => {
                        return Err(MvccError::InvalidSnapshot(format!(
                            "unknown history entry tag {other}"
                        )));
                    }
                }
                let spilled =
                    hist.maybe_spill(self.cfg.hot_history_spill_len, self.cold.as_ref())?;
                new_inner.hot_ram_bytes = new_inner.hot_ram_bytes.saturating_sub(spilled);
            }
            if let Some(latest) = hist.latest() {
                let entry = HotPointEntry::from_hist(&key, latest);
                let sz = entry.approx_bytes();
                if new_point_bytes + sz <= self.point_cache_max_bytes {
                    new_point_bytes += sz;
                    new_points[Self::shard_index(&key)].insert(key.clone(), entry);
                } else {
                    new_point_complete = false;
                }
            }
            new_inner.keys.insert(key, hist);

            if new_inner.hot_ram_bytes + new_point_bytes >= flush_thresh
                && new_inner.keys.len() >= 128
            {
                let (freed, added) = new_inner
                    .paged
                    .flush_mem_map(&mut new_inner.keys, self.cold.as_ref())?;
                new_inner.hot_ram_bytes = new_inner.hot_ram_bytes.saturating_sub(freed) + added;
                self.paged_flushes_total.fetch_add(1, Ordering::Relaxed);
            }
        }

        if rev_overflow {
            comp_rev = cur_rev;
        } else if !rebuilt_revs.is_empty() {
            new_inner.rev_events = rebuilt_revs.into_iter().collect();
        }
        new_inner.leases = r_leases(r)?;
        let mut tail = Vec::new();
        r.read_to_end(&mut tail)
            .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
        let mut pos = 0usize;
        if has_alarms && pos < tail.len() {
            new_inner.alarms = decode_alarms(&tail, &mut pos)?;
        }
        if pos + 4 <= tail.len() && tail[pos..pos + 4] == AUTH_SNAP_MAGIC {
            new_inner.auth = AuthState::decode_snapshot(&tail, &mut pos)?;
        }
        decode_lease_checkpoints(&tail, &mut pos, &mut new_inner.leases)?;
        self.cold
            .sync()
            .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
        let mut referenced_segs = FxHashSet::default();
        for hist in new_inner.keys.values() {
            hist.collect_referenced_segs(&mut referenced_segs);
        }
        new_inner
            .paged
            .collect_referenced_segs(&mut referenced_segs);
        for rb in &new_inner.rev_blocks {
            referenced_segs.insert(rb.ptr.seg_id);
        }

        Ok(StagedRestore {
            inner: new_inner,
            points: new_points,
            point_bytes: new_point_bytes,
            point_complete: new_point_complete,
            cur_rev,
            comp_rev,
            referenced_segs,
        })
    }

    /// Streams a staged restore directly as a local `MVC3` snapshot into `w` BEFORE committing
    /// it to the live store.
    pub fn write_staged_local_full<W: Write>(
        &self,
        staged: &StagedRestore,
        w: &mut W,
    ) -> Result<(i64, FxHashSet<u32>)> {
        w_raw(w, &SNAP_MAGIC_LOCAL_FULL_V3)?;
        w_i64(w, staged.cur_rev)?;
        w_i64(w, staged.comp_rev)?;
        w_u64(w, staged.inner.logical_bytes as u64)?;
        write_paged_runs(&staged.inner.paged.runs, w)?;

        let mut scratch = BytesMut::with_capacity(16 * 1024);
        for (k, hist) in &staged.inner.keys {
            scratch.clear();
            scratch.put_u8(1);
            encode_local_key_history(k, &hist.cold_chunks, &hist.hot, &mut scratch);
            w_raw(w, &scratch)?;
        }
        w_u8(w, 0)?;

        scratch.clear();
        let leases = snapshot_leases_vec(&staged.inner.leases);
        let alarms: Vec<AlarmMember> = staged.inner.alarms.iter().copied().collect();
        let rev_blocks: Vec<RevBlockMeta> = staged.inner.rev_blocks.iter().cloned().collect();
        let rev_events: Vec<(i64, SmallVec<[RevEventRef; 1]>)> =
            staged.inner.rev_events.iter().cloned().collect();
        encode_leases_alarms_revlog(&leases, &alarms, &rev_blocks, &rev_events, &mut scratch);
        if staged.inner.auth.is_non_default() {
            staged.inner.auth.encode_snapshot(&mut scratch);
        }
        encode_lease_checkpoints(&leases, &mut scratch);
        w_raw(w, &scratch)?;
        self.cold
            .sync()
            .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
        Ok((staged.cur_rev, staged.referenced_segs.clone()))
    }

    /// Atomically installs a previously staged & locally persisted [`StagedRestore`] into the
    /// live `MvccStore`.
    pub fn commit_staged_restore(&self, staged: StagedRestore, pinned_segs: FxHashSet<u32>) {
        let has_nospace = staged
            .inner
            .alarms
            .iter()
            .any(|a| a.alarm == AlarmType::NoSpace);
        let auth_enabled = staged.inner.auth.enabled;
        let auth_rev = staged.inner.auth.auth_revision;
        let mut inner = self.inner.write();
        self.apply_seq.fetch_add(1, Ordering::Release);
        *inner = staged.inner;
        for (i, map) in staged.points.into_iter().enumerate() {
            *self.point_shards[i].write() = map;
        }
        self.point_cache_bytes
            .store(staged.point_bytes, Ordering::Release);
        self.point_cache_complete
            .store(staged.point_complete, Ordering::Release);
        self.current_rev.store(staged.cur_rev, Ordering::Release);
        self.compacted_rev.store(staged.comp_rev, Ordering::Release);
        self.physical_compacted_rev
            .store(staged.comp_rev, Ordering::Release);
        self.has_nospace_alarm.store(has_nospace, Ordering::Release);
        self.auth_enabled.store(auth_enabled, Ordering::Release);
        self.auth_revision.store(auth_rev, Ordering::Release);
        self.force_full_snapshot.store(false, Ordering::Release);
        self.pending_gc.store(true, Ordering::Release);
        self.dirty_since_snap.lock().clear();
        *self.pinned_snapshot_segs.write() = pinned_segs;
        self.apply_seq.fetch_add(1, Ordering::Release);
        drop(inner);
        let _ = self.gc_cold_segments();
    }

    /// Scans a local full snapshot payload (`MVC3` / `MVC2`) in O(64 KiB) RAM to collect all
    /// referenced `DiskColdLog` segment IDs BEFORE opening `DiskColdLog` on startup.
    pub fn scan_local_snapshot_referenced_segs<R: Read>(
        r: &mut R,
        out: &mut FxHashSet<u32>,
    ) -> Result<()> {
        let mut magic = [0u8; 4];
        r.read_exact(&mut magic)
            .map_err(|e| MvccError::InvalidSnapshot(format!("snapshot too short: {e}")))?;
        let is_v3 = if magic == SNAP_MAGIC_LOCAL_FULL_V3 {
            true
        } else if magic == SNAP_MAGIC_LOCAL_FULL {
            false
        } else {
            // Portable snapshots (`MVCS`/`MVCP`/`MVCC`) have no external cold segment refs.
            return Ok(());
        };
        let _cur_rev = r_i64(r)?;
        let _comp_rev = r_i64(r)?;
        if is_v3 {
            let _logical = r_u64(r)?;
            let (runs, _) = read_paged_runs(r)?;
            for run in &runs {
                run.collect_referenced_segs(out);
            }
            loop {
                let tag = r_u8(r)?;
                if tag == 0 {
                    break;
                }
                if tag != 1 {
                    return Err(MvccError::InvalidSnapshot(format!(
                        "unknown MVC3 key tag {tag}"
                    )));
                }
                let (_key, hist, _, _) = r_local_key_history(r)?;
                hist.collect_referenced_segs(out);
            }
        } else {
            let key_count = r_u32(r)? as usize;
            for _ in 0..key_count {
                let (_key, hist, _, _) = r_local_key_history(r)?;
                hist.collect_referenced_segs(out);
            }
        }
        let mut tail = Vec::new();
        r.read_to_end(&mut tail)
            .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
        let mut pos = 0usize;
        let (_leases, _alarms, rev_blocks, _rev_events) =
            decode_leases_alarms_revlog(&tail, &mut pos)?;
        for rb in &rev_blocks {
            out.insert(rb.ptr.seg_id);
        }
        Ok(())
    }

    /// Scans a local delta snapshot payload (`MVD2`) to collect all referenced cold segment IDs.
    pub fn scan_local_delta_referenced_segs(raw: &[u8], out: &mut FxHashSet<u32>) -> Result<()> {
        if raw.len() < 24 || raw[0..4] != SNAP_MAGIC_LOCAL_DELTA {
            return Ok(());
        }
        let mut pos = 4usize;
        let _cur_rev = snap_i64(raw, &mut pos)?;
        let _comp_rev = snap_i64(raw, &mut pos)?;
        let entry_count = snap_u32(raw, &mut pos)? as usize;
        for _ in 0..entry_count {
            match snap_u8(raw, &mut pos)? {
                0 => {
                    let _ = snap_bytes(raw, &mut pos)?;
                }
                1 => {
                    let (_key, hist, _, _) = decode_local_key_history(raw, &mut pos)?;
                    hist.collect_referenced_segs(out);
                }
                other => {
                    return Err(MvccError::InvalidSnapshot(format!(
                        "unknown delta op tag {other}"
                    )));
                }
            }
        }
        let (_leases, _alarms, rev_blocks, _rev_events) =
            decode_leases_alarms_revlog(raw, &mut pos)?;
        for rb in &rev_blocks {
            out.insert(rb.ptr.seg_id);
        }
        Ok(())
    }

    pub(super) fn enter_snapshot_pin(&self) -> SnapshotPinGuard<'_> {
        self.active_snapshots.fetch_add(1, Ordering::AcqRel);
        SnapshotPinGuard { store: self }
    }

    pub(super) fn pin_rev_min(&self, rev: i64) {
        let cur = self.snapshot_pin_rev.load(Ordering::Acquire);
        if cur == 0 {
            self.snapshot_pin_rev.store(rev, Ordering::Release);
        } else {
            self.snapshot_pin_rev.fetch_min(rev, Ordering::AcqRel);
        }
    }

    pub(super) fn release_snapshot_pin(&self) {
        let prev = self.active_snapshots.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.snapshot_pin_rev.store(0, Ordering::Release);
            let deferred_crev = self.pending_physical_compact_rev.swap(0, Ordering::AcqRel);
            if deferred_crev > 0 {
                let mut inner = self.inner.write();
                self.apply_seq.fetch_add(1, Ordering::Release);
                let _ = self.run_physical_compact_locked(&mut inner, deferred_crev);
                self.apply_seq.fetch_add(1, Ordering::Release);
            }
            if self.pending_gc.swap(false, Ordering::AcqRel) {
                let _ = self.gc_cold_segments();
            }
            if self.pending_paged_flush.swap(false, Ordering::AcqRel) {
                let _ = self.relieve_memory_pressure(false);
            }
        }
    }
}

/// Off-line staged portable snapshot restore awaiting durable local persistence before atomic commit.
pub struct StagedRestore {
    pub(super) inner: MvccInner,
    pub(super) points: Vec<FxHashMap<Bytes, HotPointEntry>>,
    pub(super) point_bytes: usize,
    pub(super) point_complete: bool,
    pub(super) cur_rev: i64,
    pub(super) comp_rev: i64,
    pub(super) referenced_segs: FxHashSet<u32>,
}

pub(super) struct SnapshotPinGuard<'a> {
    pub(super) store: &'a MvccStore,
}

impl Drop for SnapshotPinGuard<'_> {
    fn drop(&mut self) {
        self.store.release_snapshot_pin();
    }
}

pub(super) fn set_txn_output_rev(out: &mut TxnOutput, rev: i64) {
    out.revision = rev;
    for r in &mut out.responses {
        match r {
            TxnOpResult::Range(ro) => ro.revision = rev,
            TxnOpResult::Put(po) => po.revision = rev,
            TxnOpResult::DeleteRange(do_) => do_.revision = rev,
            TxnOpResult::Txn(nested) => set_txn_output_rev(nested, rev),
        }
    }
}

pub(super) fn filter_history_at_rev(
    hist: &KeyHistory,
    snap_rev: i64,
    cold: &dyn ColdBackend,
) -> Result<Option<(Vec<ColdChunkMeta>, Vec<HistoryEntry>)>> {
    let mut chunks: Vec<ColdChunkMeta> = Vec::new();
    let mut boundary_entries: Vec<HistoryEntry> = Vec::new();
    for c in &hist.cold_chunks {
        if c.max_rev <= snap_rev {
            chunks.push(c.clone());
        } else if c.min_rev <= snap_rev {
            // Chunk straddles `snap_rev` (created by a concurrent spill after snapshot pin):
            // include only its entries `<= snap_rev` ahead of `hot` to preserve exact history!
            let raw = cold
                .read_uncached(c.ptr)
                .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
            for e in decode_history_chunk(&raw)? {
                if e.mod_revision() <= snap_rev {
                    boundary_entries.push(e);
                }
            }
        }
    }
    let mut hot: Vec<HistoryEntry> = boundary_entries;
    for e in &hist.hot {
        if e.mod_revision() <= snap_rev {
            hot.push(e.clone());
        }
    }
    if chunks.is_empty() && hot.is_empty() {
        Ok(None)
    } else {
        Ok(Some((chunks, hot)))
    }
}

pub(super) fn snapshot_leases_vec(leases: &FxHashMap<i64, LeaseRecord>) -> Vec<SnapLease> {
    let mut ids: Vec<i64> = leases.keys().copied().collect();
    ids.sort_unstable();
    ids.into_iter()
        .filter_map(|id| {
            let l = leases.get(&id)?;
            let mut ks: Vec<Bytes> = l.keys.iter().cloned().collect();
            ks.sort();
            Some((l.id, l.granted_ttl, l.remaining_ttl, ks))
        })
        .collect()
}

// ---- Binary codecs for ColdHistory chunks, RevBlocks, and Local/Portable Snapshots ----

pub(crate) fn encode_history_chunk(entries: &[HistoryEntry]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(entries.len() * 80 + 8);
    buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        match e {
            HistoryEntry::Put(hv) => {
                match &hv.value {
                    ValueSlot::Inline(val) => {
                        buf.push(1);
                        buf.extend_from_slice(&(val.len() as u32).to_le_bytes());
                        buf.extend_from_slice(val);
                    }
                    ValueSlot::Cold { ptr, len } => {
                        buf.push(3);
                        buf.extend_from_slice(&ptr.seg_id.to_le_bytes());
                        buf.extend_from_slice(&ptr.offset.to_le_bytes());
                        buf.extend_from_slice(&ptr.len.to_le_bytes());
                        buf.extend_from_slice(&(*len as u32).to_le_bytes());
                    }
                }
                buf.extend_from_slice(&hv.create_revision.to_le_bytes());
                buf.extend_from_slice(&hv.mod_revision.to_le_bytes());
                buf.extend_from_slice(&hv.version.to_le_bytes());
                buf.extend_from_slice(&hv.lease.to_le_bytes());
            }
            HistoryEntry::Delete { mod_revision } => {
                buf.push(2);
                buf.extend_from_slice(&mod_revision.to_le_bytes());
            }
        }
    }
    buf
}

pub(crate) fn decode_history_chunk(raw: &[u8]) -> Result<Vec<HistoryEntry>> {
    let mut pos = 0usize;
    let count = snap_u32(raw, &mut pos)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        match snap_u8(raw, &mut pos)? {
            1 => {
                let value = ValueSlot::Inline(snap_bytes(raw, &mut pos)?);
                let create_revision = snap_i64(raw, &mut pos)?;
                let mod_revision = snap_i64(raw, &mut pos)?;
                let version = snap_i64(raw, &mut pos)?;
                let lease = snap_i64(raw, &mut pos)?;
                out.push(HistoryEntry::Put(HistValue {
                    value,
                    create_revision,
                    mod_revision,
                    version,
                    lease,
                }));
            }
            3 => {
                let seg_id = snap_u32(raw, &mut pos)?;
                let offset = snap_u32(raw, &mut pos)?;
                let plen = snap_u32(raw, &mut pos)?;
                let len = snap_u32(raw, &mut pos)? as usize;
                let create_revision = snap_i64(raw, &mut pos)?;
                let mod_revision = snap_i64(raw, &mut pos)?;
                let version = snap_i64(raw, &mut pos)?;
                let lease = snap_i64(raw, &mut pos)?;
                out.push(HistoryEntry::Put(HistValue {
                    value: ValueSlot::Cold {
                        ptr: ColdPtr {
                            seg_id,
                            offset,
                            len: plen,
                        },
                        len,
                    },
                    create_revision,
                    mod_revision,
                    version,
                    lease,
                }));
            }
            2 => {
                let mod_revision = snap_i64(raw, &mut pos)?;
                out.push(HistoryEntry::Delete { mod_revision });
            }
            other => {
                return Err(MvccError::ColdStorage(format!(
                    "unknown cold history tag {other}"
                )));
            }
        }
    }
    Ok(out)
}

pub(super) fn encode_rev_block(block: &[(i64, SmallVec<[RevEventRef; 1]>)]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(block.len() * 32 + 8);
    buf.extend_from_slice(&(block.len() as u32).to_le_bytes());
    for (rev, refs) in block {
        buf.extend_from_slice(&rev.to_le_bytes());
        buf.extend_from_slice(&(refs.len() as u32).to_le_bytes());
        for r in refs {
            buf.push(match r.kind {
                EventKind::Put => 1,
                EventKind::Delete => 2,
            });
            buf.extend_from_slice(&(r.key.len() as u32).to_le_bytes());
            buf.extend_from_slice(&r.key);
        }
    }
    buf
}

pub(super) fn decode_rev_block(raw: &[u8]) -> Result<Vec<(i64, SmallVec<[RevEventRef; 1]>)>> {
    let mut pos = 0usize;
    let count = snap_u32(raw, &mut pos)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let rev = snap_i64(raw, &mut pos)?;
        let n = snap_u32(raw, &mut pos)? as usize;
        let mut refs = SmallVec::with_capacity(n);
        for _ in 0..n {
            let kind = match snap_u8(raw, &mut pos)? {
                1 => EventKind::Put,
                _ => EventKind::Delete,
            };
            let key = snap_bytes(raw, &mut pos)?;
            refs.push(RevEventRef { key, kind });
        }
        out.push((rev, refs));
    }
    Ok(out)
}

pub(crate) fn encode_local_key_history(
    key: &Bytes,
    chunks: &[ColdChunkMeta],
    hot: &[HistoryEntry],
    buf: &mut BytesMut,
) {
    buf.put_u32_le(key.len() as u32);
    buf.put_slice(key);
    buf.put_u32_le(chunks.len() as u32);
    for c in chunks {
        buf.put_i64_le(c.min_rev);
        buf.put_i64_le(c.max_rev);
        buf.put_u64_le(c.logical_bytes as u64);
        buf.put_u32_le(c.ptr.seg_id);
        buf.put_u32_le(c.ptr.offset);
        buf.put_u32_le(c.ptr.len);
        buf.put_u32_le(c.external_val_ptrs.len() as u32);
        for ep in &c.external_val_ptrs {
            buf.put_u32_le(ep.seg_id);
            buf.put_u32_le(ep.offset);
            buf.put_u32_le(ep.len);
        }
    }
    let hot_raw = encode_history_chunk(hot);
    buf.put_u32_le(hot_raw.len() as u32);
    buf.put_slice(&hot_raw);
}

pub(crate) fn decode_local_key_history(
    raw: &[u8],
    pos: &mut usize,
) -> Result<(Bytes, KeyHistory, usize, usize)> {
    let key = snap_bytes(raw, pos)?;
    let chunk_cnt = snap_u32(raw, pos)? as usize;
    let mut cold_chunks = SmallVec::with_capacity(chunk_cnt);
    let mut log_b = 0usize;
    let mut ram_b = 0usize;
    for _ in 0..chunk_cnt {
        let min_rev = snap_i64(raw, pos)?;
        let max_rev = snap_i64(raw, pos)?;
        let logical_bytes = snap_i64(raw, pos)? as usize;
        let seg_id = snap_u32(raw, pos)?;
        let offset = snap_u32(raw, pos)?;
        let len = snap_u32(raw, pos)?;
        let ext_cnt = snap_u32(raw, pos)? as usize;
        let mut external_val_ptrs = Vec::with_capacity(ext_cnt);
        for _ in 0..ext_cnt {
            external_val_ptrs.push(ColdPtr {
                seg_id: snap_u32(raw, pos)?,
                offset: snap_u32(raw, pos)?,
                len: snap_u32(raw, pos)?,
            });
        }
        log_b += logical_bytes;
        ram_b += 48 + external_val_ptrs.len() * 12;
        cold_chunks.push(ColdChunkMeta {
            min_rev,
            max_rev,
            logical_bytes,
            ptr: ColdPtr {
                seg_id,
                offset,
                len,
            },
            external_val_ptrs,
        });
    }
    let hot_len = snap_u32(raw, pos)? as usize;
    if *pos + hot_len > raw.len() {
        return Err(MvccError::InvalidSnapshot("eof reading hot entries".into()));
    }
    let hot_vec = decode_history_chunk(&raw[*pos..*pos + hot_len])?;
    *pos += hot_len;
    for e in &hot_vec {
        log_b += e.logical_bytes();
        ram_b += e.ram_bytes();
    }
    let hist = KeyHistory {
        cold_chunks,
        hot: SmallVec::from_vec(hot_vec),
    };
    Ok((key, hist, log_b, ram_b))
}

pub(super) fn encode_leases(leases: &[SnapLease], buf: &mut BytesMut) {
    buf.put_u32_le(leases.len() as u32);
    for (id, ttl, _rem, keys) in leases {
        buf.put_i64_le(*id);
        buf.put_i64_le(*ttl);
        buf.put_u32_le(keys.len() as u32);
        for k in keys {
            buf.put_u32_le(k.len() as u32);
            buf.put_slice(k);
        }
    }
}

pub(super) fn encode_lease_checkpoints(leases: &[SnapLease], buf: &mut BytesMut) {
    let cps: Vec<(i64, i64)> = leases
        .iter()
        .filter_map(|(id, _, rem, _)| rem.map(|r| (*id, r)))
        .collect();
    if cps.is_empty() {
        return;
    }
    buf.put_slice(&LEASE_CP_SNAP_MAGIC);
    buf.put_u32_le(cps.len() as u32);
    for (id, rem) in cps {
        buf.put_i64_le(id);
        buf.put_i64_le(rem);
    }
}

pub(super) fn decode_lease_checkpoints(
    raw: &[u8],
    pos: &mut usize,
    leases: &mut FxHashMap<i64, LeaseRecord>,
) -> Result<()> {
    if *pos + 4 <= raw.len() && raw[*pos..*pos + 4] == LEASE_CP_SNAP_MAGIC {
        *pos += 4;
        let cnt = snap_u32(raw, pos)? as usize;
        for _ in 0..cnt {
            let id = snap_i64(raw, pos)?;
            let rem = snap_i64(raw, pos)?;
            if let Some(rec) = leases.get_mut(&id) {
                rec.remaining_ttl = Some(rem.max(0));
            }
        }
    }
    Ok(())
}

pub(super) fn decode_leases(raw: &[u8], pos: &mut usize) -> Result<FxHashMap<i64, LeaseRecord>> {
    let lease_count = snap_u32(raw, pos)? as usize;
    let mut out = FxHashMap::default();
    for _ in 0..lease_count {
        let id = snap_i64(raw, pos)?;
        let granted_ttl = snap_i64(raw, pos)?;
        let kcount = snap_u32(raw, pos)? as usize;
        let mut keys = FxHashSet::default();
        for _ in 0..kcount {
            keys.insert(snap_bytes(raw, pos)?);
        }
        out.insert(
            id,
            LeaseRecord {
                id,
                granted_ttl,
                remaining_ttl: None,
                keys,
            },
        );
    }
    Ok(out)
}

pub(super) fn encode_alarms(alarms: &[AlarmMember], buf: &mut BytesMut) {
    buf.put_u32_le(alarms.len() as u32);
    for a in alarms {
        buf.put_u64_le(a.member_id);
        buf.put_u8(a.alarm as u8);
    }
}

pub(super) fn decode_alarms(raw: &[u8], pos: &mut usize) -> Result<BTreeSet<AlarmMember>> {
    let n = snap_u32(raw, pos)? as usize;
    let mut out = BTreeSet::new();
    for _ in 0..n {
        let member_id = snap_i64(raw, pos)? as u64;
        let alarm = AlarmType::from_u8(snap_u8(raw, pos)?);
        out.insert(AlarmMember { member_id, alarm });
    }
    Ok(out)
}

pub(super) fn encode_leases_alarms_revlog(
    leases: &[SnapLease],
    alarms: &[AlarmMember],
    rev_blocks: &[RevBlockMeta],
    rev_events: &[(i64, SmallVec<[RevEventRef; 1]>)],
    buf: &mut BytesMut,
) {
    encode_leases(leases, buf);
    encode_alarms(alarms, buf);
    buf.put_u32_le(rev_blocks.len() as u32);
    for rb in rev_blocks {
        buf.put_i64_le(rb.min_rev);
        buf.put_i64_le(rb.max_rev);
        buf.put_u32_le(rb.ptr.seg_id);
        buf.put_u32_le(rb.ptr.offset);
        buf.put_u32_le(rb.ptr.len);
    }
    let rev_raw = encode_rev_block(rev_events);
    buf.put_u32_le(rev_raw.len() as u32);
    buf.put_slice(&rev_raw);
}

#[allow(clippy::type_complexity)]
pub(super) fn decode_leases_alarms_revlog(
    raw: &[u8],
    pos: &mut usize,
) -> Result<(
    FxHashMap<i64, LeaseRecord>,
    BTreeSet<AlarmMember>,
    VecDeque<RevBlockMeta>,
    VecDeque<(i64, SmallVec<[RevEventRef; 1]>)>,
)> {
    let leases = decode_leases(raw, pos)?;
    let alarms = decode_alarms(raw, pos)?;
    let rb_cnt = snap_u32(raw, pos)? as usize;
    let mut rev_blocks = VecDeque::with_capacity(rb_cnt);
    for _ in 0..rb_cnt {
        rev_blocks.push_back(RevBlockMeta {
            min_rev: snap_i64(raw, pos)?,
            max_rev: snap_i64(raw, pos)?,
            ptr: ColdPtr {
                seg_id: snap_u32(raw, pos)?,
                offset: snap_u32(raw, pos)?,
                len: snap_u32(raw, pos)?,
            },
        });
    }
    let re_len = snap_u32(raw, pos)? as usize;
    if *pos + re_len > raw.len() {
        return Err(MvccError::InvalidSnapshot("eof reading rev_events".into()));
    }
    let rev_events = VecDeque::from(decode_rev_block(&raw[*pos..*pos + re_len])?);
    *pos += re_len;
    Ok((leases, alarms, rev_blocks, rev_events))
}

pub(super) fn snap_u8(raw: &[u8], pos: &mut usize) -> Result<u8> {
    if *pos >= raw.len() {
        return Err(MvccError::InvalidSnapshot("eof reading u8".into()));
    }
    let v = raw[*pos];
    *pos += 1;
    Ok(v)
}

pub(super) fn snap_u32(raw: &[u8], pos: &mut usize) -> Result<u32> {
    if *pos + 4 > raw.len() {
        return Err(MvccError::InvalidSnapshot("eof reading u32".into()));
    }
    let v = u32::from_le_bytes(raw[*pos..*pos + 4].try_into().unwrap_or([0; 4]));
    *pos += 4;
    Ok(v)
}

pub(super) fn snap_i64(raw: &[u8], pos: &mut usize) -> Result<i64> {
    if *pos + 8 > raw.len() {
        return Err(MvccError::InvalidSnapshot("eof reading i64".into()));
    }
    let v = i64::from_le_bytes(raw[*pos..*pos + 8].try_into().unwrap_or([0; 8]));
    *pos += 8;
    Ok(v)
}

pub(super) fn snap_bytes(raw: &[u8], pos: &mut usize) -> Result<Bytes> {
    let len = snap_u32(raw, pos)? as usize;
    if *pos + len > raw.len() {
        return Err(MvccError::InvalidSnapshot("eof reading bytes".into()));
    }
    let b = Bytes::copy_from_slice(&raw[*pos..*pos + len]);
    *pos += len;
    Ok(b)
}

// ---- Streaming Read / Write codec helpers (O(1) RAM) ----

pub(super) fn w_raw<W: Write>(w: &mut W, bytes: &[u8]) -> Result<()> {
    w.write_all(bytes)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))
}

pub(super) fn w_u8<W: Write>(w: &mut W, v: u8) -> Result<()> {
    w_raw(w, &[v])
}

pub(super) fn w_u32<W: Write>(w: &mut W, v: u32) -> Result<()> {
    w_raw(w, &v.to_le_bytes())
}

pub(super) fn w_i64<W: Write>(w: &mut W, v: i64) -> Result<()> {
    w_raw(w, &v.to_le_bytes())
}

pub(super) fn w_u64<W: Write>(w: &mut W, v: u64) -> Result<()> {
    w_raw(w, &v.to_le_bytes())
}

pub(super) fn w_bytes<W: Write>(w: &mut W, b: &[u8]) -> Result<()> {
    w_u32(w, b.len() as u32)?;
    w_raw(w, b)
}

pub(super) fn r_u8<R: Read>(r: &mut R) -> Result<u8> {
    let mut buf = [0u8; 1];
    r.read_exact(&mut buf)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
    Ok(buf[0])
}

pub(super) fn r_u32<R: Read>(r: &mut R) -> Result<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
    Ok(u32::from_le_bytes(buf))
}

pub(super) fn r_i64<R: Read>(r: &mut R) -> Result<i64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
    Ok(i64::from_le_bytes(buf))
}

pub(super) fn r_u64<R: Read>(r: &mut R) -> Result<u64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
    Ok(u64::from_le_bytes(buf))
}

pub(super) fn r_bytes<R: Read>(r: &mut R) -> Result<Bytes> {
    let len = r_u32(r)? as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
    Ok(Bytes::from(buf))
}

pub(super) fn r_leases<R: Read>(r: &mut R) -> Result<FxHashMap<i64, LeaseRecord>> {
    let lease_count = r_u32(r)? as usize;
    let mut out = FxHashMap::default();
    for _ in 0..lease_count {
        let id = r_i64(r)?;
        let granted_ttl = r_i64(r)?;
        let kcount = r_u32(r)? as usize;
        let mut keys = FxHashSet::default();
        for _ in 0..kcount {
            keys.insert(r_bytes(r)?);
        }
        out.insert(
            id,
            LeaseRecord {
                id,
                granted_ttl,
                remaining_ttl: None,
                keys,
            },
        );
    }
    Ok(out)
}

pub(super) fn r_local_key_history<R: Read>(r: &mut R) -> Result<(Bytes, KeyHistory, usize, usize)> {
    let key = r_bytes(r)?;
    let chunk_cnt = r_u32(r)? as usize;
    let mut cold_chunks = SmallVec::with_capacity(chunk_cnt);
    let mut log_b = 0usize;
    let mut ram_b = 0usize;
    for _ in 0..chunk_cnt {
        let min_rev = r_i64(r)?;
        let max_rev = r_i64(r)?;
        let logical_bytes = r_u64(r)? as usize;
        let seg_id = r_u32(r)?;
        let offset = r_u32(r)?;
        let len = r_u32(r)?;
        let ext_cnt = r_u32(r)? as usize;
        let mut external_val_ptrs = Vec::with_capacity(ext_cnt);
        for _ in 0..ext_cnt {
            external_val_ptrs.push(ColdPtr {
                seg_id: r_u32(r)?,
                offset: r_u32(r)?,
                len: r_u32(r)?,
            });
        }
        log_b += logical_bytes;
        ram_b += 48 + external_val_ptrs.len() * 12;
        cold_chunks.push(ColdChunkMeta {
            min_rev,
            max_rev,
            logical_bytes,
            ptr: ColdPtr {
                seg_id,
                offset,
                len,
            },
            external_val_ptrs,
        });
    }
    let hot_raw = r_bytes(r)?;
    let hot_vec = decode_history_chunk(&hot_raw)?;
    for e in &hot_vec {
        log_b += e.logical_bytes();
        ram_b += e.ram_bytes();
    }
    let hist = KeyHistory {
        cold_chunks,
        hot: SmallVec::from_vec(hot_vec),
    };
    Ok((key, hist, log_b, ram_b))
}
