use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use kvox_consensus::{
    decode_snapshot_envelope_v2, encode_snapshot_envelope_v2, ChunkInstallAction, ClusterConfig,
    ConfChange, CurpProposeOutcome, EntryType, HardState, KeySpan, LinearizableReadDecision,
    LogEntry, LogIndex, NodeId, OutboundMessage, PersistBatch, ProposeId, RaftConfig, RaftCore,
    RaftMessage, Role, SpecEntry, Term,
};
use kvox_mvcc::{
    AlarmAction, AlarmType, AuthCommand, AuthPermType, AuthPermission, CommandResult, CompareCmd,
    CompareOp, CompareTargetValue, DeleteRangeCmd, EventKind, KeyRange, MvccConfig, MvccError,
    MvccStore, PutCmd, RangeCmd, StateMachineCommand, TxnCmd, TxnOp,
};
use kvox_storage::{
    verify_snapshot_streaming_with_encryption, EncryptionConfig, EncryptionKeySpec,
    EncryptionProvider, MemColdLog, Snapshot, SnapshotStore, StorageError, SyncMode, Wal,
    WalConfig, WalCurpSpec, WalEntry, WalHardState, WalRecord,
};
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::linearizability::{check_linearizable, HistoryEvent, OpKind, OpResult};

const SIM_WAL_SEGMENT_BYTES: u64 = 2048;
const SIM_STREAM_CHUNK_BYTES: usize = 512;

fn encode_sim_wal_entry(e: LogEntry) -> WalEntry {
    let mut buf = BytesMut::with_capacity(e.data.len() + 17);
    let mut flags = 0u8;
    if e.propose_id.is_some() {
        flags |= 1;
    }
    if e.entry_type == EntryType::ConfChange {
        flags |= 2;
    }
    buf.extend_from_slice(&[flags]);
    if let Some(pid) = e.propose_id {
        buf.extend_from_slice(&pid.client_id.to_le_bytes());
        buf.extend_from_slice(&pid.seq_num.to_le_bytes());
    }
    buf.extend_from_slice(&e.data);
    WalEntry {
        index: e.index,
        term: e.term,
        data: buf.freeze(),
    }
}

fn decode_sim_wal_entry(e: WalEntry) -> LogEntry {
    if e.data.is_empty() {
        return LogEntry {
            index: e.index,
            term: e.term,
            entry_type: EntryType::Normal,
            propose_id: None,
            data: Bytes::new(),
        };
    }
    let flags = e.data[0];
    let has_pid = (flags & 1) != 0;
    let entry_type = if (flags & 2) != 0 {
        EntryType::ConfChange
    } else {
        EntryType::Normal
    };
    if has_pid && e.data.len() >= 17 {
        let client_id = u64::from_le_bytes(e.data[1..9].try_into().unwrap_or([0; 8]));
        let seq_num = u64::from_le_bytes(e.data[9..17].try_into().unwrap_or([0; 8]));
        let payload = e.data.slice(17..);
        LogEntry {
            index: e.index,
            term: e.term,
            entry_type,
            propose_id: Some(ProposeId { client_id, seq_num }),
            data: payload,
        }
    } else {
        let payload = e.data.slice(1..);
        LogEntry {
            index: e.index,
            term: e.term,
            entry_type,
            propose_id: None,
            data: payload,
        }
    }
}

struct RealWalBacking {
    _dir: tempfile::TempDir,
    wal_dir: PathBuf,
    snap_dir: PathBuf,
    wal: Option<Wal>,
    snap_store: Option<SnapshotStore>,
    encryption: Option<Arc<EncryptionProvider>>,
    last_persisted_term: Term,
    last_persisted_voted_for: Option<NodeId>,
    segments_purged: usize,
    torn_tails_injected: usize,
}

impl std::fmt::Debug for RealWalBacking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealWalBacking")
            .field("wal_dir", &self.wal_dir)
            .field("last_persisted_term", &self.last_persisted_term)
            .field("segments_purged", &self.segments_purged)
            .finish()
    }
}

impl RealWalBacking {
    fn new(encryption: Option<Arc<EncryptionProvider>>) -> Result<Self, String> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir failed: {e}"))?;
        let wal_dir = dir.path().join("wal");
        let snap_dir = dir.path().join("snap");
        let mut wcfg = WalConfig::new(wal_dir.clone(), SyncMode::None);
        wcfg.segment_size = SIM_WAL_SEGMENT_BYTES;
        wcfg.encryption = encryption.clone();
        let (wal, _rec) = Wal::open(wcfg).map_err(|e| format!("Wal::open init failed: {e}"))?;
        let snap_store = if encryption.is_some() {
            Some(
                SnapshotStore::open_with_encryption(
                    snap_dir.clone(),
                    SyncMode::None,
                    encryption.clone(),
                )
                .map_err(|e| format!("SnapshotStore::open init failed: {e}"))?,
            )
        } else {
            None
        };
        Ok(Self {
            _dir: dir,
            wal_dir,
            snap_dir,
            wal: Some(wal),
            snap_store,
            encryption,
            last_persisted_term: 0,
            last_persisted_voted_for: None,
            segments_purged: 0,
            torn_tails_injected: 0,
        })
    }

    fn rotate_wal(&mut self) -> Result<(), String> {
        if let Some(ref mut wal) = self.wal {
            wal.rotate_segment_now()
                .map_err(|e| format!("real WAL rotate_segment_now failed: {e}"))?;
        }
        Ok(())
    }

    fn save_encrypted_snapshot(&self, snap: &Snapshot) -> Result<(), String> {
        if let Some(ref ss) = self.snap_store {
            ss.save(snap)
                .map_err(|e| format!("encrypted SnapshotStore::save failed: {e}"))?;
        }
        Ok(())
    }

    fn scan_disk_zero_plaintext(&self, secret: &[u8]) -> Result<(), String> {
        for dir in [&self.wal_dir, &self.snap_dir] {
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() {
                    let raw = fs::read(&p)
                        .map_err(|e| format!("failed to scan '{}': {e}", p.display()))?;
                    if raw.windows(secret.len()).any(|w| w == secret) {
                        return Err(format!(
                            "SECURITY VIOLATION: plaintext secret leaked into '{}'",
                            p.display()
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Adversarially verifies on temporary copies that:
    /// 1) 1-bit ciphertext flip + recomputed CRC32C in `.snap` AND `.wal` fails closed (`Encryption`),
    /// 2) opening encrypted `.snap`/`.wal` WITHOUT `--encryption-config` fails closed (`Encryption`).
    fn verify_adversarial_tamper_rejected(&self) -> Result<usize, String> {
        let mut checks = 0usize;
        let tmp = tempfile::tempdir().map_err(|e| format!("tamper tempdir: {e}"))?;

        // 1. Snapshot V4 tamper + missing-key rejection
        if let Some(ref ss) = self.snap_store {
            if let Some((base, _)) = ss
                .open_latest_chain_streaming()
                .map_err(|e| format!("open_latest_chain_streaming before tamper failed: {e}"))?
            {
                // Missing key must fail closed
                if !matches!(
                    verify_snapshot_streaming_with_encryption(&base.path, None),
                    Err(StorageError::Encryption(_))
                ) {
                    return Err("opening encrypted V4 snapshot without key must fail closed".into());
                }
                checks += 1;

                // 1-bit flip in ciphertext + recomputed outer CRC32C must fail AEAD
                let mut raw = fs::read(&base.path).map_err(|e| format!("read snap: {e}"))?;
                if raw.len() > 28 {
                    let tamper_pos = raw.len() - 25;
                    raw[tamper_pos] ^= 0x04;
                    let crc_pos = raw.len() - 4;
                    let mut h = crc32fast::Hasher::new();
                    h.update(&raw[..crc_pos]);
                    raw[crc_pos..].copy_from_slice(&h.finalize().to_le_bytes());
                    let bad_snap = tmp.path().join("tampered.bin");
                    fs::write(&bad_snap, &raw).map_err(|e| format!("write tampered snap: {e}"))?;
                    if !matches!(
                        verify_snapshot_streaming_with_encryption(
                            &bad_snap,
                            self.encryption.clone()
                        ),
                        Err(StorageError::Encryption(_))
                    ) {
                        return Err(
                            "1-bit ciphertext tamper in V4 snapshot must fail closed with AEAD error"
                                .into(),
                        );
                    }
                    checks += 1;
                }
            }
        }

        // 2. WAL tamper + missing-key rejection
        if let Ok(mut ids) = kvox_storage::wal::list_segment_ids(&self.wal_dir) {
            ids.sort_unstable();
            if let Some(&seg_id) = ids.last() {
                let src = kvox_storage::wal::segment_path(&self.wal_dir, seg_id);
                let mut raw = fs::read(&src).map_err(|e| format!("read wal: {e}"))?;
                if raw.len() >= 12 && &raw[0..2] == b"RW" {
                    let wal_no_key_dir = tmp.path().join("wal-nokey");
                    fs::create_dir_all(&wal_no_key_dir).map_err(|e| e.to_string())?;
                    fs::write(
                        kvox_storage::wal::segment_path(&wal_no_key_dir, seg_id),
                        &raw,
                    )
                    .map_err(|e| e.to_string())?;
                    let mut plain_cfg = WalConfig::new(wal_no_key_dir, SyncMode::None);
                    plain_cfg.segment_size = SIM_WAL_SEGMENT_BYTES;
                    if !matches!(Wal::open(plain_cfg), Err(StorageError::Encryption(_))) {
                        return Err("opening encrypted WAL without key must fail closed".into());
                    }
                    checks += 1;

                    let plen = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
                    if 12 + plen <= raw.len() && plen >= 16 {
                        raw[12 + plen - 1] ^= 0x01;
                        let mut h = crc32fast::Hasher::new();
                        h.update(&raw[2..8]);
                        h.update(&raw[12..12 + plen]);
                        raw[8..12].copy_from_slice(&h.finalize().to_le_bytes());
                        let wal_bad_dir = tmp.path().join("wal-tampered");
                        fs::create_dir_all(&wal_bad_dir).map_err(|e| e.to_string())?;
                        fs::write(kvox_storage::wal::segment_path(&wal_bad_dir, seg_id), &raw)
                            .map_err(|e| e.to_string())?;
                        let mut enc_cfg = WalConfig::new(wal_bad_dir, SyncMode::None);
                        enc_cfg.segment_size = SIM_WAL_SEGMENT_BYTES;
                        enc_cfg.encryption = self.encryption.clone();
                        if !matches!(Wal::open(enc_cfg), Err(StorageError::Encryption(_))) {
                            return Err(
                                "1-bit ciphertext tamper in WAL with recomputed CRC must fail AEAD"
                                    .into(),
                            );
                        }
                        checks += 1;
                    }
                }
            }
        }
        Ok(checks)
    }

    fn append_batch(&mut self, batch: &PersistBatch) -> Result<(), String> {
        let Some(ref mut wal) = self.wal else {
            return Ok(());
        };
        let mut records = Vec::new();
        if let Some(hs) = batch.hard_state {
            if hs.term < self.last_persisted_term {
                return Err(format!(
                    "REAL WAL HardState term regressed: {} -> {}",
                    self.last_persisted_term, hs.term
                ));
            }
            self.last_persisted_term = hs.term;
            self.last_persisted_voted_for = hs.voted_for;
            records.push(WalRecord::HardState(WalHardState {
                term: hs.term,
                voted_for: hs.voted_for,
            }));
        }
        if let Some(keep) = batch.truncate_to {
            records.push(WalRecord::Truncate { keep_through: keep });
        }
        if !batch.entries.is_empty() {
            let wal_entries = batch
                .entries
                .iter()
                .cloned()
                .map(encode_sim_wal_entry)
                .collect();
            records.push(WalRecord::EntryBatch(wal_entries));
        }
        for spec in &batch.curp_inserts {
            records.push(WalRecord::CurpSpecInsert(WalCurpSpec {
                client_id: spec.id.client_id,
                seq_num: spec.id.seq_num,
                term: spec.term,
                data: spec.data.clone(),
            }));
        }
        for pid in &batch.curp_removes {
            records.push(WalRecord::CurpSpecRemove {
                client_id: pid.client_id,
                seq_num: pid.seq_num,
            });
        }
        if let Some((commit_index, ref data)) = batch.cluster_config {
            records.push(WalRecord::ClusterConfig {
                commit_index,
                data: data.clone(),
            });
        }
        if !records.is_empty() {
            wal.append_batch(&records)
                .map_err(|e| format!("real WAL append_batch failed: {e}"))?;
        }
        Ok(())
    }

    fn purge_before(&mut self, snap_idx: LogIndex) -> Result<(), String> {
        if let Some(ref mut wal) = self.wal {
            let purged = wal
                .purge_before_sync(snap_idx)
                .map_err(|e| format!("real WAL purge_before({snap_idx}) failed: {e}"))?;
            self.segments_purged += purged;
        }
        Ok(())
    }

    fn simulate_power_loss(&mut self, inject_torn_tail: bool) {
        self.wal = None;
        if inject_torn_tail {
            // Append 1..=3 torn bytes to the active (latest) WAL segment to simulate sudden
            // power loss mid-frame write; `Wal::open` MUST truncate cleanly without error.
            if let Ok(entries) = fs::read_dir(&self.wal_dir) {
                let mut segs: Vec<PathBuf> = entries
                    .filter_map(Result::ok)
                    .map(|e| e.path())
                    .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("wal"))
                    .collect();
                segs.sort();
                if let Some(active) = segs.last() {
                    if let Ok(mut f) = OpenOptions::new().append(true).open(active) {
                        let _ = f.write_all(&[0xDE, 0xAD]);
                        self.torn_tails_injected += 1;
                    }
                }
            }
        }
    }

    #[allow(clippy::type_complexity)]
    fn reopen_and_recover(
        &mut self,
        node_id: NodeId,
    ) -> Result<
        (
            Option<HardState>,
            Option<(LogIndex, ClusterConfig)>,
            Vec<LogEntry>,
            Vec<SpecEntry>,
        ),
        String,
    > {
        let mut wcfg = WalConfig::new(self.wal_dir.clone(), SyncMode::None);
        wcfg.segment_size = SIM_WAL_SEGMENT_BYTES;
        wcfg.encryption = self.encryption.clone();
        let (wal, rec) = Wal::open(wcfg)
            .map_err(|e| format!("node {node_id}: real Wal::open after crash failed: {e}"))?;
        self.wal = Some(wal);
        if let Some(ref ss) = self.snap_store {
            let _ = ss.open_latest_chain_streaming().map_err(|e| {
                format!("node {node_id}: encrypted SnapshotStore recovery failed after crash: {e}")
            })?;
        }

        let hs = rec.hard_state.map(|h| HardState {
            term: h.term,
            voted_for: h.voted_for,
        });
        let recovered_term = hs.map_or(0, |h| h.term);
        if recovered_term < self.last_persisted_term {
            return Err(format!(
                "node {node_id}: REAL WAL LOST HardState across rotation/purge/restart! \
                 expected term >= {}, got {recovered_term} (voted_for={:?}, prev={:?})",
                self.last_persisted_term,
                hs.and_then(|h| h.voted_for),
                self.last_persisted_voted_for
            ));
        }
        if recovered_term == self.last_persisted_term
            && self.last_persisted_voted_for.is_some()
            && hs.and_then(|h| h.voted_for) != self.last_persisted_voted_for
        {
            return Err(format!(
                "node {node_id}: REAL WAL LOST voted_for in term {recovered_term}! \
                 expected {:?}, got {:?}",
                self.last_persisted_voted_for,
                hs.and_then(|h| h.voted_for)
            ));
        }

        let cc = match rec.cluster_config {
            Some((ci, raw)) => ClusterConfig::decode(&raw).ok().map(|c| (ci, c)),
            None => None,
        };
        let entries: Vec<LogEntry> = rec.entries.into_iter().map(decode_sim_wal_entry).collect();
        let specs: Vec<SpecEntry> = rec
            .curp_specs
            .into_iter()
            .map(|s| SpecEntry {
                id: ProposeId {
                    client_id: s.client_id,
                    seq_num: s.seq_num,
                },
                term: s.term,
                data: s.data,
                spans: SmallVec::new(),
            })
            .collect();
        Ok((hs, cc, entries, specs))
    }
}

/// Simulated durable disk for one node (survives node crash & restart).
#[derive(Debug, Default)]
struct SimDisk {
    hard_state: Option<HardState>,
    cluster_config: Option<(LogIndex, ClusterConfig)>,
    entries: BTreeMap<LogIndex, LogEntry>,
    /// Local base snapshot (Full `MVC2` or portable `MVCP` from InstallSnapshot).
    local_base_snapshot: Option<(LogIndex, Term, Bytes)>,
    /// Incremental local delta snapshots (`MVD2`) chained on top of `local_base_snapshot`.
    local_deltas: Vec<(LogIndex, Term, Bytes)>,
    /// Portable snapshot envelope for RaftCore initialization / InstallSnapshotReq.
    portable_snapshot: Option<(LogIndex, Term, Bytes)>,
    curp_specs: FxHashMap<ProposeId, SpecEntry>,
    /// Optional real on-disk `kvox_storage::Wal` exercising real segment rotation, purge & recovery.
    real_wal: Option<RealWalBacking>,
}

impl SimDisk {
    fn apply_batch(&mut self, batch: PersistBatch) -> Result<(), String> {
        if let Some(ref mut rw) = self.real_wal {
            rw.append_batch(&batch)?;
        }
        if let Some(hs) = batch.hard_state {
            self.hard_state = Some(hs);
        }
        if let Some((ci, raw)) = batch.cluster_config {
            if let Ok(cc) = ClusterConfig::decode(&raw) {
                if self
                    .cluster_config
                    .as_ref()
                    .is_none_or(|(old_ci, _)| ci >= *old_ci)
                {
                    self.cluster_config = Some((ci, cc));
                }
            }
        }
        if let Some(keep) = batch.truncate_to {
            self.entries.split_off(&(keep + 1));
        }
        for e in batch.entries {
            self.entries.insert(e.index, e);
        }
        for s in batch.curp_inserts {
            self.curp_specs.insert(s.id, s);
        }
        for pid in batch.curp_removes {
            self.curp_specs.remove(&pid);
        }
        if let Some((idx, term, data)) = batch.snapshot {
            self.entries = self.entries.split_off(&(idx + 1));
            self.local_base_snapshot = Some((idx, term, data.clone()));
            self.local_deltas.clear();
            self.portable_snapshot = Some((idx, term, data));
            if let Some(ref mut rw) = self.real_wal {
                rw.purge_before(idx)?;
            }
        }
        Ok(())
    }
}

struct OutboundStreamSnap {
    snapshot_id: u64,
    term: Term,
    last_included_index: LogIndex,
    last_included_term: Term,
    payload: Bytes,
    last_activity_ms: u64,
}

struct IncomingStreamSnap {
    snapshot_id: u64,
    leader_id: NodeId,
    term: Term,
    last_included_index: LogIndex,
    last_included_term: Term,
    buf: Vec<u8>,
}

struct SimWatchCursor {
    key: Bytes,
    range_end: Bytes,
    next_rev: i64,
}

struct PendingClientOp {
    op_id: u64,
    call_time: u64,
    kind: OpKind,
}

struct PendingCurpClient {
    op_id: u64,
    call_time: u64,
    kind: OpKind,
    is_put_fast_eligible: bool,
    leader_fast_ok: bool,
    leader_term: Option<Term>,
    witness_terms: FxHashMap<NodeId, Term>,
    saw_conflict: bool,
    fast_quorum_reached: bool,
    raft_committed: bool,
    completed: bool,
}

#[derive(Debug)]
struct InFlightCurpProposal {
    deliver_at: u64,
    seq: u64,
    to: NodeId,
    pid: ProposeId,
    encoded_cmd: Bytes,
    spans: SmallVec<[KeySpan; 2]>,
}

impl PartialEq for InFlightCurpProposal {
    fn eq(&self, other: &Self) -> bool {
        self.deliver_at == other.deliver_at && self.seq == other.seq
    }
}
impl Eq for InFlightCurpProposal {}
impl PartialOrd for InFlightCurpProposal {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for InFlightCurpProposal {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.deliver_at, self.seq).cmp(&(other.deliver_at, other.seq))
    }
}

fn sim_mvcc_config(tight_memory_budget_bytes: usize) -> MvccConfig {
    if tight_memory_budget_bytes > 0 {
        MvccConfig {
            large_value_threshold: 48,
            hot_history_spill_len: 2,
            hot_rev_events_limit: 4,
            rev_event_block_size: 4,
            memory_budget_bytes: tight_memory_budget_bytes,
            point_cache_max_bytes: 1024,
            paged_block_target_bytes: 256,
            paged_block_cache_bytes: 2048,
            ..MvccConfig::default()
        }
    } else {
        MvccConfig {
            large_value_threshold: 48,
            hot_history_spill_len: 3,
            hot_rev_events_limit: 4,
            rev_event_block_size: 4,
            ..MvccConfig::default()
        }
    }
}

struct SimNode {
    id: NodeId,
    cfg: RaftConfig,
    mvcc_cfg: MvccConfig,
    use_streaming_snapshots: bool,
    core: RaftCore,
    cold: Arc<MemColdLog>,
    mvcc: MvccStore,
    disk: SimDisk,
    applied_index: LogIndex,
    crashed: bool,
    restart_at_ms: u64,
    /// While `now_ms < enospc_until_ms`, disk persists fail with simulated `ENOSPC`.
    enospc_until_ms: u64,
    /// Per-node clock rate in parts-per-million relative to 1_000_000 (e.g. ±25_000 = ±2.5%).
    clock_rate_ppm: u64,
    /// Additive clock jump offset in ms (supports sudden forward pauses & backward jumps).
    clock_offset_ms: i64,
    /// Pending WAL persistence batches queued on simulated slow disk.
    disk_queue: VecDeque<(u64, PersistBatch)>,
    /// Pending client writes indexed by assigned Raft log index.
    pending_writes: FxHashMap<LogIndex, PendingClientOp>,
    /// Pending linearizable reads waiting on ReadIndex confirmation.
    pending_read_index: FxHashMap<u64, PendingClientOp>,
    /// Pending linearizable reads waiting on `applied_index >= read_index`.
    pending_read_apply: Vec<(LogIndex, PendingClientOp)>,
    /// Active outbound chunked streaming snapshot transfers (leader -> lagging followers).
    outbound_stream_snaps: FxHashMap<NodeId, OutboundStreamSnap>,
    /// Active incoming chunked streaming snapshot buffer on follower.
    incoming_stream_snap: Option<IncomingStreamSnap>,
    /// Simulated Watch subscribers verifying monotonic delivery & `Compacted` errors.
    watch_cursors: Vec<SimWatchCursor>,
    deltas_since_full: usize,
    /// Optional AES-256-GCM Encryption-at-Rest provider for encrypted WAL, ColdLog, and Snapshots.
    encryption: Option<Arc<EncryptionProvider>>,
    /// Tracks key-rotation phase on this node: 0 = key-1, 1 = [key-2, key-1], 2 = [key-2] only.
    encryption_stage: u8,
}

impl SimNode {
    fn new(
        cfg: RaftConfig,
        clock_rate_ppm: u64,
        mvcc_cfg: MvccConfig,
        use_real_wal: bool,
        use_streaming_snapshots: bool,
        encryption: Option<Arc<EncryptionProvider>>,
    ) -> Result<Self, String> {
        Self::new_at(
            cfg,
            clock_rate_ppm,
            0,
            mvcc_cfg,
            use_real_wal,
            use_streaming_snapshots,
            encryption,
        )
    }

    fn new_at(
        cfg: RaftConfig,
        clock_rate_ppm: u64,
        start_global_ms: u64,
        mvcc_cfg: MvccConfig,
        use_real_wal: bool,
        use_streaming_snapshots: bool,
        encryption: Option<Arc<EncryptionProvider>>,
    ) -> Result<Self, String> {
        let local_ms = (start_global_ms.saturating_mul(clock_rate_ppm)) / 1_000_000;
        let core = RaftCore::new(cfg.clone(), local_ms, None, None, Vec::new(), Vec::new());
        let cold = Arc::new(MemColdLog::with_encryption(2048, encryption.clone()));
        let mvcc = MvccStore::with_cold_backend(Arc::clone(&cold) as _, mvcc_cfg.clone());
        let mut disk = SimDisk::default();
        if use_real_wal || encryption.is_some() {
            disk.real_wal = Some(RealWalBacking::new(encryption.clone())?);
        }
        let watch_cursors = vec![
            SimWatchCursor {
                key: Bytes::from_static(&[0]),
                range_end: Bytes::from_static(&[0]),
                next_rev: 2,
            },
            SimWatchCursor {
                key: Bytes::from_static(b"k"),
                range_end: Bytes::from_static(b"l"),
                next_rev: 2,
            },
        ];
        Ok(Self {
            id: cfg.node_id,
            cfg,
            mvcc_cfg,
            use_streaming_snapshots,
            core,
            cold,
            mvcc,
            disk,
            applied_index: 0,
            crashed: false,
            restart_at_ms: 0,
            enospc_until_ms: 0,
            clock_rate_ppm,
            clock_offset_ms: 0,
            disk_queue: VecDeque::new(),
            pending_writes: FxHashMap::default(),
            pending_read_index: FxHashMap::default(),
            pending_read_apply: Vec::new(),
            outbound_stream_snaps: FxHashMap::default(),
            incoming_stream_snap: None,
            watch_cursors,
            deltas_since_full: 0,
            encryption,
            encryption_stage: 0,
        })
    }

    #[inline]
    fn local_now_ms(&self, global_ms: u64) -> u64 {
        let scaled = (global_ms.saturating_mul(self.clock_rate_ppm)) / 1_000_000;
        if self.clock_offset_ms >= 0 {
            scaled.saturating_add(self.clock_offset_ms as u64)
        } else {
            scaled.saturating_sub(self.clock_offset_ms.unsigned_abs())
        }
    }

    fn crash(
        &mut self,
        restart_at_ms: u64,
        history: &mut Vec<HistoryEvent>,
        inject_torn_wal_tail: bool,
    ) {
        self.crashed = true;
        self.restart_at_ms = restart_at_ms;
        // All volatile un-fsynced WAL batches AND un-synced cold-tier writes are LOST on crash!
        self.disk_queue.clear();
        self.cold.simulate_crash_discard_unsynced();
        self.outbound_stream_snaps.clear();
        self.incoming_stream_snap = None;
        if let Some(ref mut rw) = self.disk.real_wal {
            rw.simulate_power_loss(inject_torn_wal_tail);
        }
        for (_, op) in self.pending_writes.drain() {
            history.push(HistoryEvent {
                op_id: op.op_id,
                call_time: op.call_time,
                return_time: u64::MAX,
                kind: op.kind,
                result: OpResult::Indeterminate,
            });
        }
        self.pending_read_index.clear();
        self.pending_read_apply.clear();
    }

    fn restart(&mut self, global_ms: u64) -> Result<(), String> {
        self.crashed = false;
        self.outbound_stream_snaps.clear();
        self.incoming_stream_snap = None;
        self.mvcc =
            MvccStore::with_cold_backend(Arc::clone(&self.cold) as _, self.mvcc_cfg.clone());

        let mut latest_snap_for_raft = self.disk.portable_snapshot.clone();
        if let Some((base_idx, base_term, ref base_env)) = self.disk.local_base_snapshot {
            let (_pids, _base_cc, base_app) = decode_snapshot_envelope_v2(base_env);
            self.mvcc
                .restore_snapshot(&base_app)
                .map_err(|e| format!("node {} restore base snap failed: {e}", self.id))?;
            let mut cur_idx = base_idx;
            let mut cur_term = base_term;
            let mut cur_env = base_env.clone();
            for (d_idx, d_term, ref d_env) in &self.disk.local_deltas {
                let (_dpids, _dcc, d_app) = decode_snapshot_envelope_v2(d_env);
                self.mvcc
                    .apply_local_delta(&d_app)
                    .map_err(|e| format!("node {} apply delta snap failed: {e}", self.id))?;
                cur_idx = *d_idx;
                cur_term = *d_term;
                cur_env = d_env.clone();
            }
            self.applied_index = cur_idx;
            self.deltas_since_full = self.disk.local_deltas.len();
            // RaftCore needs a portable snapshot if it later sends InstallSnapshotReq,
            // so keep `portable_snapshot` index aligned with the latest restored index!
            let (curp_ids, cur_cc, _) = decode_snapshot_envelope_v2(&cur_env);
            let portable = encode_snapshot_envelope_v2(
                &curp_ids,
                cur_cc.as_ref(),
                &self.mvcc.snapshot_bytes(),
            );
            latest_snap_for_raft = Some((cur_idx, cur_term, portable));
        } else {
            self.applied_index = 0;
            self.deltas_since_full = 0;
        }

        let snap_idx = self.applied_index;
        let (hard_state, cluster_config, entries, curp_specs) =
            if let Some(ref mut rw) = self.disk.real_wal {
                // Recover AUTHORITATIVELY from real on-disk WAL segments (proving segment
                // rotation, purge_before, and torn-tail truncation preserve all Raft/CURP state!).
                let (hs, cc, wal_entries, specs) = rw.reopen_and_recover(self.id)?;
                let filtered: Vec<LogEntry> = wal_entries
                    .into_iter()
                    .filter(|e| e.index > snap_idx)
                    .collect();
                (hs, cc, filtered, specs)
            } else {
                let entries: Vec<LogEntry> = self
                    .disk
                    .entries
                    .values()
                    .filter(|e| e.index > snap_idx)
                    .cloned()
                    .collect();
                let curp_specs: Vec<SpecEntry> = self.disk.curp_specs.values().cloned().collect();
                (
                    self.disk.hard_state,
                    self.disk.cluster_config.clone(),
                    entries,
                    curp_specs,
                )
            };

        let local_ms = self.local_now_ms(global_ms);
        self.core = RaftCore::new_with_cluster(
            self.cfg.clone(),
            local_ms,
            hard_state,
            latest_snap_for_raft,
            entries,
            curp_specs,
            cluster_config,
        );
        if self.use_streaming_snapshots {
            self.core.clear_cached_snapshot();
        }
        // Reset watch cursors cleanly to current MVCC revision after node crash/restart.
        let reset_rev = self.mvcc.current_revision().max(1) + 1;
        for wc in &mut self.watch_cursors {
            wc.next_rev = reset_rev;
        }
        Ok(())
    }
}

#[derive(Debug)]
struct InFlightNetMsg {
    deliver_at: u64,
    seq: u64,
    to: NodeId,
    msg: RaftMessage,
}

impl PartialEq for InFlightNetMsg {
    fn eq(&self, other: &Self) -> bool {
        self.deliver_at == other.deliver_at && self.seq == other.seq
    }
}
impl Eq for InFlightNetMsg {}
impl PartialOrd for InFlightNetMsg {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for InFlightNetMsg {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.deliver_at, self.seq).cmp(&(other.deliver_at, other.seq))
    }
}

#[derive(Debug, Clone)]
pub struct SimConfig {
    pub seed: u64,
    pub num_nodes: usize,
    pub duration_ms: u64,
    pub enable_partitions: bool,
    pub enable_crashes: bool,
    pub enable_clock_drift: bool,
    pub lease_read_enabled: bool,
    pub enable_curp_ops: bool,
    /// Deliver multi-`client_id` CURP `Put`/`Delete`/`Txn` proposals asynchronously with per-node
    /// network delays, drops, partitions, and out-of-order arrivals.
    pub enable_async_multi_client_curp: bool,
    pub enable_snapshots: bool,
    /// Use async chunked streaming `InstallSnapshotChunkReq`/`InstallSnapshotChunkResp` instead
    /// of inline `InstallSnapshotReq`.
    pub enable_streaming_snapshots: bool,
    /// Back every node with a real on-disk `kvox_storage::Wal` (2 KiB segments, rotation,
    /// `purge_before`, power-loss torn tails, and real `Wal::open` crash recovery).
    pub use_real_wal: bool,
    pub enable_compaction_and_defrag: bool,
    pub enable_quota_alarm_checks: bool,
    pub quota_backend_bytes: i64,
    pub enable_membership_changes: bool,
    pub enable_move_leader: bool,
    pub enable_enospc: bool,
    pub enable_clock_jumps: bool,
    /// Inject clock jumps on Followers as well as Leaders even when `lease_read_enabled = true`.
    pub enable_follower_clock_jumps: bool,
    pub extreme_clock_drift: bool,
    /// Exercise Lease (`Grant`/`Checkpoint`/`Revoke`), Auth/RBAC replication, and Watch
    /// `events_batch` monotonicity + `Compacted` invariants.
    pub enable_watch_lease_auth: bool,
    /// Exercise Raft §6.4 local Follower `ReadIndex` reads under partitions, crashes, lagging
    /// followers, clock jumps, and snapshots — verifying 0 Wing & Gong linearizability violations!
    pub enable_follower_read_index: bool,
    pub drop_rate_pct: u32,
    pub max_net_delay_ms: u64,
    pub max_disk_delay_ms: u64,
    /// When `> 0`, write large values of this size to test `RaftLog` byte-threshold snapshots.
    pub large_value_bytes: usize,
    /// When `> 0`, trigger snapshots as soon as `core.log_total_bytes() >= threshold`.
    pub snapshot_log_bytes_threshold: u64,
    /// When `> 0`, configure tight `MvccConfig::memory_budget_bytes` to stress `PagedIndex` spilling.
    pub tight_memory_budget_bytes: usize,
    /// Enable pure-Rust AES-256-GCM Encryption-at-Rest across real WAL, ColdLog, and V4 Snapshots,
    /// exercising live key rotation (`key-1` -> `[key-2, key-1]` -> `[key-2]`), zero-plaintext disk
    /// scans, and 1-bit ciphertext tamper fail-closed rejection under crash recovery!
    pub enable_encryption_at_rest: bool,
}

impl SimConfig {
    pub fn default_for_seed(seed: u64) -> Self {
        Self {
            seed,
            num_nodes: 3,
            duration_ms: 14_000,
            enable_partitions: true,
            enable_crashes: true,
            enable_clock_drift: true,
            lease_read_enabled: true,
            enable_curp_ops: true,
            enable_async_multi_client_curp: false,
            enable_snapshots: true,
            enable_streaming_snapshots: false,
            use_real_wal: false,
            enable_compaction_and_defrag: true,
            enable_quota_alarm_checks: false,
            quota_backend_bytes: 0,
            enable_membership_changes: false,
            enable_move_leader: false,
            enable_enospc: false,
            enable_clock_jumps: false,
            enable_follower_clock_jumps: false,
            extreme_clock_drift: false,
            enable_watch_lease_auth: false,
            enable_follower_read_index: false,
            drop_rate_pct: 4,
            max_net_delay_ms: 25,
            max_disk_delay_ms: 25,
            large_value_bytes: 0,
            snapshot_log_bytes_threshold: 0,
            tight_memory_budget_bytes: 0,
            enable_encryption_at_rest: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SimReport {
    pub seed: u64,
    pub total_ops: usize,
    pub completed_ops: usize,
    pub curp_fast_commits: usize,
    pub curp_delete_ops: usize,
    pub curp_txn_ops: usize,
    pub lease_reads: usize,
    pub read_index_reads: usize,
    pub follower_read_index_reads: usize,
    pub elections_observed: u64,
    pub partitions_injected: usize,
    pub crashes_injected: usize,
    pub snapshots_full: usize,
    pub snapshots_delta: usize,
    pub streaming_snapshots_completed: usize,
    pub real_wal_segments_purged: usize,
    pub real_wal_torn_tails: usize,
    pub byte_threshold_snaps: usize,
    pub paged_blocks_peak: usize,
    pub lease_degradations: u64,
    pub compactions_applied: usize,
    pub defrags_applied: usize,
    pub nospace_rejections: usize,
    pub conf_changes_proposed: usize,
    pub learners_promoted: usize,
    pub move_leaders_triggered: usize,
    pub mid_conf_crashes: usize,
    pub enospc_injected: usize,
    pub clock_jumps_injected: usize,
    pub follower_clock_jumps: usize,
    pub watch_events_verified: usize,
    pub watch_compacted_caught: usize,
    pub leases_exercised: usize,
    pub auth_ops_exercised: usize,
    pub historical_revs_verified: usize,
    pub encryption_rotations: usize,
    pub ciphertext_bitflips_rejected: usize,
    pub final_commit_index: LogIndex,
    pub final_kv_hash: u32,
}

/// Runs a complete deterministic fault-injection simulation for `cfg.seed`, verifying:
/// 1. Raft Election Safety (≤ 1 Leader per Term)
/// 2. Raft Log Matching (identical entries at matching `(index, term)`)
/// 3. State Machine Convergence across ALL nodes (latest AND every uncompacted historical rev!)
/// 4. Cold/Hot Tier Consistency (64-shard hot point index == BTreeMap + ColdLog on every node,
///    even after crashes discard unsynced cold writes and recover via Full+Delta snapshot + WAL!)
/// 5. Strict MVCC Revision Monotonicity & Historical Read Consistency
/// 6. CURP Fast-Path Durability across Leader Crashes & Partitions
/// 7. `NOSPACE` Quota Alarm enforcement & Compact + Defragment recovery (when enabled)
/// 8. Strict Linearizability (0 Wing & Gong / Porcupine violations)
pub fn run_simulation(cfg: SimConfig) -> Result<SimReport, String> {
    let mut rng = SmallRng::seed_from_u64(cfg.seed);
    let peers: Vec<NodeId> = (1..=(cfg.num_nodes as u64)).collect();

    let dst_key1 = EncryptionKeySpec {
        name: "dst-key-v1".into(),
        secret: [0xA1u8; 32],
    };
    let dst_key2 = EncryptionKeySpec {
        name: "dst-key-v2".into(),
        secret: [0xB2u8; 32],
    };
    let mvcc_cfg = sim_mvcc_config(cfg.tight_memory_budget_bytes);
    let mut nodes: Vec<SimNode> = Vec::with_capacity(peers.len());
    for &id in &peers {
        let mut rcfg = RaftConfig::new(id, peers.clone());
        rcfg.rng_seed = cfg.seed.wrapping_mul(31).wrapping_add(id * 997);
        rcfg.election_timeout_min_ms = 250;
        rcfg.election_timeout_max_ms = 500;
        rcfg.heartbeat_interval_ms = 40;
        rcfg.max_clock_drift_pct = 5;
        rcfg.lease_safety_margin_ms = 35;
        rcfg.lease_read_enabled = cfg.lease_read_enabled;
        let rate = if cfg.extreme_clock_drift {
            rng.gen_range(500_000..=2_000_000)
        } else if cfg.enable_clock_drift {
            rng.gen_range(975_000..=1_025_000)
        } else {
            1_000_000
        };
        let node_enc = if cfg.enable_encryption_at_rest {
            let ecfg = EncryptionConfig::from_aesgcm_keys(vec![dst_key1.clone()], false)
                .map_err(|e| format!("DST encryption init failed: {e}"))?;
            Some(
                EncryptionProvider::from_config_deterministic(&ecfg, cfg.seed ^ (id * 0x9E37_79B9))
                    .map_err(|e| format!("DST encryption provider failed: {e}"))?,
            )
        } else {
            None
        };
        nodes.push(SimNode::new(
            rcfg,
            rate,
            mvcc_cfg.clone(),
            cfg.use_real_wal,
            cfg.enable_streaming_snapshots,
            node_enc,
        )?);
    }

    let mut blocked: FxHashMap<(NodeId, NodeId), bool> = FxHashMap::default();
    let mut net_queue: BinaryHeap<Reverse<InFlightNetMsg>> = BinaryHeap::new();
    let mut curp_net_queue: BinaryHeap<Reverse<InFlightCurpProposal>> = BinaryHeap::new();
    let mut net_seq: u64 = 0;
    let mut next_stream_snap_id: u64 = 1;

    let mut leaders_by_term: FxHashMap<Term, NodeId> = FxHashMap::default();
    let mut history: Vec<HistoryEvent> = Vec::new();
    let mut curp_clients: FxHashMap<ProposeId, PendingCurpClient> = FxHashMap::default();
    let mut next_op_id: u64 = 1;
    let mut next_curp_seq: u64 = 1;
    let mut next_curp_seq_by_client: [u64; 8] = [1; 8];

    let mut curp_fast_commits = 0usize;
    let mut curp_delete_ops = 0usize;
    let mut curp_txn_ops = 0usize;
    let mut lease_reads = 0usize;
    let mut read_index_reads = 0usize;
    let mut follower_read_index_reads = 0usize;
    let mut partitions_injected = 0usize;
    let mut crashes_injected = 0usize;
    let mut snapshots_full = 0usize;
    let mut snapshots_delta = 0usize;
    let mut streaming_snapshots_completed = 0usize;
    let mut byte_threshold_snaps = 0usize;
    let mut paged_blocks_peak = 0usize;
    let mut compactions_applied = 0usize;
    let mut defrags_applied = 0usize;
    let mut nospace_rejections = 0usize;
    let mut conf_changes_proposed = 0usize;
    let mut promoted_ids: FxHashSet<NodeId> = FxHashSet::default();
    let mut move_leaders_triggered = 0usize;
    let mut mid_conf_crashes = 0usize;
    let mut enospc_injected = 0usize;
    let mut clock_jumps_injected = 0usize;
    let mut follower_clock_jumps = 0usize;
    let mut watch_events_verified = 0usize;
    let mut watch_compacted_caught = 0usize;
    let mut leases_exercised = 0usize;
    let mut auth_ops_exercised = 0usize;
    let mut encryption_rotations = 0usize;
    let mut ciphertext_bitflips_rejected = 0usize;
    let mut next_lease_id: i64 = 100;
    let mut active_sim_leases: Vec<i64> = Vec::new();
    let mut auth_stage: u32 = 0;
    let mut next_member_id: NodeId = (cfg.num_nodes as u64) + 1;
    let mut recorded_revs: BTreeMap<i64, (Bytes, Option<Bytes>)> = BTreeMap::new();
    let mut recorded_rev_events: BTreeMap<i64, Vec<(Bytes, EventKind, Bytes)>> = BTreeMap::new();

    let keys: Vec<Bytes> = if cfg.tight_memory_budget_bytes > 0 {
        let pad = "p".repeat(600);
        (0..256)
            .map(|i| Bytes::from(format!("paged/{pad}/k{i:03}")))
            .collect()
    } else {
        vec![
            Bytes::from_static(b"k0"),
            Bytes::from_static(b"k1"),
            Bytes::from_static(b"k2"),
            Bytes::from_static(b"k3"),
        ]
    };

    let mut partition_heal_at: u64 = 0;
    let fault_end_ms = cfg.duration_ms.saturating_sub(3_500);

    let mut now_ms = 0u64;
    while now_ms <= cfg.duration_ms {
        // 1. Heal partitions & restart crashed nodes when timers expire.
        if partition_heal_at > 0 && now_ms >= partition_heal_at {
            blocked.clear();
            partition_heal_at = 0;
        }
        if now_ms >= fault_end_ms {
            blocked.clear();
            partition_heal_at = 0;
            for n in &mut nodes {
                n.enospc_until_ms = 0;
                if n.crashed {
                    n.restart(now_ms)?;
                }
            }
        } else {
            for n in &mut nodes {
                if n.crashed && now_ms >= n.restart_at_ms {
                    n.restart(now_ms)?;
                }
            }
        }

        // 2. Inject random faults during active fault window.
        if now_ms >= 800 && now_ms < fault_end_ms && now_ms % 600 == 0 {
            let active_peer_ids: Vec<NodeId> = if cfg.enable_membership_changes {
                nodes
                    .iter()
                    .find(|n| !n.crashed && n.core.is_leader())
                    .map(|l| l.core.cluster_config().all_peer_ids())
                    .unwrap_or_else(|| peers.clone())
            } else {
                peers.clone()
            };
            let roll: u32 = rng.gen_range(0..100);
            if cfg.enable_partitions
                && roll < 30
                && partition_heal_at == 0
                && active_peer_ids.len() >= 2
            {
                let victim = active_peer_ids[rng.gen_range(0..active_peer_ids.len())];
                let asymmetric = rng.gen_bool(0.5);
                if asymmetric {
                    let other = active_peer_ids
                        .iter()
                        .copied()
                        .find(|&p| p != victim)
                        .unwrap_or(victim);
                    blocked.insert((victim, other), true);
                } else {
                    for &p in &active_peer_ids {
                        if p != victim {
                            blocked.insert((victim, p), true);
                            blocked.insert((p, victim), true);
                        }
                    }
                }
                partition_heal_at = now_ms + rng.gen_range(600..1_400);
                partitions_injected += 1;
            } else if cfg.enable_crashes && (30..55).contains(&roll) {
                let crashed_count = nodes.iter().filter(|n| n.crashed).count();
                if crashed_count == 0 {
                    let target_idx = if rng.gen_bool(0.6) {
                        nodes
                            .iter()
                            .position(|n| !n.crashed && n.core.is_leader())
                            .unwrap_or_else(|| rng.gen_range(0..nodes.len()))
                    } else if cfg.enable_membership_changes {
                        let pick_id = active_peer_ids[rng.gen_range(0..active_peer_ids.len())];
                        nodes.iter().position(|n| n.id == pick_id).unwrap_or(0)
                    } else {
                        rng.gen_range(0..nodes.len())
                    };
                    let down_ms = rng.gen_range(500..1_200);
                    let torn = cfg.use_real_wal && rng.gen_bool(0.35);
                    nodes[target_idx].crash(now_ms + down_ms, &mut history, torn);
                    crashes_injected += 1;
                }
            }
        }

        // 2b. Dynamic membership replacement (RemoveNode -> AddNode Learner -> PromoteLearner)
        // with deliberate mid-ConfChange Leader & new-node crashes!
        if cfg.enable_membership_changes && now_ms >= 900 && now_ms % 450 == 0 {
            if let Some(lidx) = nodes.iter().position(|n| !n.crashed && n.core.is_leader()) {
                let cc = nodes[lidx].core.cluster_config().clone();
                let lnow = nodes[lidx].local_now_ms(now_ms);
                let any_crashed = nodes.iter().any(|n| n.crashed);

                if now_ms < fault_end_ms {
                    if cc.voter_count() == 3 && cc.learner_count() == 0 {
                        let leader_id = nodes[lidx].id;
                        let followers: Vec<NodeId> =
                            cc.voters().filter(|&v| v != leader_id).collect();
                        let victim = if !followers.is_empty() && rng.gen_bool(0.75) {
                            followers[rng.gen_range(0..followers.len())]
                        } else {
                            leader_id
                        };
                        if nodes[lidx]
                            .core
                            .propose_conf_change(ConfChange::RemoveNode { id: victim }, lnow)
                            .is_ok()
                        {
                            conf_changes_proposed += 1;
                            if cfg.enable_crashes && !any_crashed && rng.gen_bool(0.45) {
                                let down_ms = rng.gen_range(400..900);
                                let torn = cfg.use_real_wal && rng.gen_bool(0.35);
                                nodes[lidx].crash(now_ms + down_ms, &mut history, torn);
                                crashes_injected += 1;
                                mid_conf_crashes += 1;
                            }
                        }
                    } else if cc.voter_count() == 2 && cc.learner_count() == 0 {
                        let new_id = next_member_id;
                        next_member_id += 1;
                        if nodes[lidx]
                            .core
                            .propose_conf_change(
                                ConfChange::AddNode {
                                    id: new_id,
                                    name: format!("node-{new_id}"),
                                    peer_urls: Vec::new(),
                                    client_urls: Vec::new(),
                                    is_learner: true,
                                },
                                lnow,
                            )
                            .is_ok()
                        {
                            conf_changes_proposed += 1;
                            let peer_ids = cc.all_peer_ids();
                            let mut rcfg = RaftConfig::new(new_id, peer_ids);
                            rcfg.rng_seed = cfg.seed.wrapping_mul(31).wrapping_add(new_id * 997);
                            rcfg.election_timeout_min_ms = 250;
                            rcfg.election_timeout_max_ms = 500;
                            rcfg.heartbeat_interval_ms = 40;
                            rcfg.max_clock_drift_pct = 5;
                            rcfg.lease_safety_margin_ms = 35;
                            rcfg.lease_read_enabled = cfg.lease_read_enabled;
                            rcfg.initial_cluster = Some(cc);
                            rcfg.start_as_learner = true;
                            let rate = if cfg.enable_clock_drift {
                                rng.gen_range(975_000..=1_025_000)
                            } else {
                                1_000_000
                            };
                            let learner_enc = if cfg.enable_encryption_at_rest {
                                let ecfg = EncryptionConfig::from_aesgcm_keys(
                                    vec![dst_key2.clone(), dst_key1.clone()],
                                    false,
                                )
                                .map_err(|e| format!("learner enc cfg: {e}"))?;
                                Some(
                                    EncryptionProvider::from_config_deterministic(
                                        &ecfg,
                                        cfg.seed ^ (new_id * 0x9E37_79B9),
                                    )
                                    .map_err(|e| format!("learner enc prov: {e}"))?,
                                )
                            } else {
                                None
                            };
                            nodes.push(SimNode::new_at(
                                rcfg,
                                rate,
                                now_ms,
                                mvcc_cfg.clone(),
                                cfg.use_real_wal,
                                cfg.enable_streaming_snapshots,
                                learner_enc,
                            )?);
                            let new_idx = nodes.len() - 1;
                            if cfg.enable_crashes && !any_crashed && rng.gen_bool(0.45) {
                                let crash_idx = if rng.gen_bool(0.5) { lidx } else { new_idx };
                                let down_ms = rng.gen_range(400..900);
                                let torn = cfg.use_real_wal && rng.gen_bool(0.35);
                                nodes[crash_idx].crash(now_ms + down_ms, &mut history, torn);
                                crashes_injected += 1;
                                mid_conf_crashes += 1;
                            }
                        }
                    } else if let Some(lid) = cc.learners().next() {
                        if nodes[lidx].core.check_learner_ready(lid).is_ok()
                            && nodes[lidx]
                                .core
                                .propose_conf_change(ConfChange::PromoteLearner { id: lid }, lnow)
                                .is_ok()
                        {
                            conf_changes_proposed += 1;
                            if cfg.enable_crashes && !any_crashed && rng.gen_bool(0.40) {
                                let learner_idx =
                                    nodes.iter().position(|n| n.id == lid).unwrap_or(lidx);
                                let crash_idx = if rng.gen_bool(0.5) { lidx } else { learner_idx };
                                let down_ms = rng.gen_range(400..900);
                                let torn = cfg.use_real_wal && rng.gen_bool(0.35);
                                nodes[crash_idx].crash(now_ms + down_ms, &mut history, torn);
                                crashes_injected += 1;
                                mid_conf_crashes += 1;
                            }
                        }
                    }
                } else if now_ms < cfg.duration_ms.saturating_sub(1_200) {
                    // During healing phase, finish promoting any ready learner cleanly.
                    if let Some(lid) = cc.learners().next() {
                        if nodes[lidx].core.check_learner_ready(lid).is_ok()
                            && nodes[lidx]
                                .core
                                .propose_conf_change(ConfChange::PromoteLearner { id: lid }, lnow)
                                .is_ok()
                        {
                            conf_changes_proposed += 1;
                        }
                    }
                }
            }
        }

        // 2c. Smooth leadership transfer (`MoveLeader` / `TimeoutNow`).
        if cfg.enable_move_leader && now_ms >= 700 && now_ms < fault_end_ms && now_ms % 900 == 300 {
            if let Some(lidx) = nodes.iter().position(|n| !n.crashed && n.core.is_leader()) {
                let lid = nodes[lidx].id;
                let candidates: Vec<NodeId> = nodes[lidx]
                    .core
                    .cluster_config()
                    .voters()
                    .filter(|&v| v != lid && nodes.iter().any(|n| n.id == v && !n.crashed))
                    .collect();
                if !candidates.is_empty() {
                    let target = candidates[rng.gen_range(0..candidates.len())];
                    let lnow = nodes[lidx].local_now_ms(now_ms);
                    if nodes[lidx].core.transfer_leadership(target, lnow).is_ok() {
                        move_leaders_triggered += 1;
                    }
                }
            }
        }

        // 2d. Simulated `ENOSPC` disk-full injection on a single node at a time.
        if cfg.enable_enospc && now_ms >= 800 && now_ms < fault_end_ms && now_ms % 800 == 200 {
            let any_impaired = nodes
                .iter()
                .any(|n| n.crashed || n.enospc_until_ms > now_ms);
            if !any_impaired {
                let target_idx = if rng.gen_bool(0.5) {
                    nodes
                        .iter()
                        .position(|n| !n.crashed && n.core.is_leader())
                        .unwrap_or(0)
                } else {
                    rng.gen_range(0..nodes.len())
                };
                nodes[target_idx].enospc_until_ms = now_ms + rng.gen_range(400..1_000);
            }
        }

        // 2e. Sudden forward (VM pause/freeze) & backward clock jump injection.
        if cfg.enable_clock_jumps && now_ms >= 700 && now_ms < fault_end_ms && now_ms % 700 == 150 {
            let target_idx = if cfg.enable_follower_clock_jumps {
                // Deliberately hit Followers (65%) as well as Leaders (35%), even under LeaseRead!
                let followers: Vec<usize> = nodes
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| !n.crashed && !n.core.is_leader())
                    .map(|(i, _)| i)
                    .collect();
                if !followers.is_empty() && rng.gen_bool(0.65) {
                    Some(followers[rng.gen_range(0..followers.len())])
                } else {
                    nodes.iter().position(|n| !n.crashed && n.core.is_leader())
                }
            } else if cfg.lease_read_enabled {
                // Under LeaseRead, inject forward/backward jumps on the Leader to prove
                // `RaftCore::tick` jump-detection lease revocation guarantees 0 stale reads.
                nodes.iter().position(|n| !n.crashed && n.core.is_leader())
            } else {
                // Under pure ReadIndex (`lease_read_enabled = false`), inject extreme jumps
                // on ANY node (leader or follower) with unbounded clock drift!
                let live: Vec<usize> = nodes
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| !n.crashed)
                    .map(|(i, _)| i)
                    .collect();
                if live.is_empty() {
                    None
                } else {
                    Some(live[rng.gen_range(0..live.len())])
                }
            };
            if let Some(idx) = target_idx {
                let delta: i64 = if rng.gen_bool(0.65) {
                    rng.gen_range(200..=1_500)
                } else {
                    -rng.gen_range(100..=800)
                };
                let cur_local = nodes[idx].local_now_ms(now_ms) as i64;
                if cur_local + delta >= 10 {
                    let was_follower = !nodes[idx].core.is_leader();
                    nodes[idx].clock_offset_ms += delta;
                    clock_jumps_injected += 1;
                    if was_follower {
                        follower_clock_jumps += 1;
                    }
                }
            }
        }

        // 3. Deliver due network messages (including async streaming InstallSnapshotChunk!).
        while let Some(Reverse(top)) = net_queue.peek() {
            if top.deliver_at > now_ms {
                break;
            }
            let Some(Reverse(pkt)) = net_queue.pop() else {
                break;
            };
            if let Some(target) = nodes.iter_mut().find(|n| n.id == pkt.to) {
                if target.crashed {
                    continue;
                }
                let lnow = target.local_now_ms(now_ms);
                match pkt.msg {
                    RaftMessage::InstallSnapshotChunkReq {
                        term,
                        leader_id,
                        snapshot_id,
                        last_included_index,
                        last_included_term,
                        offset,
                        data,
                        done,
                        send_ms,
                    } if cfg.enable_streaming_snapshots => {
                        match target.core.validate_snapshot_chunk_term(
                            term,
                            leader_id,
                            last_included_index,
                            lnow,
                        ) {
                            ChunkInstallAction::RejectStaleTerm(cur_term) => {
                                target.core.enqueue_outbound_requiring_hard_state(
                                    OutboundMessage {
                                        to: leader_id,
                                        msg: RaftMessage::InstallSnapshotChunkResp {
                                            term: cur_term,
                                            from: target.id,
                                            snapshot_id,
                                            accepted: false,
                                            next_offset: 0,
                                            done: false,
                                            match_index: 0,
                                            echo_send_ms: send_ms,
                                        },
                                    },
                                );
                            }
                            ChunkInstallAction::AlreadyCommitted(ci) => {
                                target.core.enqueue_outbound_requiring_hard_state(
                                    OutboundMessage {
                                        to: leader_id,
                                        msg: RaftMessage::InstallSnapshotChunkResp {
                                            term: target.core.term(),
                                            from: target.id,
                                            snapshot_id,
                                            accepted: true,
                                            next_offset: 0,
                                            done: true,
                                            match_index: ci,
                                            echo_send_ms: send_ms,
                                        },
                                    },
                                );
                            }
                            ChunkInstallAction::Accept => {
                                if offset == 0 {
                                    target.incoming_stream_snap = Some(IncomingStreamSnap {
                                        snapshot_id,
                                        leader_id,
                                        term,
                                        last_included_index,
                                        last_included_term,
                                        buf: Vec::new(),
                                    });
                                }
                                let expected_off = target
                                    .incoming_stream_snap
                                    .as_ref()
                                    .filter(|s| {
                                        s.snapshot_id == snapshot_id && s.leader_id == leader_id
                                    })
                                    .map(|s| s.buf.len() as u64);
                                if expected_off != Some(offset) {
                                    target.core.enqueue_outbound_requiring_hard_state(
                                        OutboundMessage {
                                            to: leader_id,
                                            msg: RaftMessage::InstallSnapshotChunkResp {
                                                term: target.core.term(),
                                                from: target.id,
                                                snapshot_id,
                                                accepted: false,
                                                next_offset: expected_off.unwrap_or(0),
                                                done: false,
                                                match_index: 0,
                                                echo_send_ms: send_ms,
                                            },
                                        },
                                    );
                                } else if let Some(ref mut inc) = target.incoming_stream_snap {
                                    inc.buf.extend_from_slice(&data);
                                    let next_off = inc.buf.len() as u64;
                                    if !done {
                                        target.core.enqueue_outbound_requiring_hard_state(
                                            OutboundMessage {
                                                to: leader_id,
                                                msg: RaftMessage::InstallSnapshotChunkResp {
                                                    term: target.core.term(),
                                                    from: target.id,
                                                    snapshot_id,
                                                    accepted: true,
                                                    next_offset: next_off,
                                                    done: false,
                                                    match_index: 0,
                                                    echo_send_ms: send_ms,
                                                },
                                            },
                                        );
                                    } else if let Some(finished) =
                                        target.incoming_stream_snap.take()
                                    {
                                        let env_bytes = Bytes::from(finished.buf);
                                        let (snap_pids, snap_cc, app_bytes) =
                                            decode_snapshot_envelope_v2(&env_bytes);
                                        for pid in &snap_pids {
                                            if let Some(cc) = curp_clients.get_mut(pid) {
                                                cc.raft_committed = true;
                                            }
                                        }
                                        target
                                            .mvcc
                                            .restore_snapshot(&app_bytes)
                                            .map_err(|e| {
                                                format!(
                                                    "seed {}: streamed snapshot restore failed on node {}: {e}",
                                                    cfg.seed, target.id
                                                )
                                            })?;
                                        target.applied_index = finished.last_included_index;
                                        target.deltas_since_full = 0;
                                        target.disk.local_base_snapshot = Some((
                                            finished.last_included_index,
                                            finished.last_included_term,
                                            env_bytes.clone(),
                                        ));
                                        target.disk.local_deltas.clear();
                                        target.disk.portable_snapshot = Some((
                                            finished.last_included_index,
                                            finished.last_included_term,
                                            env_bytes,
                                        ));
                                        target.disk.entries = target
                                            .disk
                                            .entries
                                            .split_off(&(finished.last_included_index + 1));
                                        if let Some(ref mut rw) = target.disk.real_wal {
                                            rw.purge_before(finished.last_included_index)?;
                                        }
                                        // Update watch cursors for compacted snapshot boundary.
                                        let snap_comp = target.mvcc.compacted_revision();
                                        for wc in &mut target.watch_cursors {
                                            if wc.next_rev <= snap_comp {
                                                wc.next_rev = snap_comp + 1;
                                            }
                                        }
                                        target.core.complete_streamed_snapshot_install(
                                            finished.term,
                                            finished.leader_id,
                                            finished.snapshot_id,
                                            finished.last_included_index,
                                            finished.last_included_term,
                                            snap_pids,
                                            snap_cc,
                                            send_ms,
                                            lnow,
                                        );
                                        streaming_snapshots_completed += 1;
                                    }
                                }
                            }
                        }
                    }
                    RaftMessage::InstallSnapshotChunkResp {
                        term,
                        from,
                        snapshot_id,
                        accepted,
                        next_offset,
                        done,
                        match_index,
                        echo_send_ms,
                    } if cfg.enable_streaming_snapshots => {
                        if term > target.core.term() {
                            target.outbound_stream_snaps.clear();
                            target.core.step(
                                RaftMessage::InstallSnapshotChunkResp {
                                    term,
                                    from,
                                    snapshot_id,
                                    accepted,
                                    next_offset,
                                    done,
                                    match_index,
                                    echo_send_ms,
                                },
                                lnow,
                            );
                            continue;
                        }
                        if done && accepted {
                            if target
                                .outbound_stream_snaps
                                .get(&from)
                                .is_some_and(|s| s.snapshot_id == snapshot_id)
                            {
                                target.outbound_stream_snaps.remove(&from);
                                target.core.handle_streamed_snapshot_complete(
                                    from,
                                    term,
                                    true,
                                    match_index,
                                    echo_send_ms,
                                    lnow,
                                );
                            }
                        } else if let Some(st) = target.outbound_stream_snaps.get_mut(&from) {
                            if st.snapshot_id == snapshot_id && target.core.is_leader() {
                                st.last_activity_ms = now_ms;
                                let off = (next_offset as usize).min(st.payload.len());
                                let end = (off + SIM_STREAM_CHUNK_BYTES).min(st.payload.len());
                                let chunk = st.payload.slice(off..end);
                                let is_done = end >= st.payload.len();
                                target.core.enqueue_outbound_requiring_hard_state(
                                    OutboundMessage {
                                        to: from,
                                        msg: RaftMessage::InstallSnapshotChunkReq {
                                            term: st.term,
                                            leader_id: target.id,
                                            snapshot_id: st.snapshot_id,
                                            last_included_index: st.last_included_index,
                                            last_included_term: st.last_included_term,
                                            offset: off as u64,
                                            data: chunk,
                                            done: is_done,
                                            send_ms: lnow,
                                        },
                                    },
                                );
                            }
                        }
                    }
                    other => {
                        target.core.step(other, lnow);
                    }
                }
            }
        }

        // 3b. Deliver due async delayed/reordered multi-client CURP proposals.
        while let Some(Reverse(top)) = curp_net_queue.peek() {
            if top.deliver_at > now_ms {
                break;
            }
            let Some(Reverse(cpkt)) = curp_net_queue.pop() else {
                break;
            };
            if let Some(target) = nodes.iter_mut().find(|n| n.id == cpkt.to) {
                if !target.crashed {
                    let lnow = target.local_now_ms(now_ms);
                    let outcome =
                        target
                            .core
                            .propose_curp(cpkt.pid, cpkt.encoded_cmd, cpkt.spans, lnow);
                    if matches!(outcome, CurpProposeOutcome::Conflict { .. }) {
                        if let Some(cc) = curp_clients.get_mut(&cpkt.pid) {
                            cc.saw_conflict = true;
                        }
                    }
                }
            }
        }

        // 4. Complete due simulated slow-disk WAL batches (or fail on simulated ENOSPC).
        for n in &mut nodes {
            if n.crashed {
                continue;
            }
            let lnow = n.local_now_ms(now_ms);
            let mut hit_enospc = false;
            while let Some((done_at, _)) = n.disk_queue.front() {
                if *done_at > now_ms {
                    break;
                }
                if n.enospc_until_ms > now_ms {
                    // Simulated disk-full failure: do NOT apply batch, do NOT ack persistence;
                    // halt node cleanly until space is freed at `enospc_until_ms`.
                    hit_enospc = true;
                    break;
                }
                if let Some((_, batch)) = n.disk_queue.pop_front() {
                    let batch_id = batch.batch_id;
                    n.disk.apply_batch(batch)?;
                    n.core.on_persisted(batch_id, lnow);
                }
            }
            if hit_enospc {
                enospc_injected += 1;
                let resume_at = n.enospc_until_ms;
                let torn = cfg.use_real_wal && rng.gen_bool(0.35);
                n.crash(resume_at, &mut history, torn);
            }
        }

        // 5. Tick all live nodes.
        for n in &mut nodes {
            if !n.crashed {
                let lnow = n.local_now_ms(now_ms);
                n.core.tick(lnow);
            }
        }

        // 6. Issue concurrent client workload during active phase.
        if now_ms >= 350 && now_ms < cfg.duration_ms.saturating_sub(1_800) && now_ms % 55 == 0 {
            if let Some(leader_idx) = nodes.iter().position(|n| !n.crashed && n.core.is_leader()) {
                let key = keys[rng.gen_range(0..keys.len())].clone();
                let op_roll: u32 = rng.gen_range(0..100);
                let op_id = next_op_id;
                next_op_id += 1;

                // Optional NOSPACE quota or tight memory redline enforcement + automatic Compact/Defrag recovery cycle!
                let mem_redline =
                    cfg.tight_memory_budget_bytes > 0 && nodes[leader_idx].mvcc.is_memory_redline();
                let quota_exceeded = cfg.enable_quota_alarm_checks
                    && (nodes[leader_idx].mvcc.has_nospace_alarm()
                        || (cfg.quota_backend_bytes > 0
                            && nodes[leader_idx].mvcc.approx_db_size() >= cfg.quota_backend_bytes)
                        || mem_redline);

                if quota_exceeded {
                    if !nodes[leader_idx].mvcc.has_nospace_alarm() {
                        let lnow = nodes[leader_idx].local_now_ms(now_ms);
                        let alarm_cmd = StateMachineCommand::Alarm {
                            action: AlarmAction::Activate,
                            member_id: nodes[leader_idx].id,
                            alarm: AlarmType::NoSpace,
                        };
                        let _ = nodes[leader_idx]
                            .core
                            .propose_batch(vec![(None, alarm_cmd.encode())], lnow);
                    }
                    nospace_rejections += 1;
                    // Periodically recover via Compact + Defragment + Alarm Deactivate!
                    if nospace_rejections % 3 == 0 {
                        let cur_rev = nodes[leader_idx].mvcc.current_revision();
                        let comp_rev = nodes[leader_idx].mvcc.compacted_revision();
                        if cur_rev > comp_rev + 1 {
                            let lnow = nodes[leader_idx].local_now_ms(now_ms);
                            let ccmd = StateMachineCommand::Compact { revision: cur_rev };
                            let _ = nodes[leader_idx]
                                .core
                                .propose_batch(vec![(None, ccmd.encode())], lnow);
                        }
                        // Crash-atomic defragment + memory relief on all live nodes: rewrite -> snapshot -> reclaim!
                        for nd in &mut nodes {
                            if !nd.crashed && nd.mvcc.defragment_rewrite().is_ok() {
                                defrags_applied += 1;
                                let _ = nd.mvcc.relieve_memory_pressure(true);
                                take_sim_local_snapshot(
                                    nd,
                                    true,
                                    &mut snapshots_full,
                                    &mut snapshots_delta,
                                )?;
                            }
                        }
                        let quota_ok = cfg.quota_backend_bytes <= 0
                            || nodes[leader_idx].mvcc.approx_db_size() < cfg.quota_backend_bytes;
                        let mem_ok = cfg.tight_memory_budget_bytes == 0
                            || nodes[leader_idx].mvcc.is_memory_redline_recovered();
                        if quota_ok && mem_ok {
                            let lnow = nodes[leader_idx].local_now_ms(now_ms);
                            let disarm = StateMachineCommand::Alarm {
                                action: AlarmAction::Deactivate,
                                member_id: 0,
                                alarm: AlarmType::NoSpace,
                            };
                            let _ = nodes[leader_idx]
                                .core
                                .propose_batch(vec![(None, disarm.encode())], lnow);
                        }
                    }
                } else if cfg.enable_compaction_and_defrag && op_roll >= 95 {
                    // Periodic MVCC Compact (retaining some recent history for historical reads!).
                    let n = &mut nodes[leader_idx];
                    let cur_rev = n.mvcc.current_revision();
                    let comp_rev = n.mvcc.compacted_revision();
                    if cur_rev > comp_rev + 6 {
                        let target = cur_rev - 4;
                        let cmd = StateMachineCommand::Compact { revision: target };
                        let lnow = n.local_now_ms(now_ms);
                        let _ = n.core.propose_batch(vec![(None, cmd.encode())], lnow);
                    }
                } else if cfg.enable_watch_lease_auth && (89..95).contains(&op_roll) {
                    // Exercise Lease (`Grant`/`Put(lease)`/`Checkpoint`/`Revoke`) & Auth/RBAC commands.
                    let n = &mut nodes[leader_idx];
                    let lnow = n.local_now_ms(now_ms);
                    // Derive committed Auth setup stage from MVCC state (so a crash/partition
                    // mid-setup retries missing users/roles before proposing AuthEnable!).
                    let committed_stage = if n.mvcc.is_auth_enabled() {
                        4
                    } else if n.mvcc.auth_verify_cert_cn("root").is_err() {
                        0
                    } else if n.mvcc.auth_verify_cert_cn("alice").is_err() {
                        1
                    } else if n.mvcc.auth_verify_cert_cn("observer").is_err() {
                        2
                    } else {
                        3
                    };
                    if committed_stage < 4 && rng.gen_bool(0.55) {
                        let cmds: Vec<StateMachineCommand> = match committed_stage {
                            0 => vec![
                                StateMachineCommand::Auth(AuthCommand::RoleAdd {
                                    name: "root".into(),
                                }),
                                StateMachineCommand::Auth(AuthCommand::UserAdd {
                                    name: "root".into(),
                                    hashed_password: String::new(),
                                    no_password: true,
                                }),
                                StateMachineCommand::Auth(AuthCommand::UserGrantRole {
                                    user: "root".into(),
                                    role: "root".into(),
                                }),
                            ],
                            1 => vec![
                                StateMachineCommand::Auth(AuthCommand::RoleAdd {
                                    name: "reader".into(),
                                }),
                                StateMachineCommand::Auth(AuthCommand::RoleGrantPermission {
                                    role: "reader".into(),
                                    perm: AuthPermission {
                                        perm_type: AuthPermType::Read,
                                        key: Bytes::from_static(b"k"),
                                        range_end: Bytes::from_static(b"l"),
                                    },
                                }),
                                StateMachineCommand::Auth(AuthCommand::UserAdd {
                                    name: "alice".into(),
                                    hashed_password: String::new(),
                                    no_password: true,
                                }),
                                StateMachineCommand::Auth(AuthCommand::UserGrantRole {
                                    user: "alice".into(),
                                    role: "reader".into(),
                                }),
                            ],
                            2 => vec![
                                StateMachineCommand::Auth(AuthCommand::RoleAdd {
                                    name: "all-ro".into(),
                                }),
                                StateMachineCommand::Auth(AuthCommand::RoleGrantPermission {
                                    role: "all-ro".into(),
                                    perm: AuthPermission {
                                        perm_type: AuthPermType::Read,
                                        key: Bytes::new(),
                                        range_end: Bytes::from_static(b"\0"),
                                    },
                                }),
                                StateMachineCommand::Auth(AuthCommand::UserAdd {
                                    name: "observer".into(),
                                    hashed_password: String::new(),
                                    no_password: true,
                                }),
                                StateMachineCommand::Auth(AuthCommand::UserGrantRole {
                                    user: "observer".into(),
                                    role: "all-ro".into(),
                                }),
                            ],
                            _ => vec![StateMachineCommand::Auth(AuthCommand::Enable {
                                signing_key: [0x42; 32],
                            })],
                        };
                        let batch: Vec<(Option<ProposeId>, Bytes)> =
                            cmds.into_iter().map(|c| (None, c.encode())).collect();
                        let cnt = batch.len();
                        if n.core.propose_batch(batch, lnow).is_ok() {
                            auth_stage = auth_stage.max(committed_stage + 1);
                            auth_ops_exercised += cnt;
                        }
                    } else {
                        // Lease lifecycle: Grant -> Put(lease) -> Checkpoint -> Revoke.
                        let lroll: u32 = rng.gen_range(0..100);
                        if active_sim_leases.is_empty()
                            || (active_sim_leases.len() < 3 && lroll < 35)
                        {
                            let lid = next_lease_id;
                            next_lease_id += 1;
                            let cmd = StateMachineCommand::LeaseGrant { id: lid, ttl: 30 };
                            if n.core
                                .propose_batch(vec![(None, cmd.encode())], lnow)
                                .is_ok()
                            {
                                active_sim_leases.push(lid);
                                leases_exercised += 1;
                            }
                        } else if lroll < 65 {
                            let lid = active_sim_leases[rng.gen_range(0..active_sim_leases.len())];
                            let lk = Bytes::from(format!("lease/k{}", rng.gen_range(0..4)));
                            let lv = make_sim_value("lv", op_id, false, 0);
                            let cmd = StateMachineCommand::Put(PutCmd {
                                key: lk,
                                value: lv,
                                lease: lid,
                                prev_kv: false,
                                ignore_value: false,
                                ignore_lease: false,
                            });
                            if n.core
                                .propose_batch(vec![(None, cmd.encode())], lnow)
                                .is_ok()
                            {
                                leases_exercised += 1;
                            }
                        } else if lroll < 82 {
                            let lid = active_sim_leases[rng.gen_range(0..active_sim_leases.len())];
                            let rem = rng.gen_range(5..=25);
                            let cmd = StateMachineCommand::LeaseCheckpoint {
                                checkpoints: vec![(lid, rem)],
                            };
                            if n.core
                                .propose_batch(vec![(None, cmd.encode())], lnow)
                                .is_ok()
                            {
                                leases_exercised += 1;
                            }
                        } else {
                            let idx = rng.gen_range(0..active_sim_leases.len());
                            let lid = active_sim_leases.swap_remove(idx);
                            let cmd = StateMachineCommand::LeaseRevoke { id: lid };
                            if n.core
                                .propose_batch(vec![(None, cmd.encode())], lnow)
                                .is_ok()
                            {
                                leases_exercised += 1;
                            }
                        }
                    }
                } else if cfg.enable_curp_ops
                    && (op_roll < 18 || (cfg.enable_async_multi_client_curp && op_roll < 30))
                {
                    // CURP 1-RTT Fast Path: supports both synchronous Put and multi-client async
                    // delayed/reordered Put + Delete + Txn(CAS)!
                    let (pid, cmd, op_kind, is_put_fast) = if cfg.enable_async_multi_client_curp {
                        let cid_idx = rng.gen_range(0..6usize);
                        let seq = next_curp_seq_by_client[cid_idx];
                        next_curp_seq_by_client[cid_idx] += 1;
                        let pid = ProposeId {
                            client_id: (cid_idx as u64) + 1,
                            seq_num: seq,
                        };
                        let curp_kind_roll: u32 = rng.gen_range(0..100);
                        if curp_kind_roll < 50 {
                            let val = make_sim_value(
                                "cv",
                                op_id,
                                rng.gen_bool(0.35),
                                cfg.large_value_bytes,
                            );
                            let cmd = StateMachineCommand::Put(PutCmd {
                                key: key.clone(),
                                value: val.clone(),
                                lease: 0,
                                prev_kv: false,
                                ignore_value: false,
                                ignore_lease: false,
                            });
                            (
                                pid,
                                cmd,
                                OpKind::Put {
                                    key: key.clone(),
                                    value: val,
                                },
                                true,
                            )
                        } else if curp_kind_roll < 75 {
                            curp_delete_ops += 1;
                            let cmd = StateMachineCommand::DeleteRange(DeleteRangeCmd {
                                key: key.clone(),
                                range_end: Bytes::new(),
                                prev_kv: false,
                            });
                            (pid, cmd, OpKind::Delete { key: key.clone() }, false)
                        } else {
                            curp_txn_ops += 1;
                            let cur_guess = read_key_value(&nodes[leader_idx].mvcc, &key);
                            let new_val = make_sim_value(
                                "ccas",
                                op_id,
                                rng.gen_bool(0.25),
                                cfg.large_value_bytes,
                            );
                            let compare = match &cur_guess {
                                Some(exp) => CompareCmd {
                                    op: CompareOp::Equal,
                                    key: key.clone(),
                                    range_end: Bytes::new(),
                                    target: CompareTargetValue::Value(exp.clone()),
                                },
                                None => CompareCmd {
                                    op: CompareOp::Equal,
                                    key: key.clone(),
                                    range_end: Bytes::new(),
                                    target: CompareTargetValue::Version(0),
                                },
                            };
                            let cmd = StateMachineCommand::Txn(TxnCmd {
                                compare: vec![compare],
                                success: vec![TxnOp::Put(PutCmd {
                                    key: key.clone(),
                                    value: new_val.clone(),
                                    lease: 0,
                                    prev_kv: false,
                                    ignore_value: false,
                                    ignore_lease: false,
                                })],
                                failure: vec![],
                            });
                            (
                                pid,
                                cmd,
                                OpKind::Cas {
                                    key: key.clone(),
                                    expected: cur_guess,
                                    new_value: new_val,
                                },
                                false,
                            )
                        }
                    } else {
                        let val =
                            make_sim_value("cv", op_id, rng.gen_bool(0.35), cfg.large_value_bytes);
                        let pid = ProposeId {
                            client_id: 77,
                            seq_num: next_curp_seq,
                        };
                        next_curp_seq += 1;
                        let cmd = StateMachineCommand::Put(PutCmd {
                            key: key.clone(),
                            value: val.clone(),
                            lease: 0,
                            prev_kv: false,
                            ignore_value: false,
                            ignore_lease: false,
                        });
                        (
                            pid,
                            cmd,
                            OpKind::Put {
                                key: key.clone(),
                                value: val,
                            },
                            true,
                        )
                    };

                    let encoded = cmd.encode();
                    let spans: SmallVec<[KeySpan; 2]> =
                        smallvec::smallvec![KeySpan::Single(key.clone())];
                    let mut saw_conflict = false;
                    let mut any_sent = false;
                    if cfg.enable_async_multi_client_curp {
                        // Broadcast asynchronously with independent per-node network delays,
                        // drops, and partition filtering!
                        let client_origin_id = nodes[leader_idx].id;
                        for n in &nodes {
                            if n.crashed {
                                continue;
                            }
                            if n.id != client_origin_id
                                && *blocked.get(&(client_origin_id, n.id)).unwrap_or(&false)
                            {
                                continue;
                            }
                            if cfg.drop_rate_pct > 0 && rng.gen_range(0..100) < cfg.drop_rate_pct {
                                continue;
                            }
                            any_sent = true;
                            let delay = if cfg.max_net_delay_ms == 0 {
                                1
                            } else {
                                rng.gen_range(1..=cfg.max_net_delay_ms)
                            };
                            net_seq += 1;
                            curp_net_queue.push(Reverse(InFlightCurpProposal {
                                deliver_at: now_ms + delay,
                                seq: net_seq,
                                to: n.id,
                                pid,
                                encoded_cmd: encoded.clone(),
                                spans: spans.clone(),
                            }));
                        }
                    } else {
                        for n in &mut nodes {
                            if n.crashed {
                                continue;
                            }
                            any_sent = true;
                            let lnow = n.local_now_ms(now_ms);
                            let outcome =
                                n.core
                                    .propose_curp(pid, encoded.clone(), spans.clone(), lnow);
                            if matches!(outcome, CurpProposeOutcome::Conflict { .. }) {
                                saw_conflict = true;
                            }
                        }
                    }
                    if any_sent {
                        curp_clients.insert(
                            pid,
                            PendingCurpClient {
                                op_id,
                                call_time: now_ms,
                                kind: op_kind,
                                is_put_fast_eligible: is_put_fast,
                                leader_fast_ok: false,
                                leader_term: None,
                                witness_terms: FxHashMap::default(),
                                saw_conflict,
                                fast_quorum_reached: false,
                                raft_committed: false,
                                completed: false,
                            },
                        );
                    }
                } else if op_roll < 52 {
                    // Linearizable Get (exercises Leader 0-RTT LeaseRead, Leader ReadIndex, AND
                    // Raft §6.4 local Follower ReadIndex!)
                    let try_follower = cfg.enable_follower_read_index && rng.gen_bool(0.55);
                    let mut issued_follower = false;
                    if try_follower {
                        let follower_candidates: SmallVec<[usize; 8]> = nodes
                            .iter()
                            .enumerate()
                            .filter_map(|(i, node)| {
                                if !node.crashed
                                    && node.core.role() == Role::Follower
                                    && node.core.leader_id().is_some()
                                    && !node.core.is_learner()
                                {
                                    Some(i)
                                } else {
                                    None
                                }
                            })
                            .collect();
                        if !follower_candidates.is_empty() {
                            let fidx =
                                follower_candidates[rng.gen_range(0..follower_candidates.len())];
                            let fn_node = &mut nodes[fidx];
                            let fnow = fn_node.local_now_ms(now_ms);
                            if let Ok(req_id) = fn_node.core.request_follower_read_index(fnow) {
                                follower_read_index_reads += 1;
                                fn_node.pending_read_index.insert(
                                    req_id,
                                    PendingClientOp {
                                        op_id,
                                        call_time: now_ms,
                                        kind: OpKind::Get { key: key.clone() },
                                    },
                                );
                                issued_follower = true;
                            }
                        }
                    }
                    if !issued_follower {
                        let n = &mut nodes[leader_idx];
                        let lnow = n.local_now_ms(now_ms);
                        let span = [KeySpan::Single(key.clone())];
                        if !n.core.spec_pool_conflicts(&span) {
                            match n.core.request_linearizable_read(lnow) {
                                Ok(LinearizableReadDecision::LeaseImmediate { read_index }) => {
                                    lease_reads += 1;
                                    if n.applied_index >= read_index {
                                        let val = read_key_value(&n.mvcc, &key);
                                        history.push(HistoryEvent {
                                            op_id,
                                            call_time: now_ms,
                                            return_time: now_ms,
                                            kind: OpKind::Get { key },
                                            result: OpResult::GetOk(val),
                                        });
                                    } else {
                                        n.pending_read_apply.push((
                                            read_index,
                                            PendingClientOp {
                                                op_id,
                                                call_time: now_ms,
                                                kind: OpKind::Get { key },
                                            },
                                        ));
                                    }
                                }
                                Ok(LinearizableReadDecision::ReadIndexPending { read_id }) => {
                                    read_index_reads += 1;
                                    n.pending_read_index.insert(
                                        read_id,
                                        PendingClientOp {
                                            op_id,
                                            call_time: now_ms,
                                            kind: OpKind::Get { key },
                                        },
                                    );
                                }
                                Err(_) => {}
                            }
                        }
                    }
                } else if op_roll < 78 {
                    // Standard Raft Put (mix small inline & >48B cold ValueLog payloads!)
                    let val = make_sim_value("v", op_id, rng.gen_bool(0.4), cfg.large_value_bytes);
                    let cmd = StateMachineCommand::Put(PutCmd {
                        key: key.clone(),
                        value: val.clone(),
                        lease: 0,
                        prev_kv: false,
                        ignore_value: false,
                        ignore_lease: false,
                    });
                    let n = &mut nodes[leader_idx];
                    let lnow = n.local_now_ms(now_ms);
                    if let Ok(idxs) = n.core.propose_batch(vec![(None, cmd.encode())], lnow) {
                        n.pending_writes.insert(
                            idxs[0],
                            PendingClientOp {
                                op_id,
                                call_time: now_ms,
                                kind: OpKind::Put { key, value: val },
                            },
                        );
                    }
                } else if op_roll < 87 {
                    // Raft Delete
                    let cmd = StateMachineCommand::DeleteRange(DeleteRangeCmd {
                        key: key.clone(),
                        range_end: Bytes::new(),
                        prev_kv: false,
                    });
                    let n = &mut nodes[leader_idx];
                    let lnow = n.local_now_ms(now_ms);
                    if let Ok(idxs) = n.core.propose_batch(vec![(None, cmd.encode())], lnow) {
                        n.pending_writes.insert(
                            idxs[0],
                            PendingClientOp {
                                op_id,
                                call_time: now_ms,
                                kind: OpKind::Delete { key },
                            },
                        );
                    }
                } else {
                    // Raft Txn CAS (compare current value against expected -> swap!)
                    let n = &mut nodes[leader_idx];
                    let cur_guess = read_key_value(&n.mvcc, &key);
                    let new_val =
                        make_sim_value("cas", op_id, rng.gen_bool(0.3), cfg.large_value_bytes);
                    let compare = match &cur_guess {
                        Some(exp) => CompareCmd {
                            op: CompareOp::Equal,
                            key: key.clone(),
                            range_end: Bytes::new(),
                            target: CompareTargetValue::Value(exp.clone()),
                        },
                        None => CompareCmd {
                            op: CompareOp::Equal,
                            key: key.clone(),
                            range_end: Bytes::new(),
                            target: CompareTargetValue::Version(0),
                        },
                    };
                    let txn = StateMachineCommand::Txn(TxnCmd {
                        compare: vec![compare],
                        success: vec![TxnOp::Put(PutCmd {
                            key: key.clone(),
                            value: new_val.clone(),
                            lease: 0,
                            prev_kv: false,
                            ignore_value: false,
                            ignore_lease: false,
                        })],
                        failure: vec![],
                    });
                    let lnow = n.local_now_ms(now_ms);
                    if let Ok(idxs) = n.core.propose_batch(vec![(None, txn.encode())], lnow) {
                        n.pending_writes.insert(
                            idxs[0],
                            PendingClientOp {
                                op_id,
                                call_time: now_ms,
                                kind: OpKind::Cas {
                                    key,
                                    expected: cur_guess,
                                    new_value: new_val,
                                },
                            },
                        );
                    }
                }
            }
        }

        // 7. Drain `Ready` from every live node: schedule disk/network, apply committed entries!
        for n in &mut nodes {
            if n.crashed {
                continue;
            }
            let ready = n.core.take_ready();

            if let Some(batch) = ready.persist {
                let delay = if cfg.max_disk_delay_ms == 0 {
                    0
                } else {
                    rng.gen_range(1..=cfg.max_disk_delay_ms)
                };
                let min_done = n.disk_queue.back().map_or(now_ms, |(t, _)| *t);
                n.disk_queue
                    .push_back((min_done.max(now_ms + delay), batch));
            }

            for out in ready.messages {
                if *blocked.get(&(n.id, out.to)).unwrap_or(&false) {
                    continue;
                }
                if cfg.drop_rate_pct > 0 && rng.gen_range(0..100) < cfg.drop_rate_pct {
                    continue;
                }
                let delay = if cfg.max_net_delay_ms == 0 {
                    1
                } else {
                    rng.gen_range(1..=cfg.max_net_delay_ms)
                };
                net_seq += 1;
                net_queue.push(Reverse(InFlightNetMsg {
                    deliver_at: now_ms + delay,
                    seq: net_seq,
                    to: out.to,
                    msg: out.msg.clone(),
                }));
                if rng.gen_range(0..100) == 0 {
                    net_seq += 1;
                    net_queue.push(Reverse(InFlightNetMsg {
                        deliver_at: now_ms + delay + rng.gen_range(1..10),
                        seq: net_seq,
                        to: out.to,
                        msg: out.msg,
                    }));
                }
            }

            if let Some((snap_idx, _snap_term, snap_data)) = ready.installed_snapshot {
                n.mvcc
                    .restore_snapshot(&snap_data)
                    .map_err(|e| format!("seed {}: snapshot restore failed: {e}", cfg.seed))?;
                n.applied_index = snap_idx;
                n.deltas_since_full = 0;
                let snap_comp = n.mvcc.compacted_revision();
                for wc in &mut n.watch_cursors {
                    if wc.next_rev <= snap_comp {
                        wc.next_rev = snap_comp + 1;
                    }
                }
            }

            // Discard any stale unfinished incoming streaming snapshot if term advanced, node
            // became leader, or log already caught up past `last_included_index`.
            if let Some(ref inc) = n.incoming_stream_snap {
                if n.core.is_leader()
                    || n.core.term() > inc.term
                    || n.applied_index >= inc.last_included_index
                {
                    n.incoming_stream_snap = None;
                }
            }

            {
                for entry in ready.committed_entries {
                    if entry.index <= n.applied_index {
                        continue;
                    }
                    if entry.entry_type == EntryType::ConfChange {
                        n.applied_index = entry.index;
                        continue;
                    }
                    let prev_rev = n.mvcc.current_revision();
                    let apply_res = if entry.data.is_empty() {
                        None
                    } else {
                        let cmd = StateMachineCommand::decode(entry.data.clone())
                            .map_err(|e| format!("seed {}: cmd decode error: {e}", cfg.seed))?;
                        let is_compact = matches!(cmd, StateMachineCommand::Compact { .. });
                        let is_lease_or_auth = matches!(
                            cmd,
                            StateMachineCommand::LeaseGrant { .. }
                                | StateMachineCommand::LeaseRevoke { .. }
                                | StateMachineCommand::LeaseCheckpoint { .. }
                                | StateMachineCommand::Auth(_)
                        ) || matches!(&cmd, StateMachineCommand::Put(p) if p.lease != 0);
                        let out = match n.mvcc.apply(&cmd) {
                            Ok(o) => o,
                            Err(MvccError::Compacted(_) | MvccError::FutureRev(_))
                                if is_compact =>
                            {
                                // Redundant concurrent Compact proposal is valid no-op in Raft.
                                n.applied_index = entry.index;
                                continue;
                            }
                            Err(
                                MvccError::LeaseNotFound(_)
                                | MvccError::LeaseAlreadyExists(_)
                                | MvccError::UserAlreadyExist
                                | MvccError::RoleAlreadyExist
                                | MvccError::RoleNotFound
                                | MvccError::UserNotFound
                                | MvccError::RootUserNotExist
                                | MvccError::RootRoleNotExist
                                | MvccError::PermissionNotGranted,
                            ) if is_lease_or_auth => {
                                n.applied_index = entry.index;
                                continue;
                            }
                            Err(e) => {
                                return Err(format!("seed {}: mvcc apply error: {e}", cfg.seed));
                            }
                        };
                        if out.revision < prev_rev {
                            return Err(format!(
                                "seed {}: MVCC revision went backwards ({prev_rev} -> {})",
                                cfg.seed, out.revision
                            ));
                        }
                        if is_compact {
                            compactions_applied += 1;
                        }
                        // Record committed key value & event stream at `out.revision` for historical
                        // linearizability and Watch event-equality verification!
                        if out.revision > prev_rev {
                            let ev_vec: Vec<(Bytes, EventKind, Bytes)> = out
                                .events
                                .iter()
                                .map(|ev| (ev.kv.key.clone(), ev.kind, ev.kv.value.clone()))
                                .collect();
                            recorded_rev_events.entry(out.revision).or_insert(ev_vec);
                            for ev in &out.events {
                                let val_opt = match ev.kind {
                                    EventKind::Put => Some(ev.kv.value.clone()),
                                    EventKind::Delete => None,
                                };
                                recorded_revs
                                    .entry(out.revision)
                                    .or_insert_with(|| (ev.kv.key.clone(), val_opt));
                            }
                        }
                        Some(out.result)
                    };
                    n.applied_index = entry.index;

                    if let Some(op) = n.pending_writes.remove(&entry.index) {
                        let op_res = match (&op.kind, apply_res.as_ref()) {
                            (OpKind::Put { .. }, Some(CommandResult::Put(_))) => OpResult::PutOk,
                            (OpKind::Delete { .. }, Some(CommandResult::DeleteRange(d))) => {
                                OpResult::DeleteOk(d.deleted)
                            }
                            (OpKind::Cas { .. }, Some(CommandResult::Txn(t))) => {
                                OpResult::CasOk(t.succeeded)
                            }
                            _ => OpResult::Indeterminate,
                        };
                        history.push(HistoryEvent {
                            op_id: op.op_id,
                            call_time: op.call_time,
                            return_time: now_ms,
                            kind: op.kind,
                            result: op_res,
                        });
                    }

                    if let Some(pid) = entry.propose_id {
                        if let Some(cc) = curp_clients.get_mut(&pid) {
                            cc.raft_committed = true;
                            if !cc.completed {
                                cc.completed = true;
                                let op_res = match (&cc.kind, apply_res.as_ref()) {
                                    (OpKind::Put { .. }, Some(CommandResult::Put(_))) => {
                                        OpResult::PutOk
                                    }
                                    (
                                        OpKind::Delete { .. },
                                        Some(CommandResult::DeleteRange(d)),
                                    ) => OpResult::DeleteOk(d.deleted),
                                    (OpKind::Cas { .. }, Some(CommandResult::Txn(t))) => {
                                        OpResult::CasOk(t.succeeded)
                                    }
                                    _ => OpResult::PutOk,
                                };
                                history.push(HistoryEvent {
                                    op_id: cc.op_id,
                                    call_time: cc.call_time,
                                    return_time: now_ms,
                                    kind: cc.kind.clone(),
                                    result: op_res,
                                });
                            }
                        }
                    }
                }
            }

            if let Some(ref new_cc) = ready.conf_changed {
                for m in new_cc.members.values() {
                    if m.id > cfg.num_nodes as u64 && !m.is_learner {
                        promoted_ids.insert(m.id);
                    }
                }
            }

            // Resolve ReadIndex barriers (Leader + Follower)
            for (read_id, read_idx) in ready.ready_reads {
                if let Some(op) = n.pending_read_index.remove(&read_id) {
                    n.pending_read_apply.push((read_idx, op));
                }
            }
            for failed_id in ready.failed_reads {
                n.pending_read_index.remove(&failed_id);
            }

            // Complete reads whose required applied_index has been reached
            let applied = n.applied_index;
            let mut still_waiting = Vec::new();
            for (req_idx, op) in n.pending_read_apply.drain(..) {
                if applied >= req_idx {
                    let val = read_key_value(&n.mvcc, op.kind.key());
                    history.push(HistoryEvent {
                        op_id: op.op_id,
                        call_time: op.call_time,
                        return_time: now_ms,
                        kind: op.kind,
                        result: OpResult::GetOk(val),
                    });
                } else {
                    still_waiting.push((req_idx, op));
                }
            }
            n.pending_read_apply = still_waiting;

            // Process CURP 1-RTT FastAcks using exact superquorum over total cluster voters.
            let fast_quorum = kvox_consensus::curp_fast_quorum(cfg.num_nodes);
            for ack in ready.curp_fast_acks {
                if let Some(cc) = curp_clients.get_mut(&ack.id) {
                    if cc.saw_conflict {
                        continue;
                    }
                    if ack.is_leader {
                        cc.leader_fast_ok = true;
                        cc.leader_term = Some(ack.term);
                    } else {
                        cc.witness_terms.insert(n.id, ack.term);
                    }
                    if cc.leader_fast_ok && !cc.fast_quorum_reached {
                        if let Some(lt) = cc.leader_term {
                            let w_ok = cc.witness_terms.values().filter(|&&t| t == lt).count();
                            if 1 + w_ok >= fast_quorum {
                                cc.fast_quorum_reached = true;
                                curp_fast_commits += 1;
                                if cc.is_put_fast_eligible && !cc.completed {
                                    cc.completed = true;
                                    history.push(HistoryEvent {
                                        op_id: cc.op_id,
                                        call_time: cc.call_time,
                                        return_time: now_ms,
                                        kind: cc.kind.clone(),
                                        result: OpResult::PutOk,
                                    });
                                }
                            }
                        }
                    }
                }
            }

            if !n.core.is_leader() {
                if !n.outbound_stream_snaps.is_empty() {
                    let peers_to_clear: Vec<NodeId> =
                        n.outbound_stream_snaps.keys().copied().collect();
                    n.outbound_stream_snaps.clear();
                    for p in peers_to_clear {
                        n.core.mark_snapshot_inflight(p, false);
                    }
                }
                if !n.pending_writes.is_empty() {
                    for (_, op) in n.pending_writes.drain() {
                        history.push(HistoryEvent {
                            op_id: op.op_id,
                            call_time: op.call_time,
                            return_time: u64::MAX,
                            kind: op.kind,
                            result: OpResult::Indeterminate,
                        });
                    }
                    n.pending_read_index.clear();
                }
            } else if cfg.enable_streaming_snapshots {
                // Expire stalled outbound streaming snapshot transfers so leader retries cleanly!
                let stalled: Vec<NodeId> = n
                    .outbound_stream_snaps
                    .iter()
                    .filter(|(_, st)| now_ms.saturating_sub(st.last_activity_ms) > 450)
                    .map(|(&peer, _)| peer)
                    .collect();
                for peer in stalled {
                    n.outbound_stream_snaps.remove(&peer);
                    n.core.mark_snapshot_inflight(peer, false);
                }

                // Initiate async chunked streaming InstallSnapshot for any lagging follower!
                let lagging = n.core.peers_needing_snapshot();
                if !lagging.is_empty() {
                    let snap_idx = n.core.snapshot_index();
                    let snap_term = n.core.term_at(snap_idx).unwrap_or_else(|| n.core.term());
                    let payload = n
                        .disk
                        .portable_snapshot
                        .as_ref()
                        .filter(|(idx, _, _)| *idx == snap_idx)
                        .map(|(_, _, p)| p.clone())
                        .unwrap_or_else(|| {
                            let curp_ids =
                                n.core.collect_curp_ids_for_snapshot(snap_idx, snap_term);
                            let cc = n.core.cluster_config_at(snap_idx);
                            encode_snapshot_envelope_v2(
                                &curp_ids,
                                Some(&cc),
                                &n.mvcc.snapshot_bytes(),
                            )
                        });
                    let lnow = n.local_now_ms(now_ms);
                    for peer in lagging {
                        let sid = next_stream_snap_id;
                        next_stream_snap_id += 1;
                        let end = SIM_STREAM_CHUNK_BYTES.min(payload.len());
                        let chunk = payload.slice(0..end);
                        let is_done = end >= payload.len();
                        n.core.mark_snapshot_inflight(peer, true);
                        n.outbound_stream_snaps.insert(
                            peer,
                            OutboundStreamSnap {
                                snapshot_id: sid,
                                term: n.core.term(),
                                last_included_index: snap_idx,
                                last_included_term: snap_term,
                                payload: payload.clone(),
                                last_activity_ms: now_ms,
                            },
                        );
                        n.core
                            .enqueue_outbound_requiring_hard_state(OutboundMessage {
                                to: peer,
                                msg: RaftMessage::InstallSnapshotChunkReq {
                                    term: n.core.term(),
                                    leader_id: n.id,
                                    snapshot_id: sid,
                                    last_included_index: snap_idx,
                                    last_included_term: snap_term,
                                    offset: 0,
                                    data: chunk,
                                    done: is_done,
                                    send_ms: lnow,
                                },
                            });
                    }
                }
            }

            // Periodic Watch cursor invariant check on every live node!
            if cfg.enable_watch_lease_auth && now_ms % 100 == 0 {
                let comp_rev = n.mvcc.compacted_revision();
                for wc in &mut n.watch_cursors {
                    let kr = KeyRange::from_etcd(wc.key.clone(), wc.range_end.clone());
                    match n.mvcc.events_batch(wc.next_rev, &kr, 64, 256) {
                        Err(MvccError::Compacted(c)) => {
                            if wc.next_rev >= c {
                                return Err(format!(
                                    "seed {}: spurious Watch Compacted({c}) on node {} for next_rev={}",
                                    cfg.seed, n.id, wc.next_rev
                                ));
                            }
                            watch_compacted_caught += 1;
                            wc.next_rev = c;
                        }
                        Ok((scanned_to, cur_rev, batches)) => {
                            if comp_rev > 0 && wc.next_rev < comp_rev {
                                return Err(format!(
                                    "seed {}: Watch events_batch silently returned Ok for compacted rev {} < {comp_rev} on node {}",
                                    cfg.seed, wc.next_rev, n.id
                                ));
                            }
                            if scanned_to > cur_rev {
                                return Err(format!(
                                    "seed {}: Watch scanned_to {scanned_to} > cur_rev {cur_rev} on node {}",
                                    cfg.seed, n.id
                                ));
                            }
                            let mut prev_batch_rev = wc.next_rev - 1;
                            for (rev, evs) in batches {
                                if rev <= prev_batch_rev {
                                    return Err(format!(
                                        "seed {}: Watch revision non-monotonic on node {}: {rev} <= {prev_batch_rev}",
                                        cfg.seed, n.id
                                    ));
                                }
                                prev_batch_rev = rev;
                                for ev in &evs {
                                    if !kr.contains(&ev.kv.key) {
                                        return Err(format!(
                                            "seed {}: Watch delivered out-of-range key {:?} on node {}",
                                            cfg.seed, ev.kv.key, n.id
                                        ));
                                    }
                                }
                                if let Some(expected_all) = recorded_rev_events.get(&rev) {
                                    let expected_filtered: Vec<&(Bytes, EventKind, Bytes)> =
                                        expected_all
                                            .iter()
                                            .filter(|(k, _, _)| kr.contains(k))
                                            .collect();
                                    let got: Vec<(Bytes, EventKind, Bytes)> = evs
                                        .iter()
                                        .map(|e| (e.kv.key.clone(), e.kind, e.kv.value.clone()))
                                        .collect();
                                    let exp_owned: Vec<(Bytes, EventKind, Bytes)> =
                                        expected_filtered.into_iter().cloned().collect();
                                    if got != exp_owned {
                                        return Err(format!(
                                            "seed {}: Watch event mismatch at rev={rev} on node {}: got={got:?} expected={exp_owned:?}",
                                            cfg.seed, n.id
                                        ));
                                    }
                                }
                                watch_events_verified += evs.len();
                                wc.next_rev = rev + 1;
                            }
                            wc.next_rev = wc.next_rev.max(scanned_to + 1);
                        }
                        Err(e) => {
                            return Err(format!(
                                "seed {}: unexpected Watch events_batch error on node {}: {e}",
                                cfg.seed, n.id
                            ));
                        }
                    }
                }
            }

            // Under tight memory budgets, run periodic adaptive pressure relief (0 B spill + PagedIndex flush).
            if cfg.tight_memory_budget_bytes > 0 && now_ms % 100 == 0 {
                let _ = n.mvcc.relieve_memory_pressure(false);
                paged_blocks_peak = paged_blocks_peak.max(n.mvcc.paged_block_count());
            }

            // Live online AES-256-GCM key rotation under chaos:
            // Stage 0 -> Stage 1 ([key-2, key-1] + WAL rotate + defrag + Full V4 snapshot + WAL/Cold GC)
            // Stage 1 -> Stage 2 ([key-2] ONLY once all Raft entries <= applied_index are covered!)
            if cfg.enable_encryption_at_rest
                && now_ms >= cfg.duration_ms / 3
                && n.encryption_stage == 0
                && n.applied_index > 0
            {
                if let Some(enc) = n.encryption.clone() {
                    let rot_cfg = EncryptionConfig::from_aesgcm_keys(
                        vec![dst_key2.clone(), dst_key1.clone()],
                        false,
                    )
                    .map_err(|e| format!("node {} key rotation cfg: {e}", n.id))?;
                    enc.update_config(&rot_cfg)
                        .map_err(|e| format!("node {} key rotation update: {e}", n.id))?;
                    if let Some(ref mut rw) = n.disk.real_wal {
                        rw.rotate_wal()?;
                    }
                    n.mvcc
                        .defragment_rewrite()
                        .map_err(|e| format!("node {} pre-rotation defrag failed: {e}", n.id))?;
                    take_sim_local_snapshot(n, true, &mut snapshots_full, &mut snapshots_delta)?;
                    let _ = n.mvcc.gc_cold_segments();
                    n.encryption_stage = 1;
                    encryption_rotations += 1;
                }
            } else if cfg.enable_encryption_at_rest
                && now_ms >= (cfg.duration_ms * 2) / 3
                && n.encryption_stage == 1
                && n.applied_index >= n.core.last_log_index()
                && n.disk_queue.is_empty()
            {
                if let Some(enc) = n.encryption.clone() {
                    if let Some(ref mut rw) = n.disk.real_wal {
                        rw.rotate_wal()?;
                    }
                    n.mvcc
                        .defragment_rewrite()
                        .map_err(|e| format!("node {} retire-key1 defrag failed: {e}", n.id))?;
                    take_sim_local_snapshot(n, true, &mut snapshots_full, &mut snapshots_delta)?;
                    let _ = n.mvcc.gc_cold_segments();
                    let k2_only = EncryptionConfig::from_aesgcm_keys(vec![dst_key2.clone()], false)
                        .map_err(|e| format!("node {} retire-key1 cfg: {e}", n.id))?;
                    enc.update_config(&k2_only)
                        .map_err(|e| format!("node {} retire-key1 update: {e}", n.id))?;
                    n.encryption_stage = 2;
                    encryption_rotations += 1;
                }
            }

            // Dual-threshold snapshot trigger: `RaftLog` byte ceiling OR staggered entry interval!
            let hit_byte_snap = cfg.enable_snapshots
                && cfg.snapshot_log_bytes_threshold > 0
                && n.applied_index > n.core.snapshot_index()
                && (n.core.log_total_bytes() as u64) >= cfg.snapshot_log_bytes_threshold;
            let snap_interval = if cfg.enable_streaming_snapshots || cfg.use_real_wal {
                12
            } else {
                18
            };
            let snap_roll_mod = if cfg.enable_streaming_snapshots || cfg.use_real_wal {
                60
            } else {
                140
            };
            if hit_byte_snap {
                byte_threshold_snaps += 1;
                let force_full = n.disk.local_base_snapshot.is_none()
                    || n.deltas_since_full >= 3
                    || n.mvcc.should_take_full_snapshot();
                take_sim_local_snapshot(n, force_full, &mut snapshots_full, &mut snapshots_delta)?;
                paged_blocks_peak = paged_blocks_peak.max(n.mvcc.paged_block_count());
            } else if cfg.enable_snapshots
                && n.applied_index >= n.core.snapshot_index() + snap_interval
                && rng.gen_range(0..snap_roll_mod) == 0
            {
                let force_full = n.disk.local_base_snapshot.is_none() || n.deltas_since_full >= 3;
                take_sim_local_snapshot(n, force_full, &mut snapshots_full, &mut snapshots_delta)?;
            } else if cfg.enable_compaction_and_defrag
                && n.applied_index > n.core.snapshot_index()
                && rng.gen_range(0..600) == 0
                && n.mvcc.defragment_rewrite().is_ok()
            {
                defrags_applied += 1;
                take_sim_local_snapshot(n, true, &mut snapshots_full, &mut snapshots_delta)?;
            }
        }

        // 8. Check INVARIANT 1: Election Safety (<= 1 leader per term).
        for n in &nodes {
            if !n.crashed && n.core.role() == Role::Leader {
                let term = n.core.term();
                if let Some(&prev_leader) = leaders_by_term.get(&term) {
                    if prev_leader != n.id {
                        return Err(format!(
                            "seed {}: ELECTION SAFETY VIOLATION in term {term}: nodes {prev_leader} and {} both leaders!",
                            cfg.seed, n.id
                        ));
                    }
                } else {
                    leaders_by_term.insert(term, n.id);
                }
            }
        }

        // 9. Check INVARIANT 2: Log Matching across live nodes.
        for i in 0..nodes.len() {
            if nodes[i].crashed {
                continue;
            }
            for j in (i + 1)..nodes.len() {
                if nodes[j].crashed {
                    continue;
                }
                let start = nodes[i]
                    .core
                    .snapshot_index()
                    .max(nodes[j].core.snapshot_index())
                    + 1;
                let end = nodes[i]
                    .core
                    .last_log_index()
                    .min(nodes[j].core.last_log_index());
                for idx in start..=end {
                    if let (Some(e1), Some(e2)) = (
                        nodes[i].core.log_entry_at(idx),
                        nodes[j].core.log_entry_at(idx),
                    ) {
                        if e1.term == e2.term && e1.data != e2.data {
                            return Err(format!(
                                "seed {}: LOG MATCHING VIOLATION at index {idx} term {}",
                                cfg.seed, e1.term
                            ));
                        }
                    }
                }
            }
        }

        now_ms += 5;
    }

    for n in &mut nodes {
        for (_, op) in n.pending_writes.drain() {
            history.push(HistoryEvent {
                op_id: op.op_id,
                call_time: op.call_time,
                return_time: u64::MAX,
                kind: op.kind,
                result: OpResult::Indeterminate,
            });
        }
    }
    for (pid, cc) in curp_clients {
        if cc.fast_quorum_reached && !cc.raft_committed {
            return Err(format!(
                "seed {}: CURP FAST-QUORUM DURABILITY VIOLATION: pid={pid:?} reached fast quorum \
                 ({:?}) but was LOST and never committed in Raft!",
                cfg.seed, cc.kind
            ));
        }
        if !cc.completed {
            history.push(HistoryEvent {
                op_id: cc.op_id,
                call_time: cc.call_time,
                return_time: u64::MAX,
                kind: cc.kind,
                result: OpResult::Indeterminate,
            });
        }
    }

    // 10. Check INVARIANT 3: State Machine Convergence (latest + EVERY uncompacted historical rev!)
    // When membership changes are enabled, verify convergence across EVERY member present in
    // the active cluster's committed `ClusterConfig` (including newly added/promoted nodes!).
    let active_indices: Vec<usize> = if cfg.enable_membership_changes {
        let leader_opt = nodes
            .iter()
            .find(|n| !n.crashed && n.core.is_leader())
            .or_else(|| {
                nodes
                    .iter()
                    .filter(|n| !n.crashed)
                    .max_by_key(|n| (n.core.commit_index(), n.core.term()))
            });
        let Some(ref_node) = leader_opt else {
            return Err(format!("seed {}: no live active cluster member!", cfg.seed));
        };
        let active_cc = ref_node.core.cluster_config();
        if active_cc.voter_count() < 2 {
            return Err(format!(
                "seed {}: active cluster shrunk below 2 voters ({})",
                cfg.seed,
                active_cc.voter_count()
            ));
        }
        let mut idxs: Vec<usize> = active_cc
            .members
            .keys()
            .filter_map(|id| nodes.iter().position(|n| n.id == *id))
            .collect();
        idxs.sort_unstable();
        if idxs.len() != active_cc.members.len() {
            return Err(format!(
                "seed {}: missing SimNode for active ClusterConfig member",
                cfg.seed
            ));
        }
        idxs
    } else {
        (0..nodes.len()).collect()
    };

    let base_node = &nodes[active_indices[0]];
    let base_commit = base_node.core.commit_index();
    let (base_hash, base_rev, base_comp) = base_node
        .mvcc
        .hash_kv(0)
        .map_err(|e| format!("seed {}: hash_kv failed: {e}", cfg.seed))?;
    for &idx in &active_indices[1..] {
        let n = &nodes[idx];
        if n.applied_index != base_node.applied_index {
            let mut diag = format!(
                "seed {}: nodes did not converge! node {} applied={} commit={} snap={} term={} role={:?}, node {} applied={} commit={} snap={} term={} role={:?}\n",
                cfg.seed,
                base_node.id,
                base_node.applied_index,
                base_node.core.commit_index(),
                base_node.core.snapshot_index(),
                base_node.core.term(),
                base_node.core.role(),
                n.id,
                n.applied_index,
                n.core.commit_index(),
                n.core.snapshot_index(),
                n.core.term(),
                n.core.role(),
            );
            for nd in &nodes {
                diag.push_str(&format!(
                    "  node {}: role={:?} term={} commit={} applied={} last_log={} snap={} crashed={} cfg={:?} prog={:?}\n",
                    nd.id,
                    nd.core.role(),
                    nd.core.term(),
                    nd.core.commit_index(),
                    nd.applied_index,
                    nd.core.last_log_index(),
                    nd.core.snapshot_index(),
                    nd.crashed,
                    nd.core.cluster_config().all_peer_ids(),
                    nd.core.debug_progress()
                ));
            }
            return Err(diag);
        }
        let (h, rev, comp) = n
            .mvcc
            .hash_kv(0)
            .map_err(|e| format!("seed {}: hash_kv failed: {e}", cfg.seed))?;
        if h != base_hash || rev != base_rev || comp != base_comp {
            return Err(format!(
                "seed {}: STATE MACHINE DIVERGENCE! node {} hash={base_hash} rev={base_rev} comp={base_comp}, node {} hash={h} rev={rev} comp={comp}",
                cfg.seed, base_node.id, n.id
            ));
        }
    }

    // Verify cold/hot consistency (64-shard fast point index == ordered BTreeMap+ColdLog) on EVERY active node!
    for &idx in &active_indices {
        let n = &nodes[idx];
        for k in &keys {
            let (_, fast_val) = n
                .mvcc
                .fast_point_read_slice(k)
                .map_err(|e| format!("seed {}: fast_point_read error: {e}", cfg.seed))?;
            let btree_val = read_key_value(&n.mvcc, k);
            if fast_val.map(|kv| kv.value) != btree_val {
                return Err(format!(
                    "seed {}: COLD/HOT SHARD MISMATCH on node {} key {:?}",
                    cfg.seed, n.id, k
                ));
            }
        }
    }

    // Verify historical MVCC read consistency across ALL active nodes for every uncompacted revision!
    let mut historical_revs_verified = 0usize;
    let start_check_rev = base_comp.max(1);
    for rev in start_check_rev..=base_rev {
        let (h0, _, _) = base_node.mvcc.hash_kv(rev).map_err(|e| {
            format!(
                "seed {}: historical hash_kv({rev}) failed on node {}: {e}",
                cfg.seed, base_node.id
            )
        })?;
        for &idx in &active_indices[1..] {
            let n = &nodes[idx];
            let (hn, _, _) = n.mvcc.hash_kv(rev).map_err(|e| {
                format!(
                    "seed {}: historical hash_kv({rev}) failed on node {}: {e}",
                    cfg.seed, n.id
                )
            })?;
            if hn != h0 {
                return Err(format!(
                    "seed {}: HISTORICAL MVCC DIVERGENCE at rev={rev}! node {} hash={h0}, node {} hash={hn}",
                    cfg.seed, base_node.id, n.id
                ));
            }
        }
        if let Some((ref k, ref expected_val)) = recorded_revs.get(&rev) {
            let got = read_key_value_at_rev(&base_node.mvcc, k, rev)?;
            if &got != expected_val {
                return Err(format!(
                    "seed {}: HISTORICAL READ MISMATCH at rev={rev} key={:?}: expected={:?}, got={:?}",
                    cfg.seed, k, expected_val, got
                ));
            }
        }
        historical_revs_verified += 1;
    }

    // Verify Lease & Auth/RBAC convergence across ALL active nodes when enabled!
    if cfg.enable_watch_lease_auth {
        let mut base_leases = base_node.mvcc.list_leases_with_remaining();
        base_leases.sort_unstable();
        let base_auth_enabled = base_node.mvcc.is_auth_enabled();
        let base_auth_rev = base_node.mvcc.auth_revision();
        let base_alice_k0_r = base_node
            .mvcc
            .auth_is_range_permitted("alice", b"k0", b"", false);
        let base_alice_k0_w = base_node
            .mvcc
            .auth_is_range_permitted("alice", b"k0", b"", true);
        let base_alice_all_r = base_node
            .mvcc
            .auth_is_range_permitted("alice", b"", b"\0", false);
        let base_obs_all_r = base_node
            .mvcc
            .auth_is_range_permitted("observer", b"", b"\0", false);
        let base_obs_k0_w = base_node
            .mvcc
            .auth_is_range_permitted("observer", b"k0", b"", true);

        if base_auth_enabled {
            // Permanent RBAC safety assertions:
            // - alice (reader on ["k", "l")) can read k0, MUST NOT write k0, MUST NOT Watch("", "\0")!
            // - observer (all-ro on ["", "\0")) can read ("", "\0"), MUST NOT write k0!
            if !base_alice_k0_r || base_alice_k0_w || base_alice_all_r {
                return Err(format!(
                    "seed {}: AUTH RBAC INVARIANT VIOLATION for alice (k0_r={base_alice_k0_r}, k0_w={base_alice_k0_w}, all_r={base_alice_all_r})",
                    cfg.seed
                ));
            }
            if !base_obs_all_r || base_obs_k0_w {
                return Err(format!(
                    "seed {}: AUTH RBAC INVARIANT VIOLATION for observer (all_r={base_obs_all_r}, k0_w={base_obs_k0_w})",
                    cfg.seed
                ));
            }
        }

        for &idx in &active_indices[1..] {
            let n = &nodes[idx];
            let mut n_leases = n.mvcc.list_leases_with_remaining();
            n_leases.sort_unstable();
            if n_leases != base_leases {
                return Err(format!(
                    "seed {}: LEASE STATE DIVERGENCE! node {} leases={base_leases:?} vs node {} leases={n_leases:?}",
                    cfg.seed, base_node.id, n.id
                ));
            }
            if n.mvcc.is_auth_enabled() != base_auth_enabled
                || n.mvcc.auth_revision() != base_auth_rev
                || n.mvcc.auth_is_range_permitted("alice", b"k0", b"", false) != base_alice_k0_r
                || n.mvcc.auth_is_range_permitted("alice", b"", b"\0", false) != base_alice_all_r
                || n.mvcc
                    .auth_is_range_permitted("observer", b"", b"\0", false)
                    != base_obs_all_r
            {
                return Err(format!(
                    "seed {}: AUTH/RBAC STATE DIVERGENCE between node {} and node {}",
                    cfg.seed, base_node.id, n.id
                ));
            }
        }
    }

    // 11. Check INVARIANT 4: Strict Linearizability over the entire concurrent fault history!
    if let Err(v) = check_linearizable(&history) {
        let mut diag = format!("seed {}: {}\n", cfg.seed, v.message);
        let mut key_ops: Vec<&HistoryEvent> =
            history.iter().filter(|e| e.kind.key() == &v.key).collect();
        key_ops.sort_by_key(|e| (e.call_time, e.return_time, e.op_id));
        for e in key_ops {
            diag.push_str(&format!(
                "  op={} [{}..={}] {:?} => {:?}\n",
                e.op_id, e.call_time, e.return_time, e.kind, e.result
            ));
        }
        return Err(diag);
    }

    // 11b. Encryption-at-Rest final verification:
    //      - Ensure every active node completes full rotation to [dst-key-v2] ONLY (dropping key-1),
    //      - Binary-scan ALL .wal, .snap, and MemColdLog raw segments for 0 plaintext leaks,
    //      - Adversarially flip 1 ciphertext bit (+ recomputed CRC) & drop key -> fail-closed,
    //      - Crash & restart EVERY node on [dst-key-v2] ONLY and confirm identical KV hash!
    if cfg.enable_encryption_at_rest {
        let k2_only = EncryptionConfig::from_aesgcm_keys(vec![dst_key2.clone()], false)
            .map_err(|e| format!("final k2-only cfg: {e}"))?;
        let k2_with_k1 =
            EncryptionConfig::from_aesgcm_keys(vec![dst_key2.clone(), dst_key1.clone()], false)
                .map_err(|e| format!("final k2+k1 cfg: {e}"))?;
        let secret_probe = b"val-00";
        for &idx in &active_indices {
            let n = &mut nodes[idx];
            if n.encryption_stage < 2 {
                if let Some(enc) = n.encryption.clone() {
                    if n.encryption_stage == 0 {
                        enc.update_config(&k2_with_k1)
                            .map_err(|e| format!("final rot stage1 node {}: {e}", n.id))?;
                    }
                    if let Some(ref mut rw) = n.disk.real_wal {
                        rw.rotate_wal()?;
                    }
                    n.mvcc
                        .defragment_rewrite()
                        .map_err(|e| format!("final rot defrag node {}: {e}", n.id))?;
                    take_sim_local_snapshot(n, true, &mut snapshots_full, &mut snapshots_delta)?;
                    let _ = n.mvcc.gc_cold_segments();
                    enc.update_config(&k2_only)
                        .map_err(|e| format!("final rot stage2 node {}: {e}", n.id))?;
                    n.encryption_stage = 2;
                    encryption_rotations += 1;
                }
            }
            if let Some(ref rw) = n.disk.real_wal {
                rw.scan_disk_zero_plaintext(secret_probe)?;
                ciphertext_bitflips_rejected += rw.verify_adversarial_tamper_rejected()?;
            }
            for (seg_id, raw) in n.cold.snapshot_raw_segments() {
                if raw.windows(secret_probe.len()).any(|w| w == secret_probe) {
                    return Err(format!(
                        "seed {}: SECURITY VIOLATION: plaintext value leaked into encrypted MemColdLog seg {seg_id} on node {}",
                        cfg.seed, n.id
                    ));
                }
            }
            // Full cold restart on [dst-key-v2] ONLY (old key-1 deleted!), restoring BOTH the
            // encrypted V4 snapshot AND replaying all post-snapshot encrypted WAL entries up to
            // `base_commit`, proving 100% recovery without key-1!
            let mut dummy_hist = Vec::new();
            n.crash(cfg.duration_ms + 5000, &mut dummy_hist, false);
            n.restart(cfg.duration_ms + 5000)?;
            let post_snap_idx = n.applied_index;
            if let Some(ref mut rw) = n.disk.real_wal {
                let (_, _, recovered_entries, _) = rw.reopen_and_recover(n.id)?;
                for e in recovered_entries {
                    if e.index > post_snap_idx
                        && e.index <= base_commit
                        && e.entry_type == EntryType::Normal
                        && !e.data.is_empty()
                    {
                        if let Ok(cmd) = StateMachineCommand::decode(e.data) {
                            let _ = n.mvcc.apply(&cmd);
                        }
                    }
                }
            }
            let (post_hash, _, _) = n.mvcc.hash_kv(0).map_err(|e| {
                format!("post-rotation restart hash_kv failed on node {}: {e}", n.id)
            })?;
            if post_hash != base_hash {
                return Err(format!(
                    "seed {}: post-key-rotation restart hash mismatch on node {}: expected {base_hash}, got {post_hash}",
                    cfg.seed, n.id
                ));
            }
        }
    }

    let completed_ops = history
        .iter()
        .filter(|e| e.result != OpResult::Indeterminate)
        .count();

    let lease_degradations: u64 = nodes
        .iter()
        .map(|n| n.core.lease_degradations_total())
        .sum();
    let mut real_wal_segments_purged = 0usize;
    let mut real_wal_torn_tails = 0usize;
    for n in &nodes {
        paged_blocks_peak = paged_blocks_peak.max(n.mvcc.paged_block_count());
        if let Some(ref rw) = n.disk.real_wal {
            real_wal_segments_purged += rw.segments_purged;
            real_wal_torn_tails += rw.torn_tails_injected;
        }
    }

    Ok(SimReport {
        seed: cfg.seed,
        total_ops: history.len(),
        completed_ops,
        curp_fast_commits,
        curp_delete_ops,
        curp_txn_ops,
        lease_reads,
        read_index_reads,
        follower_read_index_reads,
        elections_observed: leaders_by_term.len() as u64,
        partitions_injected,
        crashes_injected,
        snapshots_full,
        snapshots_delta,
        streaming_snapshots_completed,
        real_wal_segments_purged,
        real_wal_torn_tails,
        byte_threshold_snaps,
        paged_blocks_peak,
        lease_degradations,
        compactions_applied,
        defrags_applied,
        nospace_rejections,
        conf_changes_proposed,
        learners_promoted: promoted_ids.len(),
        move_leaders_triggered,
        mid_conf_crashes,
        enospc_injected,
        clock_jumps_injected,
        follower_clock_jumps,
        watch_events_verified,
        watch_compacted_caught,
        leases_exercised,
        auth_ops_exercised,
        historical_revs_verified,
        encryption_rotations,
        ciphertext_bitflips_rejected,
        final_commit_index: base_commit,
        final_kv_hash: base_hash,
    })
}

fn take_sim_local_snapshot(
    n: &mut SimNode,
    force_full: bool,
    snapshots_full: &mut usize,
    snapshots_delta: &mut usize,
) -> Result<(), String> {
    let snap_idx = n.applied_index;
    if !force_full && snap_idx <= n.core.snapshot_index() {
        return Ok(());
    }
    let snap_term = n.core.term_at(snap_idx).unwrap_or_else(|| n.core.term());
    let is_full =
        force_full || n.disk.local_base_snapshot.is_none() || n.mvcc.should_take_full_snapshot();
    let use_streaming = n.mvcc_cfg.memory_budget_bytes > 0 || n.use_streaming_snapshots;
    let (local_data, ref_segs) = if is_full {
        if use_streaming {
            let mut buf = Vec::new();
            let (_rev, segs) = n
                .mvcc
                .stream_local_full(&mut buf)
                .map_err(|e| format!("node {} streaming local full snap failed: {e}", n.id))?;
            (Bytes::from(buf), segs)
        } else {
            let cap = n
                .mvcc
                .snapshot_local_full()
                .map_err(|e| format!("node {} local full snap failed: {e}", n.id))?;
            (cap.data, cap.referenced_cold_segs)
        }
    } else {
        let cap = n
            .mvcc
            .snapshot_local_delta()
            .map_err(|e| format!("node {} local delta snap failed: {e}", n.id))?;
        (cap.data, cap.referenced_cold_segs)
    };

    let curp_ids = n.core.collect_curp_ids_for_snapshot(snap_idx, snap_term);
    let cluster_cfg = n.core.cluster_config_at(snap_idx);
    let portable_app = if use_streaming {
        let mut buf = Vec::new();
        n.mvcc
            .stream_portable_snapshot(&mut buf)
            .map_err(|e| format!("node {} streaming portable snap failed: {e}", n.id))?;
        Bytes::from(buf)
    } else {
        n.mvcc.snapshot_bytes()
    };
    let portable_env = if n.use_streaming_snapshots {
        let env = encode_snapshot_envelope_v2(&curp_ids, Some(&cluster_cfg), &portable_app);
        if snap_idx > n.core.snapshot_index() {
            n.core.compact_log_only(snap_idx);
        }
        n.core.clear_cached_snapshot();
        env
    } else if snap_idx > n.core.snapshot_index() {
        match n
            .core
            .install_local_snapshot(snap_idx, portable_app.clone())
        {
            Some(env) => env,
            None => encode_snapshot_envelope_v2(&curp_ids, Some(&cluster_cfg), &portable_app),
        }
    } else {
        let env = encode_snapshot_envelope_v2(&curp_ids, Some(&cluster_cfg), &portable_app);
        n.core.set_snapshot_blob(snap_idx, snap_term, env.clone());
        env
    };
    let (env_pids, env_cc, _) = decode_snapshot_envelope_v2(&portable_env);
    let local_env = encode_snapshot_envelope_v2(
        &env_pids,
        env_cc.as_ref().or(Some(&cluster_cfg)),
        &local_data,
    );
    let base_snap_idx = n
        .disk
        .local_base_snapshot
        .as_ref()
        .map_or(0, |(i, _, _)| *i);
    if is_full {
        if let Some(ref rw) = n.disk.real_wal {
            rw.save_encrypted_snapshot(&Snapshot::full(snap_idx, snap_term, local_env.clone()))?;
        }
        n.disk.local_base_snapshot = Some((snap_idx, snap_term, local_env));
        n.disk.local_deltas.clear();
        n.deltas_since_full = 0;
        *snapshots_full += 1;
    } else {
        if let Some(ref rw) = n.disk.real_wal {
            rw.save_encrypted_snapshot(&Snapshot::delta(
                snap_idx,
                snap_term,
                base_snap_idx,
                local_env.clone(),
            ))?;
        }
        n.disk.local_deltas.push((snap_idx, snap_term, local_env));
        n.deltas_since_full += 1;
        *snapshots_delta += 1;
    }
    n.disk.portable_snapshot = Some((snap_idx, snap_term, portable_env));
    n.disk.entries = n.disk.entries.split_off(&(snap_idx + 1));
    if let Some(ref mut rw) = n.disk.real_wal {
        rw.purge_before(snap_idx)?;
    }
    // Updating pins triggers deferred GC of all obsolete pre-defrag/compacted cold segments!
    n.mvcc.set_pinned_snapshot_segs(ref_segs);
    Ok(())
}

fn make_sim_value(prefix: &str, op_id: u64, large: bool, large_value_bytes: usize) -> Bytes {
    if large_value_bytes > 0 {
        let mut s = format!("{prefix}-big-{op_id:06}-");
        if s.len() < large_value_bytes {
            let pad_ch = (b'A' + (op_id % 26) as u8) as char;
            let need = large_value_bytes - s.len();
            for _ in 0..need {
                s.push(pad_ch);
            }
        }
        Bytes::from(s)
    } else if large {
        // Exceeds 48B threshold to exercise cold ValueLog spilling & CRC32C reads!
        Bytes::from(format!("{prefix}-cold-{op_id:06}-{}", "X".repeat(64)))
    } else {
        Bytes::from(format!("{prefix}-{op_id}"))
    }
}

fn read_key_value(mvcc: &MvccStore, key: &Bytes) -> Option<Bytes> {
    read_key_value_at_rev(mvcc, key, 0).ok().flatten()
}

fn read_key_value_at_rev(
    mvcc: &MvccStore,
    key: &Bytes,
    revision: i64,
) -> Result<Option<Bytes>, String> {
    let out = mvcc
        .range(&RangeCmd {
            key: key.clone(),
            range_end: Bytes::new(),
            limit: 0,
            revision,
            sort_order: 0,
            sort_target: 0,
            keys_only: false,
            count_only: false,
            min_mod_revision: 0,
            max_mod_revision: 0,
            min_create_revision: 0,
            max_create_revision: 0,
        })
        .map_err(|e| format!("range rev={revision} failed: {e}"))?;
    Ok(out.kvs.first().map(|kv| kv.value.clone()))
}

#[allow(dead_code)]
fn _ensure_key_range_linked(_r: KeyRange) {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Permanent regression test for DST seed 6: CURP spec_pool resurrection after
    /// snapshot compaction + witness crash/partition + re-election.
    #[test]
    fn regression_seed_6_curp_snapshot_no_resurrection() {
        let rep = run_simulation(SimConfig::default_for_seed(6))
            .unwrap_or_else(|err| panic!("regression seed 6 failed: {err}"));
        assert!(rep.completed_ops > 50);
    }

    /// Permanent regression test for DST seed 56: pipelined empty heartbeat on follower
    /// must never acknowledge `match_index > persisted_index` before WAL fsync completes.
    #[test]
    fn regression_seed_56_follower_heartbeat_never_acks_unpersisted() {
        let rep = run_simulation(SimConfig::default_for_seed(56))
            .unwrap_or_else(|err| panic!("regression seed 56 failed: {err}"));
        assert!(rep.completed_ops > 50);
    }

    /// Permanent regression test for DST seed 16: Compact landing inside an earlier cold
    /// history chunk while later cold chunks remain must preserve strict `cold_chunks < hot` order.
    #[test]
    fn regression_seed_16_compact_boundary_cold_chunk_ordering() {
        let rep = run_simulation(SimConfig::default_for_seed(16))
            .unwrap_or_else(|err| panic!("regression seed 16 failed: {err}"));
        assert!(rep.historical_revs_verified > 0);
    }

    /// Permanent regression test for DST seed 1009: crash-atomic Defragment must keep
    /// pre-defrag cold segments until post-defrag snapshot commits, even at unchanged applied_index.
    #[test]
    fn regression_seed_1009_defrag_crash_atomic_snapshot_pin() {
        let mut cfg = SimConfig::default_for_seed(1009);
        cfg.enable_quota_alarm_checks = true;
        cfg.quota_backend_bytes = 2500;
        cfg.duration_ms = 12_000;
        let rep =
            run_simulation(cfg).unwrap_or_else(|err| panic!("regression seed 1009 failed: {err}"));
        assert!(rep.defrags_applied > 0);
    }

    /// Permanent regression test for DST seed 2007: a newly promoted learner whose local
    /// committed config still lags behind its own `PromoteLearner` must still grant
    /// PreVote/RequestVote so a 2-voter cluster after leader self-removal cannot livelock.
    #[test]
    fn regression_seed_2007_promoted_learner_grants_vote_before_commit() {
        let mut cfg = SimConfig::default_for_seed(2007);
        cfg.duration_ms = 15_000;
        cfg.enable_curp_ops = false;
        cfg.enable_membership_changes = true;
        cfg.enable_move_leader = true;
        let rep =
            run_simulation(cfg).unwrap_or_else(|err| panic!("regression seed 2007 failed: {err}"));
        assert!(rep.completed_ops > 0);
    }

    /// Deterministic test verifying `ENOSPC` disk-full persist failures + `NOSPACE` quota
    /// alarm activation, Compact + Defragment space reclamation, and full cluster convergence!
    #[test]
    fn dst_150_seeds_enospc_and_quota_recovery() {
        let mut total_enospc = 0usize;
        let mut total_enospc_ops = 0usize;
        for seed in 3001..=3100u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.enable_enospc = true;
            cfg.duration_ms = 11_000;
            let rep = run_simulation(cfg)
                .unwrap_or_else(|err| panic!("ENOSPC DST seed {seed} failed: {err}"));
            assert!(rep.completed_ops > 0, "ENOSPC seed {seed} made 0 progress");
            total_enospc += rep.enospc_injected;
            total_enospc_ops += rep.completed_ops;
        }

        let mut total_rejections = 0usize;
        let mut total_defrags = 0usize;
        for seed in 1001..=1050u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.enable_quota_alarm_checks = true;
            cfg.quota_backend_bytes = 2500;
            cfg.duration_ms = 12_000;
            let rep = run_simulation(cfg)
                .unwrap_or_else(|err| panic!("quota DST seed {seed} failed: {err}"));
            total_rejections += rep.nospace_rejections;
            total_defrags += rep.defrags_applied;
        }
        println!(
            "ENOSPC+QUOTA DST PASSED 150/150 seeds! enospc_injected={total_enospc}, \
             enospc_ops={total_enospc_ops}, nospace_rejections={total_rejections}, defrags={total_defrags}"
        );
        assert!(total_enospc > 100, "expected >=100 ENOSPC fault injections");
        assert!(
            total_rejections > 0,
            "expected NOSPACE quota rejections across 50 quota seeds"
        );
        assert!(
            total_defrags > 0,
            "expected defragment recoveries across 50 quota seeds"
        );
    }

    /// 250 randomized seeds verifying dynamic Raft membership replacement
    /// (`RemoveNode -> AddNode Learner -> Snapshot/Log Sync -> PromoteLearner`),
    /// smooth leadership transfer (`MoveLeader`), and deliberate mid-ConfChange crashes
    /// on Leaders and newly added Learners!
    #[test]
    fn dst_250_seeds_membership_change_move_leader_and_mid_conf_crashes() {
        let mut total_ops = 0usize;
        let mut total_conf = 0usize;
        let mut total_promoted = 0usize;
        let mut total_moves = 0usize;
        let mut total_mid_crashes = 0usize;
        let mut total_snaps = 0usize;

        for seed in 2001..=2250u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.duration_ms = 15_000;
            cfg.enable_curp_ops = false;
            cfg.enable_membership_changes = true;
            cfg.enable_move_leader = true;
            let rep = run_simulation(cfg)
                .unwrap_or_else(|err| panic!("MEMBERSHIP DST seed {seed} failed: {err}"));
            assert!(
                rep.completed_ops > 0,
                "membership seed {seed} made zero progress"
            );
            total_ops += rep.completed_ops;
            total_conf += rep.conf_changes_proposed;
            total_promoted += rep.learners_promoted;
            total_moves += rep.move_leaders_triggered;
            total_mid_crashes += rep.mid_conf_crashes;
            total_snaps += rep.snapshots_full + rep.snapshots_delta;
        }

        println!(
            "MEMBERSHIP+MOVE_LEADER DST PASSED 250/250 seeds! completed_ops={total_ops}, \
             conf_changes={total_conf}, learners_promoted={total_promoted}, \
             move_leaders={total_moves}, mid_conf_crashes={total_mid_crashes}, snaps={total_snaps}"
        );
        assert!(total_conf > 400);
        assert!(total_promoted > 50);
        assert!(total_moves > 200);
        assert!(total_mid_crashes > 100);
    }

    /// 120 randomized seeds verifying resilience against sudden forward/backward clock jumps
    /// and extreme unbounded clock drift (0.5x..2.0x):
    /// - 60 seeds: Leader forward pauses & backward jumps + ±2.5% drift with `lease_read = true`
    /// - 60 seeds: Unbounded 0.5x..2.0x drift + arbitrary jumps on ANY node with `lease_read = false`
    #[test]
    fn dst_120_seeds_extreme_clock_jumps_and_drift() {
        let mut total_jumps = 0usize;
        let mut total_lease_ops = 0usize;
        for seed in 4001..=4060u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.duration_ms = 12_000;
            cfg.enable_clock_jumps = true;
            cfg.lease_read_enabled = true;
            let rep = run_simulation(cfg)
                .unwrap_or_else(|err| panic!("LEADER CLOCK-JUMP DST seed {seed} failed: {err}"));
            assert!(rep.completed_ops > 0);
            total_jumps += rep.clock_jumps_injected;
            total_lease_ops += rep.completed_ops;
        }

        let mut total_extreme_jumps = 0usize;
        let mut total_extreme_ops = 0usize;
        for seed in 4061..=4120u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.duration_ms = 12_000;
            cfg.enable_clock_jumps = true;
            cfg.extreme_clock_drift = true;
            cfg.lease_read_enabled = false;
            let rep = run_simulation(cfg)
                .unwrap_or_else(|err| panic!("EXTREME CLOCK-DRIFT DST seed {seed} failed: {err}"));
            assert!(rep.completed_ops > 0);
            total_extreme_jumps += rep.clock_jumps_injected;
            total_extreme_ops += rep.completed_ops;
        }

        println!(
            "CLOCK-JUMP+EXTREME-DRIFT DST PASSED 120/120 seeds! leader_jumps={total_jumps}, \
             lease_ops={total_lease_ops}, extreme_jumps={total_extreme_jumps}, extreme_ops={total_extreme_ops}"
        );
        assert!(total_jumps > 200);
        assert!(total_extreme_jumps > 200);
    }

    /// 50 randomized seeds injecting real single-bit flips across WAL segments, Full/Delta
    /// Snapshots, and closed ColdLog segments on disk — asserting startup ALWAYS refuses
    /// corrupted storage with a checksum/corruption error.
    #[test]
    fn dst_50_seeds_silent_bitrot_checksum_refusal() {
        use kvox_storage::{
            ColdBackend, ColdLogConfig, DiskColdLog, Snapshot, SnapshotStore, SyncMode, Wal,
            WalConfig, WalEntry, WalRecord,
        };
        use std::fs;

        let mut wal_caught = 0usize;
        let mut snap_caught = 0usize;
        let mut cold_caught = 0usize;

        for seed in 5001..=5050u64 {
            let mut rng = SmallRng::seed_from_u64(seed);
            let dir = tempfile::tempdir().expect("tempdir");

            // 1. WAL mid-segment bit-rot
            let wal_dir = dir.path().join("wal");
            {
                let mut wcfg = WalConfig::new(wal_dir.clone(), SyncMode::None);
                wcfg.segment_size = 64 * 1024;
                let (mut wal, _) = Wal::open(wcfg).expect("open wal");
                for idx in 1..=6u64 {
                    let payload = vec![(idx as u8).wrapping_mul(37); 128];
                    wal.append_batch(&[WalRecord::EntryBatch(vec![WalEntry {
                        index: idx,
                        term: 1,
                        data: Bytes::from(payload),
                    }])])
                    .expect("append wal");
                }
            }
            let seg_path = wal_dir.join("00000000000000000001.wal");
            let mut raw = fs::read(&seg_path).expect("read wal seg");
            // Flip a random bit strictly inside the earlier frames (before the final frame).
            let flip_off = rng.gen_range(8..250);
            let flip_bit = 1u8 << rng.gen_range(0..8);
            raw[flip_off] ^= flip_bit;
            fs::write(&seg_path, &raw).expect("write corrupt wal");
            let mut wcfg = WalConfig::new(wal_dir, SyncMode::None);
            wcfg.segment_size = 64 * 1024;
            assert!(
                Wal::open(wcfg).is_err(),
                "seed {seed}: WAL failed to detect bit-rot at offset {flip_off}"
            );
            wal_caught += 1;

            // 2. SnapshotStore full & delta bit-rot
            let snap_dir = dir.path().join("snap");
            let ss = SnapshotStore::open(snap_dir.clone(), SyncMode::None).expect("open ss");
            let full_data = vec![0xA5u8; 512];
            let full_path = ss
                .save(&Snapshot::full(10, 1, Bytes::from(full_data)))
                .expect("save full");
            let delta_data = vec![0x5Au8; 256];
            let delta_path = ss
                .save(&Snapshot::delta(15, 1, 10, Bytes::from(delta_data)))
                .expect("save delta");
            let target_path = if rng.gen_bool(0.5) {
                full_path
            } else {
                delta_path
            };
            let mut sraw = fs::read(&target_path).expect("read snap");
            let s_off = rng.gen_range(0..sraw.len());
            sraw[s_off] ^= 1u8 << rng.gen_range(0..8);
            fs::write(&target_path, &sraw).expect("write corrupt snap");
            assert!(
                ss.load_latest_chain().is_err(),
                "seed {seed}: SnapshotStore failed to detect bit-rot at offset {s_off}"
            );
            snap_caught += 1;

            // 3. Closed DiskColdLog segment bit-rot
            let cold_dir = dir.path().join("cold");
            {
                let mut ccfg = ColdLogConfig::new(cold_dir.clone(), SyncMode::None);
                ccfg.segment_bytes = 512;
                let clog = DiskColdLog::open(ccfg).expect("open cold");
                for i in 0..8u8 {
                    let payload = vec![i.wrapping_add(11); 200];
                    clog.append(&payload).expect("append cold");
                }
                clog.sync().expect("sync cold");
            }
            let mut vlog_files: Vec<_> = fs::read_dir(&cold_dir)
                .expect("read cold dir")
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("vlog"))
                .collect();
            vlog_files.sort();
            assert!(
                vlog_files.len() >= 2,
                "seed {seed}: expected >=2 cold vlog segments, got {}",
                vlog_files.len()
            );
            let closed_seg = &vlog_files[0];
            let mut craw = fs::read(closed_seg).expect("read closed vlog");
            let c_off = rng.gen_range(0..craw.len());
            craw[c_off] ^= 1u8 << rng.gen_range(0..8);
            fs::write(closed_seg, &craw).expect("write corrupt vlog");
            let mut ccfg = ColdLogConfig::new(cold_dir, SyncMode::None);
            ccfg.segment_bytes = 512;
            assert!(
                DiskColdLog::open(ccfg).is_err(),
                "seed {seed}: DiskColdLog failed to detect bit-rot in closed segment at offset {c_off}"
            );
            cold_caught += 1;
        }

        println!(
            "BIT-ROT CHECKSUM REFUSAL DST PASSED 50/50 seeds! wal_caught={wal_caught}, \
             snap_caught={snap_caught}, cold_caught={cold_caught}"
        );
    }

    #[test]
    fn dst_500_seeds_fault_injection_cold_tier_and_linearizability() {
        let mut total_ops = 0usize;
        let mut total_curp_fast = 0usize;
        let mut total_lease_reads = 0usize;
        let mut total_partitions = 0usize;
        let mut total_crashes = 0usize;
        let mut total_snaps_full = 0usize;
        let mut total_snaps_delta = 0usize;
        let mut total_compacts = 0usize;
        let mut total_defrags = 0usize;
        let mut total_hist_revs = 0usize;

        for seed in 1..=500u64 {
            let cfg = SimConfig::default_for_seed(seed);
            let rep = run_simulation(cfg).unwrap_or_else(|err| panic!("DST FAILED: {err}"));
            assert!(
                rep.completed_ops > 0,
                "seed {seed} made zero progress (completed_ops == 0)"
            );
            total_ops += rep.completed_ops;
            total_curp_fast += rep.curp_fast_commits;
            total_lease_reads += rep.lease_reads;
            total_partitions += rep.partitions_injected;
            total_crashes += rep.crashes_injected;
            total_snaps_full += rep.snapshots_full;
            total_snaps_delta += rep.snapshots_delta;
            total_compacts += rep.compactions_applied;
            total_defrags += rep.defrags_applied;
            total_hist_revs += rep.historical_revs_verified;
        }

        println!(
            "DST PASSED 500/500 seeds! completed_ops={total_ops}, curp_fast_commits={total_curp_fast}, \
             lease_reads={total_lease_reads}, partitions={total_partitions}, crashes={total_crashes}, \
             full_snaps={total_snaps_full}, delta_snaps={total_snaps_delta}, compacts={total_compacts}, \
             defrags={total_defrags}, hist_revs_verified={total_hist_revs}"
        );
        assert!(total_curp_fast > 150);
        assert!(total_lease_reads > 1500);
        assert!(total_partitions > 150);
        assert!(total_crashes > 120);
        assert!(total_snaps_full > 150);
        assert!(total_snaps_delta > 150);
        assert!(total_compacts > 150);
        assert!(total_defrags > 80);
        assert!(total_hist_revs > 1500);
    }

    /// 75 randomized seeds exercising v0.6.0 `RaftLog` byte-threshold snapshots with large values,
    /// tight `memory_budget_bytes` forcing 0 B value spill + `PagedIndex` SST runs + bounded
    /// `point_shards` evictions + streaming `MVC3`/`MVCS` snapshots across crashes & restarts!
    #[test]
    fn dst_75_seeds_large_value_byte_threshold_snap_and_paged_index_pressure() {
        let mut total_ops = 0usize;
        let mut total_byte_snaps = 0usize;
        let mut total_paged_peak = 0usize;
        let mut total_crashes = 0usize;
        let mut total_defrags = 0usize;
        let mut total_hist = 0usize;

        for seed in 6001..=6075u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.duration_ms = 12_000;
            cfg.large_value_bytes = 2_048;
            cfg.snapshot_log_bytes_threshold = 24 * 1024;
            cfg.tight_memory_budget_bytes = 64 * 1024;
            let rep = run_simulation(cfg)
                .unwrap_or_else(|err| panic!("PAGED+BYTESNAP DST seed {seed} failed: {err}"));
            assert!(
                rep.completed_ops > 0,
                "paged/bytesnap seed {seed} made zero progress"
            );
            total_ops += rep.completed_ops;
            total_byte_snaps += rep.byte_threshold_snaps;
            total_paged_peak += rep.paged_blocks_peak;
            total_crashes += rep.crashes_injected;
            total_defrags += rep.defrags_applied;
            total_hist += rep.historical_revs_verified;
        }

        println!(
            "PAGED-INDEX+BYTE-SNAP DST PASSED 75/75 seeds! completed_ops={total_ops}, \
             byte_threshold_snaps={total_byte_snaps}, paged_blocks_sum={total_paged_peak}, \
             crashes={total_crashes}, defrags={total_defrags}, hist_revs={total_hist}"
        );
        assert!(total_byte_snaps > 100);
        assert!(total_paged_peak > 75);
        assert!(total_crashes > 30);
    }

    /// 75 randomized seeds exercising v0.6.0 zero-config Adaptive `LeaseRead` Clock Health Self-Check
    /// under extreme 0.5x..2.0x inter-node clock drift + sudden clock jumps WITH `lease_read = true`:
    /// verifies automatic degradation to Batched `ReadIndex` with **0 linearizability violations**!
    #[test]
    fn dst_75_seeds_adaptive_lease_read_clock_drift_auto_degrade_linearizability() {
        let mut total_ops = 0usize;
        let mut total_degradations = 0u64;
        let mut total_read_index = 0usize;
        let mut total_jumps = 0usize;

        for seed in 7001..=7075u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.duration_ms = 12_000;
            cfg.extreme_clock_drift = true;
            cfg.enable_clock_jumps = true;
            cfg.lease_read_enabled = true; // MUST stay linearizable via zero-config auto-degrade!
            let rep = run_simulation(cfg).unwrap_or_else(|err| {
                panic!("ADAPTIVE LEASE-READ DRIFT DST seed {seed} failed: {err}")
            });
            assert!(rep.completed_ops > 0);
            total_ops += rep.completed_ops;
            total_degradations += rep.lease_degradations;
            total_read_index += rep.read_index_reads;
            total_jumps += rep.clock_jumps_injected;
        }

        println!(
            "ADAPTIVE LEASE-READ DRIFT DST PASSED 75/75 seeds! completed_ops={total_ops}, \
             lease_degradations={total_degradations}, read_index_fallbacks={total_read_index}, \
             clock_jumps={total_jumps}"
        );
        assert!(total_degradations > 50);
        assert!(total_read_index > 100);
    }

    /// 50 randomized seeds combining tight memory budget (`PagedIndex` + memory redline `NOSPACE`),
    /// large values, `Compact`, `Defragment` self-healing, partitions, and crashes!
    #[test]
    fn regression_seed_3028_install_snapshot_enospc_persisted_index() {
        let mut cfg = SimConfig::default_for_seed(3028);
        cfg.duration_ms = 12_000;
        cfg.enable_enospc = true;
        cfg.enable_quota_alarm_checks = true;
        cfg.quota_backend_bytes = 2_048;
        let rep =
            run_simulation(cfg).unwrap_or_else(|err| panic!("regression seed 3028 failed: {err}"));
        assert!(rep.completed_ops > 0);
    }

    #[test]
    fn dst_50_seeds_combined_memory_redline_nospace_paged_crash_recovery() {
        let mut total_ops = 0usize;
        let mut total_nospace = 0usize;
        let mut total_defrags = 0usize;
        let mut total_paged = 0usize;

        for seed in 8001..=8050u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.duration_ms = 12_000;
            cfg.large_value_bytes = 1_536;
            cfg.snapshot_log_bytes_threshold = 20 * 1024;
            cfg.tight_memory_budget_bytes = 16 * 1024;
            cfg.enable_quota_alarm_checks = true;
            cfg.quota_backend_bytes = 32 * 1024;
            let rep = run_simulation(cfg)
                .unwrap_or_else(|err| panic!("COMBINED MEM-REDLINE DST seed {seed} failed: {err}"));
            assert!(rep.completed_ops > 0);
            total_ops += rep.completed_ops;
            total_nospace += rep.nospace_rejections;
            total_defrags += rep.defrags_applied;
            total_paged += rep.paged_blocks_peak;
        }

        println!(
            "COMBINED MEM-REDLINE+PAGED DST PASSED 50/50 seeds! completed_ops={total_ops}, \
             nospace_rejections={total_nospace}, defrags={total_defrags}, paged_blocks_sum={total_paged}"
        );
        assert!(total_nospace > 30);
        assert!(total_defrags > 30);
        assert!(total_paged > 50);
    }

    /// 100 randomized seeds exercising **real on-disk `Wal`** (2 KiB segments, continuous segment
    /// rotation, `purge_before` after snapshots, simulated power-loss torn tails, `HardState`
    /// non-regression across restarts) + **async chunked streaming `InstallSnapshot`** under
    /// partitions, drops, and crashes!
    #[test]
    fn dst_100_seeds_real_wal_rotation_purge_power_loss_and_streaming_snapshot() {
        let mut total_ops = 0usize;
        let mut total_wal_purged = 0usize;
        let mut total_torn_tails = 0usize;
        let mut total_stream_snaps = 0usize;
        let mut total_crashes = 0usize;

        for seed in 9001..=9100u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.duration_ms = 12_000;
            cfg.use_real_wal = true;
            cfg.enable_streaming_snapshots = true;
            cfg.enable_curp_ops = true;
            let rep = run_simulation(cfg).unwrap_or_else(|err| {
                panic!("REAL-WAL+STREAMING-SNAP DST seed {seed} failed: {err}")
            });
            assert!(
                rep.completed_ops > 0,
                "real-wal/streaming seed {seed} made zero progress"
            );
            total_ops += rep.completed_ops;
            total_wal_purged += rep.real_wal_segments_purged;
            total_torn_tails += rep.real_wal_torn_tails;
            total_stream_snaps += rep.streaming_snapshots_completed;
            total_crashes += rep.crashes_injected;
        }

        println!(
            "REAL-WAL+STREAMING-SNAP DST PASSED 100/100 seeds! completed_ops={total_ops}, \
             wal_segs_purged={total_wal_purged}, torn_tails={total_torn_tails}, \
             streaming_snaps={total_stream_snaps}, crashes={total_crashes}"
        );
        assert!(
            total_wal_purged > 50,
            "expected >=50 real WAL segments purged across 100 seeds"
        );
        assert!(
            total_stream_snaps > 15,
            "expected >=15 async streaming InstallSnapshot completions across 100 seeds"
        );
        assert!(total_crashes > 25);
    }

    /// 150 randomized seeds exercising **multi-`client_id` async delayed/reordered CURP**
    /// (`Put`, `Delete`, and `Txn` CAS proposals delivered out-of-order across partitioned/crashing
    /// clusters), asserting 0 lost fast-quorum commits and 0 linearizability violations!
    #[test]
    fn dst_150_seeds_multi_client_async_reordered_curp_put_delete_txn() {
        let mut total_ops = 0usize;
        let mut total_fast = 0usize;
        let mut total_del = 0usize;
        let mut total_txn = 0usize;
        let mut total_crashes = 0usize;

        for seed in 10001..=10150u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.duration_ms = 12_000;
            cfg.enable_curp_ops = true;
            cfg.enable_async_multi_client_curp = true;
            let rep = run_simulation(cfg).unwrap_or_else(|err| {
                panic!("ASYNC MULTI-CLIENT CURP DST seed {seed} failed: {err}")
            });
            assert!(rep.completed_ops > 0);
            total_ops += rep.completed_ops;
            total_fast += rep.curp_fast_commits;
            total_del += rep.curp_delete_ops;
            total_txn += rep.curp_txn_ops;
            total_crashes += rep.crashes_injected;
        }

        println!(
            "ASYNC MULTI-CLIENT CURP DST PASSED 150/150 seeds! completed_ops={total_ops}, \
             curp_fast_commits={total_fast}, curp_deletes={total_del}, curp_txns={total_txn}, \
             crashes={total_crashes}"
        );
        assert!(total_fast > 50);
        assert!(total_del > 150);
        assert!(total_txn > 150);
    }

    /// 100 randomized seeds exercising **Follower + Leader clock jumps** (with `lease_read = true`)
    /// alongside **`Watch`, `Lease` (`Grant`/`Checkpoint`/`Revoke`), and `Auth`/RBAC** invariants
    /// across crashes, partitions, compactions, and snapshots!
    #[test]
    fn dst_100_seeds_follower_clock_jumps_and_watch_lease_auth_invariants() {
        let mut total_ops = 0usize;
        let mut total_follower_jumps = 0usize;
        let mut total_watch_events = 0usize;
        let mut total_watch_compacted = 0usize;
        let mut total_leases = 0usize;
        let mut total_auth = 0usize;

        for seed in 11001..=11100u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.duration_ms = 12_000;
            cfg.lease_read_enabled = true;
            cfg.enable_clock_jumps = true;
            cfg.enable_follower_clock_jumps = true;
            cfg.enable_watch_lease_auth = true;
            let rep = run_simulation(cfg).unwrap_or_else(|err| {
                panic!("FOLLOWER-JUMP+WATCH+LEASE+AUTH DST seed {seed} failed: {err}")
            });
            assert!(rep.completed_ops > 0);
            total_ops += rep.completed_ops;
            total_follower_jumps += rep.follower_clock_jumps;
            total_watch_events += rep.watch_events_verified;
            total_watch_compacted += rep.watch_compacted_caught;
            total_leases += rep.leases_exercised;
            total_auth += rep.auth_ops_exercised;
        }

        println!(
            "FOLLOWER-JUMP+WATCH+LEASE+AUTH DST PASSED 100/100 seeds! completed_ops={total_ops}, \
             follower_clock_jumps={total_follower_jumps}, watch_events_verified={total_watch_events}, \
             watch_compacted_caught={total_watch_compacted}, leases_exercised={total_leases}, \
             auth_ops_exercised={total_auth}"
        );
        assert!(total_follower_jumps > 200);
        assert!(total_watch_events > 2000);
        assert!(total_leases > 200);
        assert!(total_auth > 200);
    }

    /// 50 combined maximum-chaos seeds turning on **EVERY** subsystem simultaneously:
    /// real `Wal` rotation/purge/torn-tail + streaming `InstallSnapshot` + multi-client async
    /// CURP (`Put`/`Delete`/`Txn`) + Follower/Leader clock jumps + `Watch`/`Lease`/`Auth`!
    #[test]
    fn dst_50_seeds_full_chaos_real_wal_streaming_snap_curp_watch_lease_auth() {
        let mut total_ops = 0usize;
        let mut total_stream_snaps = 0usize;
        let mut total_wal_purged = 0usize;
        let mut total_watch_ev = 0usize;

        for seed in 12001..=12050u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.duration_ms = 12_000;
            cfg.use_real_wal = true;
            cfg.enable_streaming_snapshots = true;
            cfg.enable_curp_ops = true;
            cfg.enable_async_multi_client_curp = true;
            cfg.lease_read_enabled = true;
            cfg.enable_clock_jumps = true;
            cfg.enable_follower_clock_jumps = true;
            cfg.enable_watch_lease_auth = true;
            let rep = run_simulation(cfg)
                .unwrap_or_else(|err| panic!("FULL-CHAOS DST seed {seed} failed: {err}"));
            assert!(rep.completed_ops > 0);
            total_ops += rep.completed_ops;
            total_stream_snaps += rep.streaming_snapshots_completed;
            total_wal_purged += rep.real_wal_segments_purged;
            total_watch_ev += rep.watch_events_verified;
        }

        println!(
            "FULL-CHAOS DST PASSED 50/50 seeds! completed_ops={total_ops}, \
             streaming_snaps={total_stream_snaps}, wal_segs_purged={total_wal_purged}, \
             watch_events_verified={total_watch_ev}"
        );
        assert!(total_wal_purged > 20);
        assert!(total_watch_ev > 500);
    }

    /// 150 randomized chaos seeds exercising **Raft §6.4 local Follower `ReadIndex`**
    /// (both default `--lease-read=false` and opt-in `--lease-read=true`) under partitions,
    /// Leader crashes, lagging Followers, clock jumps, and snapshots — asserting 0 Wing & Gong
    /// linearizability violations!
    #[test]
    fn dst_150_seeds_follower_read_index_linearizability_under_chaos() {
        let mut total_ops = 0usize;
        let mut total_follower_reads = 0usize;
        let mut total_crashes = 0usize;
        let mut total_parts = 0usize;

        for seed in 13001..=13150u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.duration_ms = 12_000;
            cfg.lease_read_enabled = seed % 2 == 0;
            cfg.enable_follower_read_index = true;
            cfg.enable_clock_jumps = true;
            cfg.enable_follower_clock_jumps = true;
            cfg.enable_curp_ops = true;
            let rep = run_simulation(cfg)
                .unwrap_or_else(|err| panic!("FOLLOWER READINDEX DST seed {seed} failed: {err}"));
            assert!(rep.completed_ops > 0);
            total_ops += rep.completed_ops;
            total_follower_reads += rep.follower_read_index_reads;
            total_crashes += rep.crashes_injected;
            total_parts += rep.partitions_injected;
        }

        println!(
            "FOLLOWER READINDEX DST PASSED 150/150 seeds! completed_ops={total_ops}, \
             follower_read_index_reads={total_follower_reads}, crashes={total_crashes}, \
             partitions={total_parts}"
        );
        assert!(
            total_follower_reads > 1_500,
            "expected >1500 Follower ReadIndex reads across 150 chaos seeds"
        );
    }

    /// 150 randomized multi-client out-of-order concurrent CURP + Follower ReadIndex DST seeds
    /// (with real crash recovery, partitions, and async message reordering) — asserting 0
    /// linearizability violations and high concurrent fast-path completion!
    #[test]
    fn dst_150_seeds_concurrent_ooo_curp_and_follower_reads() {
        let mut total_ops = 0usize;
        let mut total_fast = 0usize;
        let mut total_follower_reads = 0usize;
        let mut total_crashes = 0usize;

        for seed in 13151..=13300u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.duration_ms = 12_000;
            cfg.lease_read_enabled = false;
            cfg.enable_follower_read_index = true;
            cfg.enable_curp_ops = true;
            cfg.enable_async_multi_client_curp = true;
            cfg.enable_streaming_snapshots = seed % 3 == 0;
            let rep = run_simulation(cfg).unwrap_or_else(|err| {
                panic!("CONCURRENT OOO CURP + FOLLOWER READ DST seed {seed} failed: {err}")
            });
            assert!(rep.completed_ops > 0);
            total_ops += rep.completed_ops;
            total_fast += rep.curp_fast_commits;
            total_follower_reads += rep.follower_read_index_reads;
            total_crashes += rep.crashes_injected;
        }

        println!(
            "CONCURRENT OOO CURP + FOLLOWER READ DST PASSED 150/150 seeds! completed_ops={total_ops}, \
             curp_fast_commits={total_fast}, follower_reads={total_follower_reads}, crashes={total_crashes}"
        );
        assert!(total_fast > 50);
        assert!(total_follower_reads > 1_000);
    }

    /// 100 randomized chaos seeds exercising **pure-Rust AES-256-GCM Encryption-at-Rest** across
    /// real on-disk `.wal` segments, real V4 encrypted snapshots, and encrypted ColdLog:
    /// - Mid-chaos live key rotation (`dst-key-v1` -> `[dst-key-v2, dst-key-v1]` -> `[dst-key-v2]`),
    /// - Binary scan confirming **0 plaintext secret occurrences** in `.wal`/`.snap`/ColdLog,
    /// - Adversarial 1-bit ciphertext flip (with recomputed CRC32C) & missing-key fail-closed checks,
    /// - Full post-rotation crash & restart on `[dst-key-v2]` ONLY with 0 linearizability violations!
    #[test]
    fn dst_100_seeds_encryption_at_rest_key_rotation_and_bitflip_crash_recovery() {
        let mut total_ops = 0usize;
        let mut total_rotations = 0usize;
        let mut total_bitflips_rejected = 0usize;
        let mut total_crashes = 0usize;

        for seed in 14001..=14100u64 {
            let mut cfg = SimConfig::default_for_seed(seed);
            cfg.duration_ms = 10_000;
            cfg.use_real_wal = true;
            cfg.enable_encryption_at_rest = true;
            cfg.enable_streaming_snapshots = seed % 2 == 0;
            cfg.enable_compaction_and_defrag = true;
            cfg.enable_curp_ops = true;
            let rep = run_simulation(cfg)
                .unwrap_or_else(|err| panic!("ENCRYPTION-AT-REST DST seed {seed} failed: {err}"));
            assert!(rep.completed_ops > 0);
            assert!(rep.encryption_rotations >= 3);
            assert!(rep.ciphertext_bitflips_rejected >= 6);
            total_ops += rep.completed_ops;
            total_rotations += rep.encryption_rotations;
            total_bitflips_rejected += rep.ciphertext_bitflips_rejected;
            total_crashes += rep.crashes_injected;
        }

        println!(
            "ENCRYPTION-AT-REST+ROTATION+BITFLIP DST PASSED 100/100 seeds! completed_ops={total_ops}, \
             key_rotations={total_rotations}, bitflips_rejected={total_bitflips_rejected}, \
             crashes={total_crashes}"
        );
        assert!(total_rotations >= 300);
        assert!(total_bitflips_rejected >= 600);
        assert!(total_crashes > 20);
    }
}
