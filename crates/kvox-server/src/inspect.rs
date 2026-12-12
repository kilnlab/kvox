//! SRE-grade offline storage diagnostics (`kvoxutl inspect`, `kvoxutl verify`) and
//! safe quorum-preserving cluster defragmentation orchestration (`kvoxutl defrag --cluster`).
//!
//! Safety guarantees:
//! - `inspect` and `verify` are **100% read-only**: they NEVER create, truncate, lock, or
//!   modify any file inside `--data-dir`.
//! - `defrag --cluster` strictly defragments **Followers first, Leader last** and aborts
//!   immediately upon any single-node failure to protect Raft quorum availability.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use kvox_consensus::{decode_snapshot_envelope_v3, read_snapshot_envelope_v3_header};
use kvox_mvcc::{MvccConfig, MvccStore, RangeCmd, StateMachineCommand};
use kvox_proto::etcdserverpb;
use kvox_proto::etcdserverpb::auth_client::AuthClient;
use kvox_proto::etcdserverpb::cluster_client::ClusterClient;
use kvox_proto::etcdserverpb::maintenance_client::MaintenanceClient;
use kvox_storage::codec::{
    decode_record_with_crypto, inspect_wal_frame, DecodeOutcome, WalEntry, WalRecord,
};
use kvox_storage::{
    cold_seg_path, inspect_cold_segment, inspect_snapshot_file, list_cold_segment_ids,
    list_segment_ids, read_cold_record_readonly, segment_path,
    verify_snapshot_streaming_with_encryption, ColdBackend, ColdPtr, EncryptionProvider,
    SnapshotKind, VerifiedSnapshotFile,
};
use parking_lot::Mutex;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::Serialize;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint};
use tonic::Request;

use crate::config::{extract_url_host, TlsConfig};
use crate::migrate::MAX_MIGRATE_MSG_BYTES;
use crate::tls::{build_tonic_client_tls, install_crypto_provider};

// ---------------------------------------------------------------------------
// 100% read-only ColdBackend for offline snapshot + WAL replay inspection
// ---------------------------------------------------------------------------

struct ReadOnlyColdLog {
    dir: PathBuf,
    encryption: Option<Arc<EncryptionProvider>>,
    /// Small in-memory overlay only if WAL replay writes any transient large values during
    /// offline inspection; never touches disk.
    overlay: Mutex<(u32, FxHashMap<ColdPtr, Bytes>)>,
}

impl ReadOnlyColdLog {
    fn new(dir: PathBuf, encryption: Option<Arc<EncryptionProvider>>) -> Self {
        Self {
            dir,
            encryption,
            overlay: Mutex::new((u32::MAX - 1024, FxHashMap::default())),
        }
    }
}

impl ColdBackend for ReadOnlyColdLog {
    fn append(&self, payload: &[u8]) -> kvox_storage::Result<ColdPtr> {
        let mut g = self.overlay.lock();
        let seg_id = g.0;
        let offset = g.1.len() as u32;
        let ptr = ColdPtr {
            seg_id,
            offset,
            len: payload.len() as u32,
        };
        g.1.insert(ptr, Bytes::copy_from_slice(payload));
        Ok(ptr)
    }

    fn read(&self, ptr: ColdPtr) -> kvox_storage::Result<Bytes> {
        {
            let g = self.overlay.lock();
            if let Some(v) = g.1.get(&ptr) {
                return Ok(v.clone());
            }
        }
        let path = cold_seg_path(&self.dir, ptr.seg_id);
        read_cold_record_readonly(&path, ptr, self.encryption.as_deref())
    }

    fn sync(&self) -> kvox_storage::Result<()> {
        Ok(())
    }

    fn reclaim_unreferenced(&self, _referenced_segs: &FxHashSet<u32>) -> kvox_storage::Result<u64> {
        Ok(0)
    }

    fn defragment_rewrite(
        &self,
        live_ptrs: &[ColdPtr],
    ) -> kvox_storage::Result<FxHashMap<ColdPtr, ColdPtr>> {
        let mut map = FxHashMap::default();
        for &p in live_ptrs {
            map.insert(p, p);
        }
        Ok(map)
    }

    fn disk_bytes(&self) -> u64 {
        0
    }

    fn clear(&self) -> kvox_storage::Result<()> {
        self.overlay.lock().1.clear();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Data-dir inspection & verification structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotFileSummary {
    pub file: String,
    pub kind: String,
    pub version: u32,
    pub base_index: u64,
    pub last_index: u64,
    pub last_term: u64,
    pub size_bytes: u64,
    pub encrypted: bool,
    pub key_id: Option<String>,
    pub crc_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrefixSpaceUsage {
    pub prefix: String,
    pub key_count: u64,
    pub total_bytes: u64,
    pub pct_bytes: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DataDirInspectReport {
    pub data_dir: String,
    pub wal_segments: usize,
    pub wal_total_bytes: u64,
    pub wal_valid_frames: u64,
    pub wal_plaintext_frames: u64,
    pub wal_encrypted_frames: u64,
    pub wal_crc_errors: u64,
    pub wal_min_raft_index: Option<u64>,
    pub wal_max_raft_index: Option<u64>,
    pub wal_hard_state_term: Option<u64>,
    pub cold_segments: usize,
    pub cold_total_bytes: u64,
    pub cold_total_records: u64,
    pub cold_plaintext_records: u64,
    pub cold_encrypted_records: u64,
    pub cold_errors: u64,
    pub snapshots: Vec<SnapshotFileSummary>,
    pub key_id_distribution: BTreeMap<String, u64>,
    pub revision_min_compacted: Option<i64>,
    pub revision_current: Option<i64>,
    pub live_key_count: Option<u64>,
    pub live_total_bytes: Option<u64>,
    pub mvcc_hash: Option<u32>,
    pub mvcc_note: Option<String>,
    pub top_prefixes: Vec<PrefixSpaceUsage>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DataDirVerifyReport {
    pub data_dir: String,
    pub healthy: bool,
    pub wal_segments_checked: usize,
    pub wal_frames_verified: u64,
    pub cold_segments_checked: usize,
    pub cold_records_verified: u64,
    pub snapshots_verified: usize,
    pub replay_revision: Option<i64>,
    pub replay_key_count: Option<u64>,
    pub replay_hash: Option<u32>,
    pub errors: Vec<String>,
}

/// Lists snapshot files (`snap-*.bin` and `delta-*.bin`) in `snap_dir` read-only.
#[allow(clippy::type_complexity)]
fn list_snapshot_files_readonly(
    snap_dir: &Path,
) -> Result<(Vec<(u64, PathBuf)>, Vec<(u64, u64, PathBuf)>), String> {
    let mut fulls = Vec::new();
    let mut deltas = Vec::new();
    if !snap_dir.exists() {
        return Ok((fulls, deltas));
    }
    let rd = fs::read_dir(snap_dir)
        .map_err(|e| format!("failed to read snapshot dir '{}': {e}", snap_dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("read_dir error: {e}"))?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if let Some(rest) = s.strip_prefix("snap-").and_then(|r| r.strip_suffix(".bin")) {
            let mut parts = rest.split('-');
            if let Some(idx_str) = parts.next() {
                if let Ok(idx) = idx_str.parse::<u64>() {
                    fulls.push((idx, entry.path()));
                }
            }
        } else if let Some(rest) = s
            .strip_prefix("delta-")
            .and_then(|r| r.strip_suffix(".bin"))
        {
            let mut parts = rest.split('-');
            if let (Some(base_s), Some(last_s)) = (parts.next(), parts.next()) {
                if let (Ok(base_idx), Ok(last_idx)) = (base_s.parse::<u64>(), last_s.parse::<u64>())
                {
                    deltas.push((base_idx, last_idx, entry.path()));
                }
            }
        }
    }
    fulls.sort_by_key(|(idx, _)| *idx);
    deltas.sort_by_key(|(b, l, _)| (*b, *l));
    Ok((fulls, deltas))
}

fn decode_wal_entry_data_for_replay(raw: &Bytes) -> Option<(u8, Bytes)> {
    // Matches `node::driver::encode_wal_entry` framing:
    // byte 0 = flags (bit 0 = has_propose_id, bit 1 = conf_change), optional 16B propose_id, then payload.
    if raw.is_empty() {
        return None;
    }
    let flags = raw[0];
    let has_pid = (flags & 1) != 0;
    let is_conf = (flags & 2) != 0;
    let off = if has_pid { 17 } else { 1 };
    if raw.len() < off {
        return None;
    }
    Some((u8::from(is_conf), raw.slice(off..)))
}

fn replay_state_readonly(
    data_dir: &Path,
    encryption: Option<&Arc<EncryptionProvider>>,
    wal_entries: &[WalEntry],
) -> Result<Arc<MvccStore>, String> {
    let snap_dir = data_dir.join("snap");
    let cold_dir = data_dir.join("cold");
    let (fulls, deltas) = list_snapshot_files_readonly(&snap_dir)?;

    // Locate latest readable full snapshot + chained deltas.
    let mut latest_full: Option<VerifiedSnapshotFile> = None;
    for (_, path) in fulls.iter().rev() {
        match verify_snapshot_streaming_with_encryption(path, encryption.cloned()) {
            Ok(vf) if vf.kind == SnapshotKind::Full => {
                latest_full = Some(vf);
                break;
            }
            Ok(_) => continue,
            Err(e) => {
                return Err(format!(
                    "failed to verify snapshot '{}' for replay: {e}",
                    path.display()
                ));
            }
        }
    }

    let cold = Arc::new(ReadOnlyColdLog::new(cold_dir, encryption.cloned()));
    let mvcc = Arc::new(MvccStore::with_cold_backend(cold, MvccConfig::default()));

    let mut snap_idx = 0u64;
    if let Some(base) = latest_full {
        let mut br = base
            .open_payload_reader()
            .map_err(|e| format!("failed to open base snapshot payload: {e}"))?;
        let (_meta, prefix) = read_snapshot_envelope_v3_header(&mut br)
            .map_err(|e| format!("invalid base snapshot envelope: {e}"))?;
        let mut app_reader = Cursor::new(prefix).chain(br);
        mvcc.restore_snapshot_reader(&mut app_reader)
            .map_err(|e| format!("failed to restore base snapshot: {e}"))?;
        snap_idx = base.last_index;

        let mut chain_deltas: Vec<(u64, PathBuf)> = deltas
            .into_iter()
            .filter(|(b, l, _)| *b == base.last_index && *l > base.last_index)
            .map(|(_, l, p)| (l, p))
            .collect();
        chain_deltas.sort_by_key(|(l, _)| *l);
        for (_, dpath) in chain_deltas {
            let dvf = verify_snapshot_streaming_with_encryption(&dpath, encryption.cloned())
                .map_err(|e| format!("failed to verify delta '{}': {e}", dpath.display()))?;
            let mut raw = Vec::with_capacity(dvf.payload_len as usize);
            dvf.open_payload_reader()
                .map_err(|e| format!("failed to open delta payload: {e}"))?
                .read_to_end(&mut raw)
                .map_err(|e| format!("failed to read delta payload: {e}"))?;
            let raw_b = Bytes::from(raw);
            let (_dmeta, d_app) = decode_snapshot_envelope_v3(&raw_b);
            mvcc.apply_local_delta(&d_app)
                .map_err(|e| format!("failed to apply delta '{}': {e}", dpath.display()))?;
            snap_idx = dvf.last_index;
        }
    }

    // Replay WAL entries strictly newer than `snap_idx` (deduplicated by highest term/last write).
    let mut by_idx: BTreeMap<u64, &WalEntry> = BTreeMap::new();
    for e in wal_entries {
        if e.index > snap_idx {
            by_idx.insert(e.index, e);
        }
    }
    for (_, e) in by_idx {
        let Some((is_conf, payload)) = decode_wal_entry_data_for_replay(&e.data) else {
            continue;
        };
        if is_conf != 0 || payload.is_empty() {
            continue;
        }
        if let Ok(cmd) = StateMachineCommand::decode(payload) {
            let _ = mvcc.apply(&cmd);
        }
    }
    Ok(mvcc)
}

fn extract_key_prefix(key: &[u8], depth: usize) -> String {
    let s = String::from_utf8_lossy(key);
    let depth = depth.max(1);
    if s.starts_with('/') {
        let mut parts = s.split('/').filter(|p| !p.is_empty());
        let mut out = String::new();
        for _ in 0..depth {
            match parts.next() {
                Some(seg) => {
                    out.push('/');
                    out.push_str(seg);
                }
                None => break,
            }
        }
        if out.is_empty() {
            "/".to_string()
        } else {
            out
        }
    } else if let Some(idx) = s.find('/') {
        s[..idx].to_string()
    } else if s.len() <= 16 {
        s.into_owned()
    } else {
        let end = s
            .char_indices()
            .take_while(|(i, _)| *i < 16)
            .last()
            .map_or(16.min(s.len()), |(i, c)| i + c.len_utf8());
        format!("{}*", &s[..end])
    }
}

fn compute_prefix_usage(
    mvcc: &MvccStore,
    top_n: usize,
    prefix_depth: usize,
) -> Result<(u64, u64, Vec<PrefixSpaceUsage>), String> {
    let mut prefix_map: FxHashMap<String, (u64, u64)> = FxHashMap::default();
    let mut total_keys = 0u64;
    let mut total_bytes = 0u64;

    let mut cursor = Bytes::from_static(b"\0");
    loop {
        let out = mvcc
            .range(&RangeCmd::from_proto(etcdserverpb::RangeRequest {
                key: cursor.clone(),
                range_end: Bytes::from_static(b"\0"),
                limit: 4096,
                ..Default::default()
            }))
            .map_err(|e| format!("range scan during inspect failed: {e}"))?;
        if out.kvs.is_empty() {
            break;
        }
        for kv in &out.kvs {
            let sz = (kv.key.len() + kv.value.len()) as u64;
            total_keys += 1;
            total_bytes += sz;
            let pfx = extract_key_prefix(&kv.key, prefix_depth);
            let e = prefix_map.entry(pfx).or_insert((0, 0));
            e.0 += 1;
            e.1 += sz;
        }
        if !out.more {
            break;
        }
        let Some(last) = out.kvs.last() else {
            break;
        };
        let mut next = Vec::with_capacity(last.key.len() + 1);
        next.extend_from_slice(&last.key);
        next.push(0);
        cursor = Bytes::from(next);
    }

    let mut items: Vec<(String, u64, u64)> = prefix_map
        .into_iter()
        .map(|(p, (c, b))| (p, c, b))
        .collect();
    items.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    items.truncate(top_n.max(1));

    let denom = total_bytes.max(1) as f64;
    let top = items
        .into_iter()
        .map(|(prefix, key_count, bytes)| PrefixSpaceUsage {
            prefix,
            key_count,
            total_bytes: bytes,
            pct_bytes: (bytes as f64) * 100.0 / denom,
        })
        .collect();
    Ok((total_keys, total_bytes, top))
}

/// Offline strictly read-only data-directory diagnostic inspector (`kvoxutl inspect`).
pub fn inspect_data_dir(
    data_dir: &Path,
    encryption: Option<Arc<EncryptionProvider>>,
    top_n: usize,
    prefix_depth: usize,
) -> Result<DataDirInspectReport, String> {
    if !data_dir.exists() {
        return Err(format!(
            "data directory '{}' does not exist",
            data_dir.display()
        ));
    }

    let mut key_id_dist: BTreeMap<String, u64> = BTreeMap::new();

    // 1. WAL inspection (strictly read-only).
    let wal_dir = data_dir.join("wal");
    let wal_seg_ids = if wal_dir.exists() {
        list_segment_ids(&wal_dir).map_err(|e| format!("failed to list WAL segments: {e}"))?
    } else {
        Vec::new()
    };
    let mut wal_total_bytes = 0u64;
    let mut wal_valid_frames = 0u64;
    let mut wal_plain_frames = 0u64;
    let mut wal_enc_frames = 0u64;
    let mut wal_crc_errors = 0u64;
    let mut wal_min_idx: Option<u64> = None;
    let mut wal_max_idx: Option<u64> = None;
    let mut wal_hs_term: Option<u64> = None;
    let mut decoded_entries: Vec<WalEntry> = Vec::new();
    let mut wal_decrypt_failed = false;

    for (seg_pos, &seg_id) in wal_seg_ids.iter().enumerate() {
        let is_last = seg_pos + 1 == wal_seg_ids.len();
        let path = segment_path(&wal_dir, seg_id);
        let raw = fs::read(&path)
            .map_err(|e| format!("failed to read WAL segment '{}': {e}", path.display()))?;
        wal_total_bytes += raw.len() as u64;

        let mut offset = 0usize;
        while offset < raw.len() {
            match inspect_wal_frame(&raw[offset..]) {
                Ok(Ok(meta)) => {
                    wal_valid_frames += 1;
                    if meta.encrypted {
                        wal_enc_frames += 1;
                        let kid = meta.key_id.unwrap_or_else(|| "unknown".into());
                        *key_id_dist.entry(kid).or_insert(0) += 1;
                    } else {
                        wal_plain_frames += 1;
                        *key_id_dist.entry("plaintext".into()).or_insert(0) += 1;
                    }
                    if !wal_decrypt_failed {
                        match decode_record_with_crypto(
                            &raw[offset..],
                            offset as u64,
                            encryption.as_deref(),
                        ) {
                            Ok(DecodeOutcome::Record { record, .. }) => match record {
                                WalRecord::EntryBatch(batch) => {
                                    for e in batch {
                                        wal_min_idx =
                                            Some(wal_min_idx.map_or(e.index, |m| m.min(e.index)));
                                        wal_max_idx =
                                            Some(wal_max_idx.map_or(e.index, |m| m.max(e.index)));
                                        decoded_entries.push(e);
                                    }
                                }
                                WalRecord::HardState(hs) => {
                                    wal_hs_term = Some(hs.term);
                                }
                                WalRecord::Truncate { keep_through } => {
                                    decoded_entries.retain(|e| e.index <= keep_through);
                                }
                                _ => {}
                            },
                            _ => {
                                wal_decrypt_failed = true;
                            }
                        }
                    }
                    offset += meta.consumed;
                }
                Ok(Err(DecodeOutcome::EofZero)) => break,
                Ok(Err(DecodeOutcome::TornTail)) if is_last => break,
                Ok(Err(_)) | Err(_) => {
                    wal_crc_errors += 1;
                    break;
                }
            }
        }
    }

    // 2. ColdLog inspection (strictly read-only).
    let cold_dir = data_dir.join("cold");
    let cold_seg_ids = if cold_dir.exists() {
        list_cold_segment_ids(&cold_dir)
            .map_err(|e| format!("failed to list ColdLog segments: {e}"))?
    } else {
        Vec::new()
    };
    let mut cold_total_bytes = 0u64;
    let mut cold_total_records = 0u64;
    let mut cold_plain_records = 0u64;
    let mut cold_enc_records = 0u64;
    let mut cold_errors = 0u64;
    for &seg_id in &cold_seg_ids {
        let path = cold_seg_path(&cold_dir, seg_id);
        let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        cold_total_bytes += size;
        match inspect_cold_segment(&path, seg_id, encryption.as_deref(), false) {
            Ok(info) => {
                cold_total_records += info.total_records;
                cold_plain_records += info.plaintext_records;
                cold_enc_records += info.encrypted_records;
                if info.plaintext_records > 0 {
                    *key_id_dist.entry("plaintext".into()).or_insert(0) += info.plaintext_records;
                }
                for (k, v) in info.key_id_counts {
                    *key_id_dist.entry(k).or_insert(0) += v;
                }
            }
            Err(_) => {
                cold_errors += 1;
            }
        }
    }

    // 3. Snapshot inspection (strictly read-only).
    let snap_dir = data_dir.join("snap");
    let (fulls, deltas) = list_snapshot_files_readonly(&snap_dir)?;
    let mut snapshots = Vec::new();
    let all_snaps: Vec<PathBuf> = fulls
        .into_iter()
        .map(|(_, p)| p)
        .chain(deltas.into_iter().map(|(_, _, p)| p))
        .collect();
    for path in all_snaps {
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
        let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        match inspect_snapshot_file(&path, encryption.clone(), false) {
            Ok(vf) => {
                if vf.encrypted {
                    let kid = vf.key_id.clone().unwrap_or_else(|| "unknown".into());
                    *key_id_dist.entry(kid).or_insert(0) += 1;
                } else {
                    *key_id_dist.entry("plaintext".into()).or_insert(0) += 1;
                }
                snapshots.push(SnapshotFileSummary {
                    file: fname,
                    kind: match vf.kind {
                        SnapshotKind::Full => "full".into(),
                        SnapshotKind::Delta => "delta".into(),
                    },
                    version: vf.version,
                    base_index: vf.base_index,
                    last_index: vf.last_index,
                    last_term: vf.last_term,
                    size_bytes: size,
                    encrypted: vf.encrypted,
                    key_id: vf.key_id,
                    crc_ok: true,
                    error: None,
                });
            }
            Err(e) => {
                snapshots.push(SnapshotFileSummary {
                    file: fname,
                    kind: "unknown".into(),
                    version: 0,
                    base_index: 0,
                    last_index: 0,
                    last_term: 0,
                    size_bytes: size,
                    encrypted: false,
                    key_id: None,
                    crc_ok: false,
                    error: Some(e.to_string()),
                });
            }
        }
    }

    // 4. Optional MVCC revision range & Top-N Key Prefix report (read-only replay into RAM).
    let needs_keys =
        wal_enc_frames > 0 || cold_enc_records > 0 || snapshots.iter().any(|s| s.encrypted);
    let (rev_comp, rev_cur, live_keys, live_bytes, mvcc_hash, mvcc_note, top_prefixes) =
        if needs_keys && encryption.is_none() {
            (
                None,
                None,
                None,
                None,
                None,
                Some("data-dir contains encrypted files; pass --encryption-config to inspect revision range and Top-N key prefixes".into()),
                Vec::new(),
            )
        } else {
            match replay_state_readonly(data_dir, encryption.as_ref(), &decoded_entries) {
                Ok(mvcc) => {
                    let rev = mvcc.current_revision();
                    let comp = mvcc.compacted_revision();
                    let hash = mvcc.hash().ok().map(|(h, _)| h);
                    match compute_prefix_usage(&mvcc, top_n, prefix_depth) {
                        Ok((kc, tb, top)) => {
                            (Some(comp), Some(rev), Some(kc), Some(tb), hash, None, top)
                        }
                        Err(e) => (Some(comp), Some(rev), None, None, hash, Some(e), Vec::new()),
                    }
                }
                Err(e) => (None, None, None, None, None, Some(e), Vec::new()),
            }
        };

    Ok(DataDirInspectReport {
        data_dir: data_dir.display().to_string(),
        wal_segments: wal_seg_ids.len(),
        wal_total_bytes,
        wal_valid_frames,
        wal_plaintext_frames: wal_plain_frames,
        wal_encrypted_frames: wal_enc_frames,
        wal_crc_errors,
        wal_min_raft_index: wal_min_idx,
        wal_max_raft_index: wal_max_idx,
        wal_hard_state_term: wal_hs_term,
        cold_segments: cold_seg_ids.len(),
        cold_total_bytes,
        cold_total_records,
        cold_plaintext_records: cold_plain_records,
        cold_encrypted_records: cold_enc_records,
        cold_errors,
        snapshots,
        key_id_distribution: key_id_dist,
        revision_min_compacted: rev_comp,
        revision_current: rev_cur,
        live_key_count: live_keys,
        live_total_bytes: live_bytes,
        mvcc_hash,
        mvcc_note,
        top_prefixes,
    })
}

/// Offline full-disk CRC32C / AEAD / snapshot-chain / MVCC-replay integrity verifier (`kvoxutl verify`).
pub fn verify_data_dir(
    data_dir: &Path,
    encryption: Option<Arc<EncryptionProvider>>,
) -> Result<DataDirVerifyReport, String> {
    if !data_dir.exists() {
        return Err(format!(
            "data directory '{}' does not exist",
            data_dir.display()
        ));
    }
    let mut errors = Vec::new();
    let mut wal_frames_verified = 0u64;
    let mut decoded_entries: Vec<WalEntry> = Vec::new();

    // 1. Verify every WAL segment (CRC32C + AEAD + framing).
    let wal_dir = data_dir.join("wal");
    let wal_seg_ids = if wal_dir.exists() {
        list_segment_ids(&wal_dir).map_err(|e| format!("failed to list WAL segments: {e}"))?
    } else {
        Vec::new()
    };
    for &seg_id in &wal_seg_ids {
        let path = segment_path(&wal_dir, seg_id);
        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                errors.push(format!("wal '{}': read failed: {e}", path.display()));
                continue;
            }
        };
        let mut offset = 0usize;
        while offset < raw.len() {
            match decode_record_with_crypto(&raw[offset..], offset as u64, encryption.as_deref()) {
                Ok(DecodeOutcome::Record { record, consumed }) => {
                    wal_frames_verified += 1;
                    match record {
                        WalRecord::EntryBatch(batch) => decoded_entries.extend(batch),
                        WalRecord::Truncate { keep_through } => {
                            decoded_entries.retain(|e| e.index <= keep_through);
                        }
                        _ => {}
                    }
                    offset += consumed;
                }
                Ok(DecodeOutcome::EofZero) => {
                    // Verify remaining tail is cleanly zero-filled (no bit-rot after EOF zero).
                    if let Some(pos) = raw[offset..].iter().position(|&b| b != 0) {
                        errors.push(format!(
                            "wal '{}': non-zero trailing byte at offset {} after EofZero",
                            path.display(),
                            offset + pos
                        ));
                    }
                    break;
                }
                Ok(DecodeOutcome::TornTail) => {
                    errors.push(format!(
                        "wal '{}': truncated frame at offset {offset}",
                        path.display()
                    ));
                    break;
                }
                Ok(DecodeOutcome::BadHeader { reason }) => {
                    errors.push(format!(
                        "wal '{}': bad header at offset {offset}: {reason}",
                        path.display()
                    ));
                    break;
                }
                Ok(DecodeOutcome::CrcMismatch { frame_len }) => {
                    errors.push(format!(
                        "wal '{}': CRC32C mismatch at offset {offset} (frame_len={frame_len})",
                        path.display()
                    ));
                    break;
                }
                Err(e) => {
                    errors.push(format!(
                        "wal '{}': decode/AEAD error at offset {offset}: {e}",
                        path.display()
                    ));
                    break;
                }
            }
        }
    }

    // 2. Verify every ColdLog segment (CRC32C + AEAD).
    let cold_dir = data_dir.join("cold");
    let cold_seg_ids = if cold_dir.exists() {
        list_cold_segment_ids(&cold_dir)
            .map_err(|e| format!("failed to list ColdLog segments: {e}"))?
    } else {
        Vec::new()
    };
    let mut cold_records_verified = 0u64;
    for &seg_id in &cold_seg_ids {
        let path = cold_seg_path(&cold_dir, seg_id);
        match inspect_cold_segment(&path, seg_id, encryption.as_deref(), true) {
            Ok(info) => cold_records_verified += info.total_records,
            Err(e) => errors.push(format!("cold '{}': {e}", path.display())),
        }
    }

    // 3. Verify every Snapshot file (CRC32C + AEAD) and delta->full parent chain.
    let snap_dir = data_dir.join("snap");
    let (fulls, deltas) = list_snapshot_files_readonly(&snap_dir)?;
    let mut valid_full_indices: BTreeSet<u64> = BTreeSet::new();
    let mut snapshots_verified = 0usize;
    for (_, path) in &fulls {
        match verify_snapshot_streaming_with_encryption(path, encryption.clone()) {
            Ok(vf) => {
                if vf.kind != SnapshotKind::Full {
                    errors.push(format!(
                        "snapshot '{}': expected Full kind, got {:?}",
                        path.display(),
                        vf.kind
                    ));
                } else {
                    valid_full_indices.insert(vf.last_index);
                    snapshots_verified += 1;
                }
            }
            Err(e) => errors.push(format!("snapshot '{}': {e}", path.display())),
        }
    }
    for (_, _, path) in &deltas {
        match verify_snapshot_streaming_with_encryption(path, encryption.clone()) {
            Ok(vf) => {
                if vf.kind != SnapshotKind::Delta {
                    errors.push(format!(
                        "delta '{}': expected Delta kind, got {:?}",
                        path.display(),
                        vf.kind
                    ));
                } else if !valid_full_indices.contains(&vf.base_index) {
                    errors.push(format!(
                        "delta '{}': orphaned base_index={} (missing full snapshot)",
                        path.display(),
                        vf.base_index
                    ));
                } else if vf.last_index <= vf.base_index {
                    errors.push(format!(
                        "delta '{}': non-monotonic last_index={} <= base_index={}",
                        path.display(),
                        vf.last_index,
                        vf.base_index
                    ));
                } else {
                    snapshots_verified += 1;
                }
            }
            Err(e) => errors.push(format!("delta '{}': {e}", path.display())),
        }
    }

    // 4. End-to-end read-only replay + hash verification.
    let (replay_revision, replay_key_count, replay_hash) = if errors.is_empty() {
        match replay_state_readonly(data_dir, encryption.as_ref(), &decoded_entries) {
            Ok(mvcc) => {
                let rev = mvcc.current_revision();
                match mvcc.hash() {
                    Ok((h, _)) => {
                        let kc = compute_prefix_usage(&mvcc, 1, 1).map(|(c, _, _)| c).ok();
                        (Some(rev), kc, Some(h))
                    }
                    Err(e) => {
                        errors.push(format!("MVCC hash verification failed: {e}"));
                        (Some(rev), None, None)
                    }
                }
            }
            Err(e) => {
                errors.push(format!("MVCC replay failed: {e}"));
                (None, None, None)
            }
        }
    } else {
        (None, None, None)
    };

    Ok(DataDirVerifyReport {
        data_dir: data_dir.display().to_string(),
        healthy: errors.is_empty(),
        wal_segments_checked: wal_seg_ids.len(),
        wal_frames_verified,
        cold_segments_checked: cold_seg_ids.len(),
        cold_records_verified,
        snapshots_verified,
        replay_revision,
        replay_key_count,
        replay_hash,
        errors,
    })
}

// ---------------------------------------------------------------------------
// Safe quorum-preserving cluster defragmentation (`kvoxutl defrag --cluster`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ClusterDefragOptions {
    pub endpoints: Vec<String>,
    pub cluster: bool,
    pub tls: TlsConfig,
    pub user: Option<String>,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemberDefragResult {
    pub endpoint: String,
    pub member_id: u64,
    pub role: String,
    pub db_size_before: i64,
    pub db_size_after: i64,
    pub db_size_in_use_after: i64,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterDefragReport {
    pub results: Vec<MemberDefragResult>,
}

async fn dial_endpoint(uri: &str, tls: &TlsConfig, timeout: Duration) -> Result<Channel, String> {
    let domain = extract_url_host(uri);
    let mut ep = Endpoint::from_shared(uri.to_string())
        .map_err(|e| format!("invalid endpoint '{uri}': {e}"))?
        .tcp_nodelay(true)
        .connect_timeout(timeout)
        .timeout(timeout);
    if tls.is_configured() {
        if let Some(client_tls) = build_tonic_client_tls(tls, &domain)? {
            ep = ep
                .tls_config(client_tls)
                .map_err(|e| format!("TLS config failed for '{uri}': {e}"))?;
        }
    }
    ep.connect()
        .await
        .map_err(|e| format!("failed to connect to '{uri}': {e}"))
}

fn attach_token<T>(msg: T, token: Option<&str>) -> Result<Request<T>, String> {
    let mut req = Request::new(msg);
    if let Some(tok) = token {
        let val = MetadataValue::try_from(tok)
            .map_err(|e| format!("invalid auth token metadata: {e}"))?;
        req.metadata_mut().insert("token", val);
    }
    Ok(req)
}

async fn login_if_needed(ch: Channel, user: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = user else {
        return Ok(None);
    };
    let (name, password) = raw
        .split_once(':')
        .ok_or_else(|| "credentials must be formatted as username:password".to_string())?;
    let mut auth = AuthClient::new(ch).max_decoding_message_size(MAX_MIGRATE_MSG_BYTES);
    let resp = auth
        .authenticate(etcdserverpb::AuthenticateRequest {
            name: name.to_string(),
            password: password.to_string(),
        })
        .await
        .map_err(|e| format!("authenticate failed for user '{name}': {e}"))?
        .into_inner();
    Ok(Some(resp.token))
}

#[derive(Clone)]
struct DefragTarget {
    endpoint: String,
    member_id: u64,
    is_leader: bool,
    is_learner: bool,
    db_size_before: i64,
    channel: Channel,
}

/// Orchestrates `Maintenance.Defragment` across one or more endpoints.
///
/// When `opts.cluster` is `true`, discovers all cluster members via `Cluster.MemberList`,
/// queries `Maintenance.Status` on EVERY member, strictly orders **Followers first, Leader last**,
/// and aborts immediately on any single-node failure to preserve Raft quorum.
pub async fn run_cluster_defrag(opts: ClusterDefragOptions) -> Result<ClusterDefragReport, String> {
    if opts.endpoints.is_empty() {
        return Err("defrag requires at least one --endpoints address".into());
    }
    install_crypto_provider();

    // 1. Connect to first healthy seed endpoint and authenticate once if needed.
    let mut seed_ch = None;
    let mut last_err = String::new();
    for ep in &opts.endpoints {
        match dial_endpoint(ep, &opts.tls, opts.timeout).await {
            Ok(ch) => {
                seed_ch = Some((ep.clone(), ch));
                break;
            }
            Err(e) => last_err = e,
        }
    }
    let (_seed_ep, ch0) =
        seed_ch.ok_or_else(|| format!("cannot connect to any seed endpoint: {last_err}"))?;
    let token = login_if_needed(ch0.clone(), opts.user.as_deref()).await?;

    // 2. Discover target endpoint list.
    let target_urls: Vec<String> = if opts.cluster {
        let mut cc = ClusterClient::new(ch0).max_decoding_message_size(MAX_MIGRATE_MSG_BYTES);
        let ml = cc
            .member_list(attach_token(
                etcdserverpb::MemberListRequest { linearizable: true },
                token.as_deref(),
            )?)
            .await
            .map_err(|e| format!("MemberList failed during --cluster defrag discovery: {e}"))?
            .into_inner();
        let mut urls = Vec::new();
        let mut seen = BTreeSet::new();
        for m in ml.members {
            if let Some(u) = m.client_ur_ls.first() {
                let norm = u.trim_end_matches('/').to_string();
                if seen.insert(norm.clone()) {
                    urls.push(norm);
                }
            }
        }
        if urls.is_empty() {
            opts.endpoints.clone()
        } else {
            urls
        }
    } else {
        opts.endpoints.clone()
    };

    // 3. Query Maintenance.Status on EVERY target before modifying any node (fail-fast!).
    let mut targets: Vec<DefragTarget> = Vec::with_capacity(target_urls.len());
    for url in &target_urls {
        let ch = dial_endpoint(url, &opts.tls, opts.timeout)
            .await
            .map_err(|e| {
                format!("aborting cluster defrag before start: member '{url}' unreachable: {e}")
            })?;
        let mut mc =
            MaintenanceClient::new(ch.clone()).max_decoding_message_size(MAX_MIGRATE_MSG_BYTES);
        let status = mc
            .status(attach_token(
                etcdserverpb::StatusRequest {},
                token.as_deref(),
            )?)
            .await
            .map_err(|e| format!("aborting cluster defrag: Status failed on '{url}': {e}"))?
            .into_inner();
        let member_id = status.header.as_ref().map_or(0, |h| h.member_id);
        let is_leader = status.leader != 0 && member_id == status.leader;
        targets.push(DefragTarget {
            endpoint: url.clone(),
            member_id,
            is_leader,
            is_learner: status.is_learner,
            db_size_before: status.db_size,
            channel: ch,
        });
    }

    // 4. Strictly order: non-Leader Followers/Learners FIRST, Leader LAST!
    targets.sort_by_key(|t| (t.is_leader, t.is_learner, t.member_id, t.endpoint.clone()));

    // 5. Execute Defragment sequentially, aborting immediately on any failure.
    let mut results = Vec::with_capacity(targets.len());
    for t in targets {
        let role = if t.is_leader {
            "leader"
        } else if t.is_learner {
            "learner"
        } else {
            "follower"
        };
        let t0 = std::time::Instant::now();
        let mut mc = MaintenanceClient::new(t.channel.clone())
            .max_decoding_message_size(MAX_MIGRATE_MSG_BYTES);
        mc.defragment(attach_token(
            etcdserverpb::DefragmentRequest {},
            token.as_deref(),
        )?)
        .await
        .map_err(|e| {
            format!(
                "defragment failed on {role} '{}' (member_id={:x}); stopping immediately to protect quorum: {e}",
                t.endpoint, t.member_id
            )
        })?;
        let after = mc
            .status(attach_token(
                etcdserverpb::StatusRequest {},
                token.as_deref(),
            )?)
            .await
            .map_err(|e| {
                format!(
                    "post-defrag Status check failed on {role} '{}'; stopping immediately: {e}",
                    t.endpoint
                )
            })?
            .into_inner();
        results.push(MemberDefragResult {
            endpoint: t.endpoint,
            member_id: t.member_id,
            role: role.to_string(),
            db_size_before: t.db_size_before,
            db_size_after: after.db_size,
            db_size_in_use_after: after.db_size_in_use,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        });
    }

    Ok(ClusterDefragReport { results })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kvox_mvcc::PutCmd;
    use kvox_storage::{
        ColdLogConfig, DiskColdLog, EncryptionConfig, EncryptionKeySpec, Snapshot, SnapshotStore,
        SyncMode, Wal, WalConfig,
    };

    #[test]
    fn test_inspect_and_verify_encrypted_data_dir_and_detect_corruption() {
        let dir = tempfile::tempdir().expect("tempdir");
        let enc_cfg = EncryptionConfig::from_aesgcm_keys(
            vec![EncryptionKeySpec {
                name: "sre-k1".into(),
                secret: [0x33; 32],
            }],
            false,
        )
        .expect("enc cfg");
        let enc = EncryptionProvider::from_config_deterministic(&enc_cfg, 99).expect("enc");

        let cold_dir = dir.path().join("cold");
        let snap_dir = dir.path().join("snap");
        let wal_dir = dir.path().join("wal");

        let mut cold_cfg = ColdLogConfig::new(&cold_dir, SyncMode::Fsync);
        cold_cfg.encryption = Some(Arc::clone(&enc));
        let cold: Arc<dyn ColdBackend> = Arc::new(DiskColdLog::open(cold_cfg).expect("cold"));
        let mvcc = MvccStore::with_cold_backend(Arc::clone(&cold), MvccConfig::default());
        for i in 0..12 {
            let k = format!("/registry/pods/default/pod-{i:02}");
            let v = "P".repeat(200);
            mvcc.apply(&StateMachineCommand::Put(PutCmd {
                key: Bytes::from(k),
                value: Bytes::from(v),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .expect("put pod");
        }
        for i in 0..4 {
            let k = format!("/registry/secrets/kube-system/sec-{i:02}");
            let v = "S".repeat(8192); // > 4 KiB inline threshold -> spills into encrypted ColdLog!
            mvcc.apply(&StateMachineCommand::Put(PutCmd {
                key: Bytes::from(k),
                value: Bytes::from(v),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .expect("put secret");
        }
        cold.sync().expect("sync cold");

        // Persist encrypted V4 full snapshot.
        let snap_cap = mvcc.snapshot_local_full().expect("snap");
        let env = kvox_consensus::encode_snapshot_envelope_v3(
            &kvox_consensus::SnapshotEnvelopeMeta::default(),
            &snap_cap.data,
        );
        let snap_store =
            SnapshotStore::open_with_encryption(&snap_dir, SyncMode::Fsync, Some(Arc::clone(&enc)))
                .expect("snap store");
        snap_store
            .save(&Snapshot {
                last_index: 16,
                last_term: 1,
                kind: SnapshotKind::Full,
                base_index: 0,
                data: env,
            })
            .expect("save snap");

        // Persist encrypted WAL entry beyond snapshot.
        let mut wal_cfg = WalConfig::new(&wal_dir, SyncMode::Fsync);
        wal_cfg.encryption = Some(Arc::clone(&enc));
        let (mut wal, _) = Wal::open(wal_cfg).expect("wal");
        let post_cmd = StateMachineCommand::Put(PutCmd {
            key: Bytes::from_static(b"/registry/configmaps/cm-1"),
            value: Bytes::from_static(b"wal-only-val"),
            lease: 0,
            prev_kv: false,
            ignore_value: false,
            ignore_lease: false,
        });
        let mut framed = Vec::new();
        framed.push(0u8); // flags = Normal, no propose_id
        framed.extend_from_slice(&post_cmd.encode());
        wal.append_batch(&[WalRecord::EntryBatch(vec![WalEntry {
            index: 17,
            term: 1,
            data: Bytes::from(framed),
        }])])
        .expect("wal append");
        drop(wal);

        // 1. Inspect WITHOUT encryption config still reports KeyIDs & CRC health read-only.
        let r_nokey = inspect_data_dir(dir.path(), None, 5, 2).expect("inspect nokey");
        assert_eq!(r_nokey.wal_crc_errors, 0);
        assert_eq!(r_nokey.cold_errors, 0);
        assert!(r_nokey.key_id_distribution.contains_key("sre-k1"));
        assert!(r_nokey.mvcc_note.is_some());

        // 2. Inspect WITH encryption config reports revision range + Top-N prefix usage!
        let r_ok = inspect_data_dir(dir.path(), Some(Arc::clone(&enc)), 5, 2).expect("inspect ok");
        assert_eq!(r_ok.revision_current, Some(18));
        assert_eq!(r_ok.live_key_count, Some(17));
        assert_eq!(r_ok.top_prefixes[0].prefix, "/registry/secrets");
        assert_eq!(r_ok.top_prefixes[0].key_count, 4);
        assert_eq!(r_ok.top_prefixes[1].prefix, "/registry/pods");
        assert_eq!(r_ok.top_prefixes[1].key_count, 12);

        // 3. Verify passes with right key, fails without key, fails after 1-byte cold tamper!
        let v_ok = verify_data_dir(dir.path(), Some(Arc::clone(&enc))).expect("verify ok");
        assert!(v_ok.healthy, "errors: {:?}", v_ok.errors);
        assert_eq!(v_ok.replay_revision, Some(18));
        assert_eq!(v_ok.replay_key_count, Some(17));

        let v_nokey = verify_data_dir(dir.path(), None).expect("verify nokey");
        assert!(!v_nokey.healthy, "must fail closed without encryption key");

        // Corrupt 1 byte in a cold segment -> verify must detect & report error!
        let cseg = cold_seg_path(&cold_dir, 1);
        let mut raw = fs::read(&cseg).expect("read cseg");
        let mid = raw.len() / 2;
        raw[mid] ^= 0x01;
        fs::write(&cseg, raw).expect("tamper cseg");
        let v_bad = verify_data_dir(dir.path(), Some(Arc::clone(&enc))).expect("verify bad");
        assert!(!v_bad.healthy, "1-byte cold corruption must fail verify");
        assert!(v_bad.errors.iter().any(|e| e.contains("cold")));
    }
}
