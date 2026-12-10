//! Offline disaster-recovery snapshot container (`RSDB` v1) compatible with
//! `etcdctl snapshot save` (512-byte-aligned body + trailing 32-byte SHA-256 checksum)
//! and `retcdutl snapshot status` / `retcdutl snapshot restore`.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use retcd_consensus::{encode_snapshot_envelope_v2, ClusterConfig, MemberInfo};
use retcd_mvcc::{MvccConfig, MvccStore, RangeCmd};
use retcd_storage::{
    ColdBackend, ColdLogConfig, DiskColdLog, Snapshot, SnapshotStore, SyncMode, Wal, WalConfig,
    WalHardState, WalRecord,
};
use sha2::{Digest, Sha256};

use crate::config::PeerSpec;
use crate::node::RetcdNode;

/// Offline snapshot container magic (`RSDB` = retcd snapshot database).
pub const OFFLINE_SNAP_MAGIC: [u8; 4] = *b"RSDB";
pub const OFFLINE_SNAP_VERSION: u32 = 1;
pub const OFFLINE_SNAP_HEADER_LEN: usize = 64;
/// `etcdctl snapshot save` verifies `hasChecksum(size) := (size % 512) == sha256.Size (32)`.
pub const OFFLINE_SNAP_ALIGN: usize = 512;
/// Streaming chunk size matching stock etcd's `snapshotSendBufferSize` (32 KiB).
pub const OFFLINE_SNAP_STREAM_CHUNK: usize = 32 * 1024;

/// Built in-memory offline snapshot ready to stream over `Maintenance.Snapshot`.
#[derive(Debug, Clone)]
pub struct OfflineSnapshot {
    pub revision: i64,
    /// 512-byte-aligned container body (`RSDB` v1 header + `MVCP` payload + zero padding).
    pub body: Bytes,
    /// Trailing 32-byte SHA-256 digest of `body`.
    pub sha256: [u8; 32],
}

/// Verified metadata extracted from an offline snapshot file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineSnapshotInfo {
    pub version: u32,
    pub revision: i64,
    pub compact_revision: i64,
    pub raft_index: u64,
    pub raft_term: u64,
    pub kv_hash: u32,
    pub key_count: u64,
    pub payload_len: u64,
    pub total_size: u64,
    pub sha256_hex: String,
}

/// Captures a consistent, portable, SHA-256-protected offline snapshot from a live `RetcdNode`.
pub fn build_offline_snapshot(node: &RetcdNode) -> OfflineSnapshot {
    let mvcp = node.mvcc.snapshot_bytes();
    let (kv_hash, rev, compact_rev) = node.mvcc.hash_kv(0).unwrap_or((
        0,
        node.mvcc.current_revision(),
        node.mvcc.compacted_revision(),
    ));
    let key_count = node
        .mvcc
        .range(&RangeCmd {
            key: Bytes::from_static(&[0]),
            range_end: Bytes::from_static(&[0]),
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
        })
        .map_or(0, |r| r.count.max(0) as u64);

    build_offline_snapshot_from_parts(
        &mvcp,
        rev,
        compact_rev,
        node.applied_index(),
        node.current_term(),
        kv_hash,
        key_count,
    )
}

/// Pure constructor for an offline snapshot container from its constituent fields.
pub fn build_offline_snapshot_from_parts(
    mvcp_payload: &[u8],
    revision: i64,
    compact_revision: i64,
    raft_index: u64,
    raft_term: u64,
    kv_hash: u32,
    key_count: u64,
) -> OfflineSnapshot {
    let raw_len = OFFLINE_SNAP_HEADER_LEN + mvcp_payload.len();
    let aligned_len = raw_len.div_ceil(OFFLINE_SNAP_ALIGN).max(1) * OFFLINE_SNAP_ALIGN;

    let mut buf = BytesMut::with_capacity(aligned_len);
    buf.put_slice(&OFFLINE_SNAP_MAGIC);
    buf.put_u32_le(OFFLINE_SNAP_VERSION);
    buf.put_i64_le(revision);
    buf.put_i64_le(compact_revision);
    buf.put_u64_le(raft_index);
    buf.put_u64_le(raft_term);
    buf.put_u32_le(kv_hash);
    buf.put_u32_le(0); // reserved
    buf.put_u64_le(key_count);
    buf.put_u64_le(mvcp_payload.len() as u64);
    debug_assert_eq!(buf.len(), OFFLINE_SNAP_HEADER_LEN);

    buf.put_slice(mvcp_payload);
    let pad = aligned_len - buf.len();
    if pad > 0 {
        buf.put_bytes(0, pad);
    }
    debug_assert_eq!(buf.len() % OFFLINE_SNAP_ALIGN, 0);

    let body = buf.freeze();
    let digest = Sha256::digest(&body);
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&digest);

    OfflineSnapshot {
        revision,
        body,
        sha256,
    }
}

/// Validates framing, 512-byte alignment, trailing SHA-256 checksum, and `RSDB` v1 header,
/// returning verified metadata and a zero-copy slice of the embedded `MVCP` payload.
pub fn parse_and_verify_offline_snapshot(
    raw: &[u8],
) -> Result<(OfflineSnapshotInfo, &[u8]), String> {
    if raw.len() < OFFLINE_SNAP_ALIGN + 32 {
        return Err(format!(
            "snapshot file too small ({} bytes; expected >= {})",
            raw.len(),
            OFFLINE_SNAP_ALIGN + 32
        ));
    }
    if (raw.len() % OFFLINE_SNAP_ALIGN) != 32 {
        return Err(format!(
            "snapshot file length {} does not end with 512-byte-aligned body + 32-byte SHA-256 checksum",
            raw.len()
        ));
    }

    let body_len = raw.len() - 32;
    let (body, expected_sha) = raw.split_at(body_len);
    let actual_sha = Sha256::digest(body);
    if actual_sha.as_slice() != expected_sha {
        return Err(format!(
            "snapshot SHA-256 checksum mismatch (expected {}, got {})",
            hex_encode(expected_sha),
            hex_encode(actual_sha.as_slice())
        ));
    }

    if body[0..4] != OFFLINE_SNAP_MAGIC {
        return Err(format!(
            "invalid snapshot magic {:?}; expected {:?}",
            &body[0..4],
            OFFLINE_SNAP_MAGIC
        ));
    }
    let version = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
    if version != OFFLINE_SNAP_VERSION {
        return Err(format!(
            "unsupported snapshot container version {version} (expected {OFFLINE_SNAP_VERSION})"
        ));
    }

    let revision = i64::from_le_bytes(
        body[8..16]
            .try_into()
            .map_err(|_| "corrupt revision field".to_string())?,
    );
    let compact_revision = i64::from_le_bytes(
        body[16..24]
            .try_into()
            .map_err(|_| "corrupt compact_revision field".to_string())?,
    );
    let raft_index = u64::from_le_bytes(
        body[24..32]
            .try_into()
            .map_err(|_| "corrupt raft_index field".to_string())?,
    );
    let raft_term = u64::from_le_bytes(
        body[32..40]
            .try_into()
            .map_err(|_| "corrupt raft_term field".to_string())?,
    );
    let kv_hash = u32::from_le_bytes([body[40], body[41], body[42], body[43]]);
    let key_count = u64::from_le_bytes(
        body[48..56]
            .try_into()
            .map_err(|_| "corrupt key_count field".to_string())?,
    );
    let payload_len = u64::from_le_bytes(
        body[56..64]
            .try_into()
            .map_err(|_| "corrupt payload_len field".to_string())?,
    );

    let payload_end = OFFLINE_SNAP_HEADER_LEN
        .checked_add(payload_len as usize)
        .ok_or_else(|| "snapshot payload_len overflow".to_string())?;
    if payload_end > body.len() {
        return Err(format!(
            "snapshot payload_len {} exceeds body size {}",
            payload_len,
            body.len() - OFFLINE_SNAP_HEADER_LEN
        ));
    }
    if body[payload_end..].iter().any(|&b| b != 0) {
        return Err("non-zero bytes found in snapshot alignment padding".to_string());
    }

    let info = OfflineSnapshotInfo {
        version,
        revision,
        compact_revision,
        raft_index,
        raft_term,
        kv_hash,
        key_count,
        payload_len,
        total_size: raw.len() as u64,
        sha256_hex: hex_encode(actual_sha.as_slice()),
    };
    Ok((info, &body[OFFLINE_SNAP_HEADER_LEN..payload_end]))
}

/// Reads and verifies an offline snapshot file on disk (used by `retcdutl snapshot status`).
pub fn inspect_offline_snapshot(path: &Path) -> Result<OfflineSnapshotInfo, String> {
    let raw =
        fs::read(path).map_err(|e| format!("failed to read snapshot '{}': {e}", path.display()))?;
    let (info, _payload) = parse_and_verify_offline_snapshot(&raw)?;
    Ok(info)
}

/// Restores a verified offline snapshot into a fresh node `data_dir` initialized for a
/// brand-new Raft cluster topology (`wal/`, `snap/`, `cold/`), preserving all KV entries,
/// uncompacted history, leases, alarms, and exact `revision` / `compact_revision`.
#[allow(clippy::too_many_arguments)]
pub fn restore_offline_snapshot(
    snap_path: &Path,
    data_dir: &Path,
    node_id: u64,
    name: String,
    peers: &[PeerSpec],
    peer_tls: bool,
    client_tls: bool,
    sync_mode: SyncMode,
) -> Result<OfflineSnapshotInfo, String> {
    if peers.is_empty() {
        return Err("at least one peer must be specified in --peers".to_string());
    }
    if !peers.iter().any(|p| p.id == node_id) {
        return Err(format!(
            "local node --id {node_id} must be present in --peers"
        ));
    }

    // Refuse to overwrite an existing non-empty data directory (matching `etcdutl snapshot restore`).
    if data_dir.exists() {
        let mut entries = fs::read_dir(data_dir)
            .map_err(|e| format!("failed to inspect data-dir '{}': {e}", data_dir.display()))?;
        if entries.next().is_some() {
            return Err(format!(
                "data-dir '{}' already exists and is not empty; refusing to overwrite",
                data_dir.display()
            ));
        }
    }

    let raw = fs::read(snap_path)
        .map_err(|e| format!("failed to read snapshot '{}': {e}", snap_path.display()))?;
    let (info, mvcp_payload) = parse_and_verify_offline_snapshot(&raw)?;

    let p_scheme = if peer_tls { "https" } else { "http" };
    let c_scheme = if client_tls { "https" } else { "http" };
    let members: Vec<MemberInfo> = peers
        .iter()
        .map(|p| MemberInfo {
            id: p.id,
            name: if p.id == node_id {
                name.clone()
            } else if !p.name.is_empty() {
                p.name.clone()
            } else {
                format!("node-{}", p.id)
            },
            peer_urls: vec![format!("{p_scheme}://{}", p.peer_addr)],
            client_urls: vec![format!("{c_scheme}://{}", p.client_addr)],
            is_learner: false,
        })
        .collect();
    let cluster_cfg = ClusterConfig::from_members(members);

    fs::create_dir_all(data_dir)
        .map_err(|e| format!("failed to create data-dir '{}': {e}", data_dir.display()))?;
    let wal_dir = data_dir.join("wal");
    let snap_dir = data_dir.join("snap");
    let cold_dir = data_dir.join("cold");

    // 1. Restore portable MVCC state into fresh DiskColdLog + MvccStore.
    let cold_cfg = ColdLogConfig::new(cold_dir, sync_mode);
    let cold_log = Arc::new(
        DiskColdLog::open(cold_cfg).map_err(|e| format!("failed to initialize cold log: {e}"))?,
    );
    let mvcc = MvccStore::with_cold_backend(cold_log.clone(), MvccConfig::default());
    mvcc.restore_snapshot(mvcp_payload)
        .map_err(|e| format!("failed to restore MVCC state from snapshot: {e}"))?;
    cold_log
        .sync()
        .map_err(|e| format!("failed to sync restored cold log: {e}"))?;

    // 2. Persist local full snapshot at (last_index = 1, last_term = 1) with new ClusterConfig.
    let local_full = mvcc
        .snapshot_local_full()
        .map_err(|e| format!("failed to capture restored local snapshot: {e}"))?;
    let enveloped = encode_snapshot_envelope_v2(&[], Some(&cluster_cfg), &local_full.data);
    let snap_store = SnapshotStore::open(snap_dir, sync_mode)
        .map_err(|e| format!("failed to open snapshot store: {e}"))?;
    snap_store
        .save(&Snapshot::full(1, 1, enveloped))
        .map_err(|e| format!("failed to persist restored local snapshot: {e}"))?;

    // 3. Initialize WAL with HardState(term=1) and committed ClusterConfig at index 1.
    let wal_cfg = WalConfig::new(wal_dir, sync_mode);
    let (mut wal, _rec) =
        Wal::open(wal_cfg).map_err(|e| format!("failed to open restored WAL: {e}"))?;
    wal.append_batch(&[
        WalRecord::HardState(WalHardState {
            term: 1,
            voted_for: None,
        }),
        WalRecord::ClusterConfig {
            commit_index: 1,
            data: cluster_cfg.encode(),
        },
    ])
    .map_err(|e| format!("failed to persist restored WAL metadata: {e}"))?;

    Ok(info)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use retcd_mvcc::{PutCmd, StateMachineCommand};
    use std::net::SocketAddr;

    #[test]
    fn test_offline_snapshot_roundtrip_bitrot_rejection_and_restore() {
        let store = MvccStore::new();
        for i in 0..15 {
            let cmd = StateMachineCommand::Put(PutCmd {
                key: Bytes::from(format!("k/{i:02}")),
                value: Bytes::from(format!("val-{i:02}")),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            });
            store.apply(&cmd).expect("apply put");
        }
        // Overwrite k/00 so uncompacted history is also preserved across restore.
        store
            .apply(&StateMachineCommand::Put(PutCmd {
                key: Bytes::from_static(b"k/00"),
                value: Bytes::from_static(b"val-00-v2"),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .expect("apply overwrite");

        let (kv_hash, cur_rev, comp_rev) = store.hash_kv(0).expect("hash_kv");
        let mvcp = store.snapshot_bytes();
        let snap = build_offline_snapshot_from_parts(&mvcp, cur_rev, comp_rev, 42, 3, kv_hash, 15);
        assert_eq!(snap.body.len() % OFFLINE_SNAP_ALIGN, 0);

        let mut file_bytes = Vec::with_capacity(snap.body.len() + 32);
        file_bytes.extend_from_slice(&snap.body);
        file_bytes.extend_from_slice(&snap.sha256);
        assert_eq!(file_bytes.len() % 512, 32);

        // 1. Corrupting a single bit anywhere must be rejected by SHA-256 check.
        let mut corrupted = file_bytes.clone();
        corrupted[100] ^= 0x01;
        assert!(parse_and_verify_offline_snapshot(&corrupted).is_err());

        // 2. Write valid snapshot file, inspect, and restore into a fresh data_dir.
        let tmp = tempfile::tempdir().expect("tempdir");
        let snap_file = tmp.path().join("cluster.snap");
        fs::write(&snap_file, &file_bytes).expect("write snap file");

        let info = inspect_offline_snapshot(&snap_file).expect("inspect");
        assert_eq!(info.revision, cur_rev);
        assert_eq!(info.key_count, 15);
        assert_eq!(info.kv_hash, kv_hash);
        assert_eq!(info.total_size, file_bytes.len() as u64);

        let peers = vec![
            PeerSpec {
                id: 1,
                name: "node-1".into(),
                peer_addr: "127.0.0.1:2480".parse::<SocketAddr>().expect("addr"),
                client_addr: "127.0.0.1:2479".parse::<SocketAddr>().expect("addr"),
            },
            PeerSpec {
                id: 2,
                name: "node-2".into(),
                peer_addr: "127.0.0.1:2482".parse::<SocketAddr>().expect("addr"),
                client_addr: "127.0.0.1:2481".parse::<SocketAddr>().expect("addr"),
            },
            PeerSpec {
                id: 3,
                name: "node-3".into(),
                peer_addr: "127.0.0.1:2484".parse::<SocketAddr>().expect("addr"),
                client_addr: "127.0.0.1:2483".parse::<SocketAddr>().expect("addr"),
            },
        ];

        let restored_dir = tmp.path().join("node1");
        restore_offline_snapshot(
            &snap_file,
            &restored_dir,
            1,
            "restored-1".into(),
            &peers,
            false,
            false,
            SyncMode::None,
        )
        .expect("restore");

        // Refusing to overwrite non-empty data_dir:
        assert!(restore_offline_snapshot(
            &snap_file,
            &restored_dir,
            1,
            "restored-1".into(),
            &peers,
            false,
            false,
            SyncMode::None,
        )
        .is_err());

        // Verify restored disk state opens cleanly with exact revision, hash, and history!
        let cold = Arc::new(
            DiskColdLog::open(ColdLogConfig::new(
                restored_dir.join("cold"),
                SyncMode::None,
            ))
            .expect("open cold"),
        );
        let restored_mvcc = MvccStore::with_cold_backend(cold, MvccConfig::default());
        let ss = SnapshotStore::open(restored_dir.join("snap"), SyncMode::None).expect("open ss");
        let (base, deltas) = ss.load_latest_chain().expect("load chain").expect("some");
        assert!(deltas.is_empty());
        assert_eq!(base.last_index, 1);
        assert_eq!(base.last_term, 1);
        let (_pids, cc, app) = retcd_consensus::decode_snapshot_envelope_v2(&base.data);
        assert_eq!(cc.expect("cluster_config").voter_count(), 3);
        restored_mvcc.restore_snapshot(&app).expect("restore mvcc");

        let (r_hash, r_rev, r_comp) = restored_mvcc.hash_kv(0).expect("r hash");
        assert_eq!(r_rev, cur_rev);
        assert_eq!(r_comp, comp_rev);
        assert_eq!(r_hash, kv_hash);

        let mk_range = |key: &'static [u8], rev: i64| RangeCmd {
            key: Bytes::from_static(key),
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
        };
        let latest = restored_mvcc
            .range(&mk_range(b"k/00", 0))
            .expect("range latest");
        assert_eq!(latest.kvs[0].value.as_ref(), b"val-00-v2");

        // Verify historical revision 2 (first write to k/00) is also preserved!
        let hist = restored_mvcc
            .range(&mk_range(b"k/00", 2))
            .expect("range hist");
        assert_eq!(hist.kvs[0].value.as_ref(), b"val-00");
    }
}
