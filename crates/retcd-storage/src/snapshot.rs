use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;

use crate::error::{Result, StorageError};
use crate::fsync::{set_nocache, sync_dir, sync_file, SyncMode};
use crate::pacer::{write_rate_limited, IoPacer};

const SNAP_MAGIC: [u8; 4] = *b"RSNP";
const SNAP_VERSION_V1: u32 = 1;
const SNAP_VERSION_V2: u32 = 2;

/// Default rate cap for background snapshot writes (24 MiB/s) so background flushes
/// never saturate NVMe write queues or inflate foreground WAL `F_FULLFSYNC` p999 latency.
pub const DEFAULT_SNAP_RATE_BYTES_PER_SEC: u64 = 24 * 1024 * 1024;
const SNAP_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotKind {
    Full = 1,
    Delta = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub last_index: u64,
    pub last_term: u64,
    pub kind: SnapshotKind,
    /// For `SnapshotKind::Delta`, the `last_index` of the `Full` base snapshot it builds upon.
    pub base_index: u64,
    pub data: Bytes,
}

impl Snapshot {
    pub fn full(last_index: u64, last_term: u64, data: Bytes) -> Self {
        Self {
            last_index,
            last_term,
            kind: SnapshotKind::Full,
            base_index: 0,
            data,
        }
    }

    pub fn delta(last_index: u64, last_term: u64, base_index: u64, data: Bytes) -> Self {
        Self {
            last_index,
            last_term,
            kind: SnapshotKind::Delta,
            base_index,
            data,
        }
    }
}

/// Durable atomic CRC32C-verified snapshot store supporting both full checkpoints and
/// incremental delta chains with rate-limited `F_NOCACHE` background flushing.
#[derive(Debug, Clone)]
pub struct SnapshotStore {
    dir: PathBuf,
    sync_mode: SyncMode,
    retain_full_count: usize,
}

impl SnapshotStore {
    pub fn open(dir: impl Into<PathBuf>, sync_mode: SyncMode) -> Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        cleanup_tmp_files(&dir);
        Ok(Self {
            dir,
            sync_mode,
            retain_full_count: 2,
        })
    }

    pub fn save(&self, snap: &Snapshot) -> Result<PathBuf> {
        self.save_paced(snap, 0, None)
    }

    /// Saves a snapshot with `F_NOCACHE`, chunked byte-rate limiting, and WAL-gap pacing
    /// so background snapshot I/O never induces tail-latency spikes on foreground commits.
    pub fn save_paced(
        &self,
        snap: &Snapshot,
        rate_bytes_per_sec: u64,
        pacer: Option<&IoPacer>,
    ) -> Result<PathBuf> {
        let final_name = match snap.kind {
            SnapshotKind::Full => {
                format!("snap-{:020}-{:020}.bin", snap.last_index, snap.last_term)
            }
            SnapshotKind::Delta => {
                format!(
                    "delta-{:020}-{:020}-{:020}.bin",
                    snap.base_index, snap.last_index, snap.last_term
                )
            }
        };
        let tmp_path = self.dir.join(format!("{final_name}.tmp"));
        let final_path = self.dir.join(&final_name);

        // v2 header (41 bytes):
        // magic(4) + version(4) + kind(1) + base_index(8) + last_index(8) + last_term(8) + len(8)
        let mut header = Vec::with_capacity(41);
        header.extend_from_slice(&SNAP_MAGIC);
        header.extend_from_slice(&SNAP_VERSION_V2.to_le_bytes());
        header.push(snap.kind as u8);
        header.extend_from_slice(&snap.base_index.to_le_bytes());
        header.extend_from_slice(&snap.last_index.to_le_bytes());
        header.extend_from_slice(&snap.last_term.to_le_bytes());
        header.extend_from_slice(&(snap.data.len() as u64).to_le_bytes());

        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&header);
        hasher.update(&snap.data);
        let crc = hasher.finalize();

        {
            let mut f = File::create(&tmp_path)?;
            let _ = set_nocache(&f, true);
            f.write_all(&header)?;
            write_rate_limited(
                &mut f,
                &snap.data,
                rate_bytes_per_sec,
                SNAP_CHUNK_BYTES,
                pacer,
            )?;
            f.write_all(&crc.to_le_bytes())?;
            if let Some(p) = pacer {
                // Space out background `F_FULLFSYNC` barriers when foreground WAL is busy so
                // `cold.sync()` and `snap.tmp` never stack back-to-back NVMe cache flushes!
                if p.is_wal_busy(20_000) {
                    std::thread::sleep(Duration::from_millis(30));
                }
                p.wait_for_background_sync_slot(Duration::from_millis(25));
            }
            sync_file(&f, self.sync_mode)?;
            // On Linux, `POSIX_FADV_DONTNEED` evicts clean pages after sync; on macOS this is a no-op.
            let _ = set_nocache(&f, true);
        }

        fs::rename(&tmp_path, &final_path)?;
        if let Some(p) = pacer {
            if p.is_wal_busy(20_000) {
                std::thread::sleep(Duration::from_millis(30));
            }
            p.wait_for_background_sync_slot(Duration::from_millis(25));
        }
        sync_dir(&self.dir, self.sync_mode)?;
        self.prune_old()?;
        Ok(final_path)
    }

    /// Loads the latest readable full base snapshot plus all readable incremental deltas
    /// chained on top of it (sorted ascending by `last_index`).
    ///
    /// Finalized snapshots are written via `F_FULLFSYNC` + atomic `rename()`, so any CRC32C
    /// or structural mismatch on a finalized base or delta file indicates silent disk bit-rot
    /// and returns an error refusing startup rather than silently losing committed state.
    pub fn load_latest_chain(&self) -> Result<Option<(Snapshot, Vec<Snapshot>)>> {
        let (mut fulls, deltas) = self.list_all_snapshots()?;
        fulls.sort_by_key(|b| std::cmp::Reverse(b.0));

        let Some((_idx, path)) = fulls.into_iter().next() else {
            return Ok(None);
        };
        let base = read_snapshot(&path)?;
        if base.kind != SnapshotKind::Full {
            return Err(StorageError::InvalidSnapshot(format!(
                "expected Full snapshot at {}, got {:?}",
                path.display(),
                base.kind
            )));
        }
        let mut matching_deltas: Vec<(u64, PathBuf)> = deltas
            .iter()
            .filter(|(base_idx, last_idx, _)| {
                *base_idx == base.last_index && *last_idx > base.last_index
            })
            .map(|(_, last_idx, p)| (*last_idx, p.clone()))
            .collect();
        matching_deltas.sort_by_key(|(idx, _)| *idx);

        let mut chain = Vec::with_capacity(matching_deltas.len());
        for (_didx, dpath) in matching_deltas {
            let d = read_snapshot(&dpath)?;
            if d.kind != SnapshotKind::Delta || d.base_index != base.last_index {
                return Err(StorageError::InvalidSnapshot(format!(
                    "delta snapshot header mismatch at {}",
                    dpath.display()
                )));
            }
            chain.push(d);
        }
        Ok(Some((base, chain)))
    }

    /// Loads the latest readable full snapshot (backwards-compatible helper).
    pub fn load_latest(&self) -> Result<Option<Snapshot>> {
        Ok(self.load_latest_chain()?.map(|(base, _)| base))
    }

    /// Total bytes on disk occupied by snapshot files.
    pub fn disk_bytes(&self) -> u64 {
        let mut total = 0u64;
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                if let Ok(meta) = entry.metadata() {
                    if meta.is_file() {
                        total += meta.len();
                    }
                }
            }
        }
        total
    }

    #[allow(clippy::type_complexity)]
    fn list_all_snapshots(&self) -> Result<(Vec<(u64, PathBuf)>, Vec<(u64, u64, PathBuf)>)> {
        let mut fulls = Vec::new();
        let mut deltas = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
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
                    if let (Ok(base_idx), Ok(last_idx)) =
                        (base_s.parse::<u64>(), last_s.parse::<u64>())
                    {
                        deltas.push((base_idx, last_idx, entry.path()));
                    }
                }
            }
        }
        Ok((fulls, deltas))
    }

    fn prune_old(&self) -> Result<()> {
        let (mut fulls, deltas) = self.list_all_snapshots()?;
        fulls.sort_by_key(|b| std::cmp::Reverse(b.0));
        let mut kept_bases = rustc_hash::FxHashSet::default();
        for (idx, _) in fulls.iter().take(self.retain_full_count) {
            kept_bases.insert(*idx);
        }
        for (_idx, path) in fulls.into_iter().skip(self.retain_full_count) {
            let _ = fs::remove_file(path);
        }
        for (base_idx, _last_idx, path) in deltas {
            if !kept_bases.contains(&base_idx) {
                let _ = fs::remove_file(path);
            }
        }
        Ok(())
    }
}

fn cleanup_tmp_files(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Some(s) = entry.file_name().to_str() {
                if s.ends_with(".tmp") {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

fn read_snapshot(path: &Path) -> Result<Snapshot> {
    let mut raw = Vec::new();
    File::open(path)?.read_to_end(&mut raw)?;
    if raw.len() < 36 {
        return Err(StorageError::InvalidSnapshot("file too short".into()));
    }
    if raw[0..4] != SNAP_MAGIC {
        return Err(StorageError::InvalidSnapshot("bad magic".into()));
    }
    let version = u32::from_le_bytes(raw[4..8].try_into().unwrap_or([0; 4]));
    match version {
        SNAP_VERSION_V1 => {
            let last_index = u64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
            let last_term = u64::from_le_bytes(raw[16..24].try_into().unwrap_or([0; 8]));
            let payload_len = u64::from_le_bytes(raw[24..32].try_into().unwrap_or([0; 8])) as usize;
            if 32 + payload_len + 4 != raw.len() {
                return Err(StorageError::InvalidSnapshot("v1 length mismatch".into()));
            }
            let stored_crc = u32::from_le_bytes(
                raw[32 + payload_len..36 + payload_len]
                    .try_into()
                    .unwrap_or([0; 4]),
            );
            let computed_crc = crc32fast::hash(&raw[..32 + payload_len]);
            if stored_crc != computed_crc {
                return Err(StorageError::InvalidSnapshot("crc32c mismatch".into()));
            }
            Ok(Snapshot::full(
                last_index,
                last_term,
                Bytes::copy_from_slice(&raw[32..32 + payload_len]),
            ))
        }
        SNAP_VERSION_V2 => {
            if raw.len() < 45 {
                return Err(StorageError::InvalidSnapshot("v2 file too short".into()));
            }
            let kind = match raw[8] {
                1 => SnapshotKind::Full,
                2 => SnapshotKind::Delta,
                other => {
                    return Err(StorageError::InvalidSnapshot(format!(
                        "unknown snapshot kind {other}"
                    )))
                }
            };
            let base_index = u64::from_le_bytes(raw[9..17].try_into().unwrap_or([0; 8]));
            let last_index = u64::from_le_bytes(raw[17..25].try_into().unwrap_or([0; 8]));
            let last_term = u64::from_le_bytes(raw[25..33].try_into().unwrap_or([0; 8]));
            let payload_len = u64::from_le_bytes(raw[33..41].try_into().unwrap_or([0; 8])) as usize;
            if 41 + payload_len + 4 != raw.len() {
                return Err(StorageError::InvalidSnapshot("v2 length mismatch".into()));
            }
            let stored_crc = u32::from_le_bytes(
                raw[41 + payload_len..45 + payload_len]
                    .try_into()
                    .unwrap_or([0; 4]),
            );
            let computed_crc = crc32fast::hash(&raw[..41 + payload_len]);
            if stored_crc != computed_crc {
                return Err(StorageError::InvalidSnapshot("crc32c mismatch".into()));
            }
            Ok(Snapshot {
                last_index,
                last_term,
                kind,
                base_index,
                data: Bytes::copy_from_slice(&raw[41..41 + payload_len]),
            })
        }
        other => Err(StorageError::InvalidSnapshot(format!(
            "unsupported version {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_snapshot_save_load_prune_and_delta_chain() {
        let dir = tempdir().expect("tempdir");
        let store = SnapshotStore::open(dir.path(), SyncMode::Fsync).expect("open");
        assert!(store.load_latest().expect("load empty").is_none());

        for idx in [10u64, 20, 30] {
            store
                .save_paced(
                    &Snapshot::full(idx, 2, Bytes::from(format!("snap-body-{idx}"))),
                    DEFAULT_SNAP_RATE_BYTES_PER_SEC,
                    None,
                )
                .expect("save");
        }
        store
            .save_paced(
                &Snapshot::delta(35, 2, 30, Bytes::from_static(b"delta-35")),
                DEFAULT_SNAP_RATE_BYTES_PER_SEC,
                None,
            )
            .expect("save d1");
        store
            .save_paced(
                &Snapshot::delta(42, 3, 30, Bytes::from_static(b"delta-42")),
                DEFAULT_SNAP_RATE_BYTES_PER_SEC,
                None,
            )
            .expect("save d2");

        let (base, deltas) = store
            .load_latest_chain()
            .expect("load chain")
            .expect("some");
        assert_eq!(base.last_index, 30);
        assert_eq!(base.data, Bytes::from_static(b"snap-body-30"));
        assert_eq!(deltas.len(), 2);
        assert_eq!(deltas[0].last_index, 35);
        assert_eq!(deltas[1].last_index, 42);
        let (fulls, _) = store.list_all_snapshots().expect("list");
        assert_eq!(fulls.len(), 2);

        // Silent bit-rot in finalized delta snapshot MUST be detected and refuse startup!
        let delta_path = dir
            .path()
            .join(format!("delta-{:020}-{:020}-{:020}.bin", 30, 42, 3));
        {
            let mut raw = fs::read(&delta_path).expect("read delta");
            raw[42] ^= 0x01; // Flip a single bit in payload
            fs::write(&delta_path, raw).expect("write bitrot");
        }
        assert!(
            matches!(
                store.load_latest_chain(),
                Err(StorageError::InvalidSnapshot(_))
            ),
            "bit-rot in finalized delta snapshot must fail startup"
        );
    }
}
