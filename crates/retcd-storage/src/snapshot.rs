use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use bytes::Bytes;

use crate::error::{Result, StorageError};
use crate::fsync::{sync_dir, sync_file, SyncMode};

const SNAP_MAGIC: [u8; 4] = *b"RSNP";
const SNAP_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub last_index: u64,
    pub last_term: u64,
    pub data: Bytes,
}

/// Durable atomic CRC32C-verified snapshot store.
#[derive(Debug, Clone)]
pub struct SnapshotStore {
    dir: PathBuf,
    sync_mode: SyncMode,
    retain_count: usize,
}

impl SnapshotStore {
    pub fn open(dir: impl Into<PathBuf>, sync_mode: SyncMode) -> Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            sync_mode,
            retain_count: 2,
        })
    }

    pub fn save(&self, snap: &Snapshot) -> Result<PathBuf> {
        let final_name = format!("snap-{:020}-{:020}.bin", snap.last_index, snap.last_term);
        let tmp_path = self.dir.join(format!("{final_name}.tmp"));
        let final_path = self.dir.join(&final_name);

        let mut header = Vec::with_capacity(32);
        header.extend_from_slice(&SNAP_MAGIC);
        header.extend_from_slice(&SNAP_VERSION.to_le_bytes());
        header.extend_from_slice(&snap.last_index.to_le_bytes());
        header.extend_from_slice(&snap.last_term.to_le_bytes());
        header.extend_from_slice(&(snap.data.len() as u64).to_le_bytes());

        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&header);
        hasher.update(&snap.data);
        let crc = hasher.finalize();

        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(&header)?;
            f.write_all(&snap.data)?;
            f.write_all(&crc.to_le_bytes())?;
            sync_file(&f, self.sync_mode)?;
        }

        fs::rename(&tmp_path, &final_path)?;
        sync_dir(&self.dir, self.sync_mode)?;
        self.prune_old()?;
        Ok(final_path)
    }

    pub fn load_latest(&self) -> Result<Option<Snapshot>> {
        let mut files = self.list_snapshots()?;
        files.sort_by(|a, b| b.0.cmp(&a.0));
        for (_idx, path) in files {
            match read_snapshot(&path) {
                Ok(snap) => return Ok(Some(snap)),
                Err(e) => {
                    tracing::warn!(?path, error = %e, "skipping unreadable snapshot");
                }
            }
        }
        Ok(None)
    }

    fn list_snapshots(&self) -> Result<Vec<(u64, PathBuf)>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            if let Some(rest) = s.strip_prefix("snap-").and_then(|r| r.strip_suffix(".bin")) {
                let mut parts = rest.split('-');
                if let Some(idx_str) = parts.next() {
                    if let Ok(idx) = idx_str.parse::<u64>() {
                        out.push((idx, entry.path()));
                    }
                }
            }
        }
        Ok(out)
    }

    fn prune_old(&self) -> Result<()> {
        let mut files = self.list_snapshots()?;
        files.sort_by(|a, b| b.0.cmp(&a.0));
        for (_idx, path) in files.into_iter().skip(self.retain_count) {
            let _ = fs::remove_file(path);
        }
        Ok(())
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
    if version != SNAP_VERSION {
        return Err(StorageError::InvalidSnapshot(format!(
            "unsupported version {version}"
        )));
    }
    let last_index = u64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
    let last_term = u64::from_le_bytes(raw[16..24].try_into().unwrap_or([0; 8]));
    let payload_len = u64::from_le_bytes(raw[24..32].try_into().unwrap_or([0; 8])) as usize;
    if 32 + payload_len + 4 != raw.len() {
        return Err(StorageError::InvalidSnapshot("length mismatch".into()));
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
    let data = Bytes::copy_from_slice(&raw[32..32 + payload_len]);
    Ok(Snapshot {
        last_index,
        last_term,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_snapshot_save_load_prune() {
        let dir = tempdir().expect("tempdir");
        let store = SnapshotStore::open(dir.path(), SyncMode::Fsync).expect("open");
        assert!(store.load_latest().expect("load empty").is_none());

        for idx in [10u64, 20, 30] {
            store
                .save(&Snapshot {
                    last_index: idx,
                    last_term: 2,
                    data: Bytes::from(format!("snap-body-{idx}")),
                })
                .expect("save");
        }
        let latest = store.load_latest().expect("load").expect("some");
        assert_eq!(latest.last_index, 30);
        assert_eq!(latest.data, Bytes::from_static(b"snap-body-30"));
        assert_eq!(store.list_snapshots().expect("list").len(), 2);
    }
}
