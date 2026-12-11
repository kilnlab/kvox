use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Take, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_tmp_path(dir: &Path, final_name: &str) -> PathBuf {
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    dir.join(format!("{final_name}.{pid}-{seq}.tmp"))
}

use bytes::Bytes;

use crate::error::{Result, StorageError};
use crate::fsync::{set_nocache, sync_dir, sync_file, SyncMode};
use crate::pacer::{write_rate_limited, IoPacer};

const SNAP_MAGIC: [u8; 4] = *b"RSNP";
const SNAP_VERSION_V1: u32 = 1;
const SNAP_VERSION_V2: u32 = 2;
const SNAP_VERSION_V3: u32 = 3;

const V3_HEADER_LEN: usize = 33; // magic(4) + ver(4) + kind(1) + base_index(8) + last_index(8) + last_term(8)
const V3_FOOTER_LEN: usize = 12; // payload_len(8) + crc32c(4)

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

/// Verified on-disk snapshot file metadata supporting O(64 KiB) streaming payload reads
/// (without loading the entire snapshot into heap RAM).
#[derive(Debug, Clone)]
pub struct VerifiedSnapshotFile {
    pub path: PathBuf,
    pub last_index: u64,
    pub last_term: u64,
    pub kind: SnapshotKind,
    pub base_index: u64,
    pub payload_offset: u64,
    pub payload_len: u64,
}

impl VerifiedSnapshotFile {
    /// Opens a buffered `Read` positioned strictly over `[payload_offset .. payload_offset + payload_len)`.
    pub fn open_payload_reader(&self) -> Result<Take<BufReader<File>>> {
        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(self.payload_offset))?;
        Ok(BufReader::with_capacity(SNAP_CHUNK_BYTES, f).take(self.payload_len))
    }
}

/// Fixed-64 KiB streaming writer with incremental CRC32C and token-bucket rate pacing.
pub struct StreamingSnapshotWriter<'a> {
    file: File,
    buf: Vec<u8>,
    hasher: crc32fast::Hasher,
    payload_bytes: u64,
    rate_bytes_per_sec: u64,
    pacer: Option<&'a IoPacer>,
    start: Instant,
    paced_bytes: u64,
}

impl<'a> StreamingSnapshotWriter<'a> {
    fn new(
        mut file: File,
        header: &[u8],
        rate_bytes_per_sec: u64,
        pacer: Option<&'a IoPacer>,
    ) -> io::Result<Self> {
        let _ = set_nocache(&file, true);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(header);
        file.write_all(header)?;
        Ok(Self {
            file,
            buf: Vec::with_capacity(SNAP_CHUNK_BYTES),
            hasher,
            payload_bytes: 0,
            rate_bytes_per_sec,
            pacer,
            start: Instant::now(),
            paced_bytes: 0,
        })
    }

    fn flush_buf(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        if let Some(p) = self.pacer {
            p.wait_for_wal_gap(Duration::from_millis(8));
        }
        self.file.write_all(&self.buf)?;
        let n = self.buf.len() as u64;
        self.paced_bytes = self.paced_bytes.saturating_add(n);
        self.buf.clear();

        if let Some(expected_us) = self
            .paced_bytes
            .saturating_mul(1_000_000)
            .checked_div(self.rate_bytes_per_sec)
        {
            let actual_us = self.start.elapsed().as_micros() as u64;
            if expected_us > actual_us {
                let sleep_us = (expected_us - actual_us).min(20_000);
                std::thread::sleep(Duration::from_micros(sleep_us));
            }
        }
        Ok(())
    }

    fn finish(mut self, sync_mode: SyncMode) -> io::Result<u64> {
        self.flush_buf()?;
        let len_bytes = self.payload_bytes.to_le_bytes();
        self.hasher.update(&len_bytes);
        let crc = self.hasher.finalize();
        self.file.write_all(&len_bytes)?;
        self.file.write_all(&crc.to_le_bytes())?;
        if let Some(p) = self.pacer {
            if p.is_wal_busy(20_000) {
                std::thread::sleep(Duration::from_millis(30));
            }
            p.wait_for_background_sync_slot(Duration::from_millis(25));
        }
        sync_file(&self.file, sync_mode)?;
        let _ = set_nocache(&self.file, true);
        Ok(self.payload_bytes)
    }
}

impl Write for StreamingSnapshotWriter<'_> {
    fn write(&mut self, mut src: &[u8]) -> io::Result<usize> {
        let total = src.len();
        self.hasher.update(src);
        self.payload_bytes = self.payload_bytes.saturating_add(total as u64);

        while !src.is_empty() {
            let space = SNAP_CHUNK_BYTES.saturating_sub(self.buf.len());
            if space == 0 {
                self.flush_buf()?;
                continue;
            }
            let take = space.min(src.len());
            self.buf.extend_from_slice(&src[..take]);
            src = &src[take..];
            if self.buf.len() >= SNAP_CHUNK_BYTES {
                self.flush_buf()?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buf()
    }
}

/// Durable atomic CRC32C-verified snapshot store supporting both full checkpoints and
/// incremental delta chains with rate-limited `F_NOCACHE` background streaming I/O.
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

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn save(&self, snap: &Snapshot) -> Result<PathBuf> {
        self.save_paced(snap, 0, None)
    }

    /// Streams a V3 snapshot directly to disk using a fixed 64 KiB buffer and incremental
    /// CRC32C without ever staging the full snapshot in heap RAM.
    #[allow(clippy::too_many_arguments)]
    pub fn save_streaming_paced<F, T>(
        &self,
        kind: SnapshotKind,
        base_index: u64,
        last_index: u64,
        last_term: u64,
        rate_bytes_per_sec: u64,
        pacer: Option<&IoPacer>,
        write_payload: F,
    ) -> Result<(PathBuf, T)>
    where
        F: FnOnce(&mut StreamingSnapshotWriter<'_>) -> Result<T>,
    {
        let final_name = snapshot_filename(kind, base_index, last_index, last_term);
        let tmp_path = unique_tmp_path(&self.dir, &final_name);
        let final_path = self.dir.join(&final_name);

        let mut header = [0u8; V3_HEADER_LEN];
        header[0..4].copy_from_slice(&SNAP_MAGIC);
        header[4..8].copy_from_slice(&SNAP_VERSION_V3.to_le_bytes());
        header[8] = kind as u8;
        header[9..17].copy_from_slice(&base_index.to_le_bytes());
        header[17..25].copy_from_slice(&last_index.to_le_bytes());
        header[25..33].copy_from_slice(&last_term.to_le_bytes());

        let out = {
            let f = File::create(&tmp_path)?;
            let mut writer = StreamingSnapshotWriter::new(f, &header, rate_bytes_per_sec, pacer)?;
            let res = match write_payload(&mut writer) {
                Ok(v) => v,
                Err(e) => {
                    drop(writer);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e);
                }
            };
            if let Err(e) = writer.finish(self.sync_mode) {
                let _ = fs::remove_file(&tmp_path);
                return Err(StorageError::Io(e));
            }
            res
        };

        fs::rename(&tmp_path, &final_path)?;
        if let Some(p) = pacer {
            if p.is_wal_busy(20_000) {
                std::thread::sleep(Duration::from_millis(30));
            }
            p.wait_for_background_sync_slot(Duration::from_millis(25));
        }
        sync_dir(&self.dir, self.sync_mode)?;
        self.prune_old()?;
        Ok((final_path, out))
    }

    /// Saves a snapshot with `F_NOCACHE`, chunked byte-rate limiting, and WAL-gap pacing
    /// so background snapshot I/O never induces tail-latency spikes on foreground commits.
    pub fn save_paced(
        &self,
        snap: &Snapshot,
        rate_bytes_per_sec: u64,
        pacer: Option<&IoPacer>,
    ) -> Result<PathBuf> {
        let final_name =
            snapshot_filename(snap.kind, snap.base_index, snap.last_index, snap.last_term);
        let tmp_path = unique_tmp_path(&self.dir, &final_name);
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
                if p.is_wal_busy(20_000) {
                    std::thread::sleep(Duration::from_millis(30));
                }
                p.wait_for_background_sync_slot(Duration::from_millis(25));
            }
            sync_file(&f, self.sync_mode)?;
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

    /// Streaming CRC32C verification of the latest full base snapshot + chained deltas
    /// using O(64 KiB) RAM (works transparently across V1, V2, and streaming V3 files).
    pub fn open_latest_chain_streaming(
        &self,
    ) -> Result<Option<(VerifiedSnapshotFile, Vec<VerifiedSnapshotFile>)>> {
        let (mut fulls, deltas) = self.list_all_snapshots()?;
        fulls.sort_by_key(|b| std::cmp::Reverse(b.0));

        let Some((_idx, path)) = fulls.into_iter().next() else {
            return Ok(None);
        };
        let base = verify_snapshot_streaming(&path)?;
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
            let d = verify_snapshot_streaming(&dpath)?;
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

    /// Loads the latest readable full base snapshot plus all readable incremental deltas
    /// chained on top of it (sorted ascending by `last_index`).
    pub fn load_latest_chain(&self) -> Result<Option<(Snapshot, Vec<Snapshot>)>> {
        let Some((base_f, delta_fs)) = self.open_latest_chain_streaming()? else {
            return Ok(None);
        };
        let base = materialize_verified(&base_f)?;
        let mut deltas = Vec::with_capacity(delta_fs.len());
        for df in &delta_fs {
            deltas.push(materialize_verified(df)?);
        }
        Ok(Some((base, deltas)))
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

fn snapshot_filename(
    kind: SnapshotKind,
    base_index: u64,
    last_index: u64,
    last_term: u64,
) -> String {
    match kind {
        SnapshotKind::Full => format!("snap-{last_index:020}-{last_term:020}.bin"),
        SnapshotKind::Delta => {
            format!("delta-{base_index:020}-{last_index:020}-{last_term:020}.bin")
        }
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

fn materialize_verified(vf: &VerifiedSnapshotFile) -> Result<Snapshot> {
    let mut reader = vf.open_payload_reader()?;
    let mut data = Vec::with_capacity(vf.payload_len as usize);
    reader.read_to_end(&mut data)?;
    Ok(Snapshot {
        last_index: vf.last_index,
        last_term: vf.last_term,
        kind: vf.kind,
        base_index: vf.base_index,
        data: Bytes::from(data),
    })
}

/// Verifies a V1, V2, or V3 snapshot file in O(64 KiB) streaming RAM.
pub fn verify_snapshot_streaming(path: &Path) -> Result<VerifiedSnapshotFile> {
    let f = File::open(path)?;
    let file_len = f.metadata()?.len();
    if file_len < 36 {
        return Err(StorageError::InvalidSnapshot("file too short".into()));
    }
    let mut reader = BufReader::with_capacity(SNAP_CHUNK_BYTES, f);
    let mut prefix = [0u8; 8];
    reader.read_exact(&mut prefix)?;
    if prefix[0..4] != SNAP_MAGIC {
        return Err(StorageError::InvalidSnapshot("bad magic".into()));
    }
    let version = u32::from_le_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]);

    match version {
        SNAP_VERSION_V1 => {
            let mut rest_hdr = [0u8; 24];
            reader.read_exact(&mut rest_hdr)?;
            let last_index = u64::from_le_bytes(rest_hdr[0..8].try_into().unwrap_or([0; 8]));
            let last_term = u64::from_le_bytes(rest_hdr[8..16].try_into().unwrap_or([0; 8]));
            let payload_len = u64::from_le_bytes(rest_hdr[16..24].try_into().unwrap_or([0; 8]));
            if 32u64.saturating_add(payload_len).saturating_add(4) != file_len {
                return Err(StorageError::InvalidSnapshot("v1 length mismatch".into()));
            }
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(&prefix);
            hasher.update(&rest_hdr);
            stream_hash_exact(&mut reader, payload_len, &mut hasher)?;
            let mut crc_buf = [0u8; 4];
            reader.read_exact(&mut crc_buf)?;
            if u32::from_le_bytes(crc_buf) != hasher.finalize() {
                return Err(StorageError::InvalidSnapshot("crc32c mismatch".into()));
            }
            Ok(VerifiedSnapshotFile {
                path: path.to_path_buf(),
                last_index,
                last_term,
                kind: SnapshotKind::Full,
                base_index: 0,
                payload_offset: 32,
                payload_len,
            })
        }
        SNAP_VERSION_V2 => {
            if file_len < 45 {
                return Err(StorageError::InvalidSnapshot("v2 file too short".into()));
            }
            let mut rest_hdr = [0u8; 33];
            reader.read_exact(&mut rest_hdr)?;
            let kind = match rest_hdr[0] {
                1 => SnapshotKind::Full,
                2 => SnapshotKind::Delta,
                other => {
                    return Err(StorageError::InvalidSnapshot(format!(
                        "unknown snapshot kind {other}"
                    )))
                }
            };
            let base_index = u64::from_le_bytes(rest_hdr[1..9].try_into().unwrap_or([0; 8]));
            let last_index = u64::from_le_bytes(rest_hdr[9..17].try_into().unwrap_or([0; 8]));
            let last_term = u64::from_le_bytes(rest_hdr[17..25].try_into().unwrap_or([0; 8]));
            let payload_len = u64::from_le_bytes(rest_hdr[25..33].try_into().unwrap_or([0; 8]));
            if 41u64.saturating_add(payload_len).saturating_add(4) != file_len {
                return Err(StorageError::InvalidSnapshot("v2 length mismatch".into()));
            }
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(&prefix);
            hasher.update(&rest_hdr);
            stream_hash_exact(&mut reader, payload_len, &mut hasher)?;
            let mut crc_buf = [0u8; 4];
            reader.read_exact(&mut crc_buf)?;
            if u32::from_le_bytes(crc_buf) != hasher.finalize() {
                return Err(StorageError::InvalidSnapshot("crc32c mismatch".into()));
            }
            Ok(VerifiedSnapshotFile {
                path: path.to_path_buf(),
                last_index,
                last_term,
                kind,
                base_index,
                payload_offset: 41,
                payload_len,
            })
        }
        SNAP_VERSION_V3 => {
            let min_len = (V3_HEADER_LEN + V3_FOOTER_LEN) as u64;
            if file_len < min_len {
                return Err(StorageError::InvalidSnapshot("v3 file too short".into()));
            }
            let mut rest_hdr = [0u8; V3_HEADER_LEN - 8];
            reader.read_exact(&mut rest_hdr)?;
            let kind = match rest_hdr[0] {
                1 => SnapshotKind::Full,
                2 => SnapshotKind::Delta,
                other => {
                    return Err(StorageError::InvalidSnapshot(format!(
                        "unknown snapshot kind {other}"
                    )))
                }
            };
            let base_index = u64::from_le_bytes(rest_hdr[1..9].try_into().unwrap_or([0; 8]));
            let last_index = u64::from_le_bytes(rest_hdr[9..17].try_into().unwrap_or([0; 8]));
            let last_term = u64::from_le_bytes(rest_hdr[17..25].try_into().unwrap_or([0; 8]));
            let expected_payload_len = file_len - min_len;

            let mut hasher = crc32fast::Hasher::new();
            hasher.update(&prefix);
            hasher.update(&rest_hdr);
            stream_hash_exact(&mut reader, expected_payload_len, &mut hasher)?;
            let mut footer = [0u8; V3_FOOTER_LEN];
            reader.read_exact(&mut footer)?;
            let stored_len = u64::from_le_bytes(footer[0..8].try_into().unwrap_or([0; 8]));
            if stored_len != expected_payload_len {
                return Err(StorageError::InvalidSnapshot("v3 length mismatch".into()));
            }
            hasher.update(&footer[0..8]);
            let stored_crc = u32::from_le_bytes([footer[8], footer[9], footer[10], footer[11]]);
            if stored_crc != hasher.finalize() {
                return Err(StorageError::InvalidSnapshot("crc32c mismatch".into()));
            }
            Ok(VerifiedSnapshotFile {
                path: path.to_path_buf(),
                last_index,
                last_term,
                kind,
                base_index,
                payload_offset: V3_HEADER_LEN as u64,
                payload_len: stored_len,
            })
        }
        other => Err(StorageError::InvalidSnapshot(format!(
            "unsupported version {other}"
        ))),
    }
}

fn stream_hash_exact<R: Read>(
    reader: &mut R,
    mut rem: u64,
    hasher: &mut crc32fast::Hasher,
) -> Result<()> {
    let mut buf = [0u8; SNAP_CHUNK_BYTES];
    while rem > 0 {
        let want = (rem as usize).min(buf.len());
        reader.read_exact(&mut buf[..want])?;
        hasher.update(&buf[..want]);
        rem -= want as u64;
    }
    Ok(())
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

    #[test]
    fn test_streaming_v3_snapshot_roundtrip_and_bitrot() {
        let dir = tempdir().expect("tempdir");
        let store = SnapshotStore::open(dir.path(), SyncMode::Fsync).expect("open");
        let payload = vec![0x5Au8; 200 * 1024]; // 200 KiB > 64 KiB chunk size

        let (path, ()) = store
            .save_streaming_paced(
                SnapshotKind::Full,
                0,
                100,
                5,
                DEFAULT_SNAP_RATE_BYTES_PER_SEC,
                None,
                |w| {
                    for chunk in payload.chunks(13_337) {
                        w.write_all(chunk)?;
                    }
                    Ok(())
                },
            )
            .expect("save v3 streaming");

        let (base_f, deltas) = store
            .open_latest_chain_streaming()
            .expect("open streaming")
            .expect("some");
        assert!(deltas.is_empty());
        assert_eq!(base_f.last_index, 100);
        assert_eq!(base_f.last_term, 5);
        assert_eq!(base_f.payload_len, payload.len() as u64);

        let mut got = Vec::new();
        base_f
            .open_payload_reader()
            .expect("reader")
            .read_to_end(&mut got)
            .expect("read");
        assert_eq!(got, payload);

        // Flip 1 bit -> must fail CRC32C check!
        let mut raw = fs::read(&path).expect("read");
        raw[100_000] ^= 0x08;
        fs::write(&path, raw).expect("corrupt");
        assert!(matches!(
            store.open_latest_chain_streaming(),
            Err(StorageError::InvalidSnapshot(_))
        ));
    }
}
