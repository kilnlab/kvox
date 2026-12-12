//! Offline disaster-recovery snapshot container (`KSDB` v1) compatible with
//! `etcdctl snapshot save` (512-byte-aligned body + trailing 32-byte SHA-256 checksum)
//! and `kvoxutl snapshot status` / `kvoxutl snapshot restore`.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use kvox_consensus::{write_snapshot_envelope_v2_header, ClusterConfig, MemberInfo};
use kvox_mvcc::{MvccConfig, MvccStore, RangeCmd};
use kvox_proto::etcdserverpb;
use kvox_storage::{
    ChunkDecryptor, ChunkEncryptor, ColdBackend, ColdLogConfig, DiskColdLog, EncryptionProvider,
    SnapshotKind, SnapshotStore, SyncMode, Wal, WalConfig, WalHardState, WalRecord, AEAD_NONCE_LEN,
    AEAD_TAG_LEN, STREAM_CHUNK_MAX_PLAIN,
};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tonic::Status;

use crate::config::PeerSpec;
use crate::grpc::ETCD_COMPAT_VERSION;
use crate::node::KvoxNode;

static EXPORT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempFileCleanup(PathBuf);
impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Offline snapshot container magic (`KSDB` = kvox snapshot database).
pub const OFFLINE_SNAP_MAGIC: [u8; 4] = *b"KSDB";
pub const OFFLINE_SNAP_VERSION: u32 = 1;
pub const OFFLINE_SNAP_VERSION_V2: u32 = 2;
pub const OFFLINE_SNAP_HEADER_LEN: usize = 64;
/// `etcdctl snapshot save` verifies `hasChecksum(size) := (size % 512) == sha256.Size (32)`.
pub const OFFLINE_SNAP_ALIGN: usize = 512;
/// Streaming chunk size matching stock etcd's `snapshotSendBufferSize` (32 KiB).
pub const OFFLINE_SNAP_STREAM_CHUNK: usize = 32 * 1024;
pub(crate) const KSDB_AAD_DOMAIN: &[u8] = b"kvox-ksdb-v2";

#[inline]
pub(crate) fn ksdb_aad_ctx(raft_index: u64, raft_term: u64) -> [u8; 16] {
    let mut ctx = [0u8; 16];
    ctx[0..8].copy_from_slice(&raft_index.to_le_bytes());
    ctx[8..16].copy_from_slice(&raft_term.to_le_bytes());
    ctx
}

/// Streaming O(64 KiB) AES-256-GCM writer for `KSDB` v2 offline backups.
pub struct KsdbEncryptWriter<W: Write> {
    inner: W,
    encryptor: ChunkEncryptor,
    buf: Vec<u8>,
    ct_buf: Vec<u8>,
}

impl<W: Write> KsdbEncryptWriter<W> {
    pub fn new(mut inner: W, encryptor: ChunkEncryptor) -> std::io::Result<Self> {
        let kid = encryptor.key_id().as_bytes();
        inner.write_all(&[kid.len() as u8])?;
        inner.write_all(kid)?;
        inner.write_all(&encryptor.base_nonce())?;
        Ok(Self {
            inner,
            encryptor,
            buf: Vec::with_capacity(STREAM_CHUNK_MAX_PLAIN),
            ct_buf: Vec::with_capacity(4 + STREAM_CHUNK_MAX_PLAIN + AEAD_TAG_LEN),
        })
    }

    fn flush_chunk(&mut self, is_final: bool) -> std::io::Result<()> {
        if !is_final && self.buf.is_empty() {
            return Ok(());
        }
        self.ct_buf.clear();
        self.ct_buf.extend_from_slice(&[0u8; 4]);
        let ct_len = self
            .encryptor
            .encrypt_chunk(&self.buf, is_final, &mut self.ct_buf)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.ct_buf[0..4].copy_from_slice(&(ct_len as u32).to_le_bytes());
        self.buf.clear();
        self.inner.write_all(&self.ct_buf)
    }

    pub fn finish(mut self) -> std::io::Result<W> {
        self.flush_chunk(true)?;
        let count = self.encryptor.chunk_count();
        self.inner.write_all(&count.to_le_bytes())?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for KsdbEncryptWriter<W> {
    fn write(&mut self, mut src: &[u8]) -> std::io::Result<usize> {
        let total = src.len();
        while !src.is_empty() {
            let space = STREAM_CHUNK_MAX_PLAIN.saturating_sub(self.buf.len());
            if space == 0 {
                self.flush_chunk(false)?;
                continue;
            }
            let take = space.min(src.len());
            self.buf.extend_from_slice(&src[..take]);
            src = &src[take..];
        }
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Streaming O(64 KiB) AES-256-GCM reader for `KSDB` v2 offline backups.
struct KsdbDecryptReader<R: Read> {
    inner: R,
    decryptor: ChunkDecryptor,
    total_chunks: u64,
    chunks_read: u64,
    buf: Vec<u8>,
    pos: usize,
}

impl<R: Read> Read for KsdbDecryptReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pos < self.buf.len() {
                let avail = self.buf.len() - self.pos;
                let n = avail.min(dst.len());
                dst[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.chunks_read >= self.total_chunks {
                return Ok(0);
            }
            let mut len_b = [0u8; 4];
            self.inner.read_exact(&mut len_b)?;
            let ct_len = u32::from_le_bytes(len_b) as usize;
            if !(AEAD_TAG_LEN..=STREAM_CHUNK_MAX_PLAIN + AEAD_TAG_LEN).contains(&ct_len) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid KSDB v2 encrypted chunk length {ct_len}"),
                ));
            }
            self.buf.resize(ct_len, 0);
            self.inner.read_exact(&mut self.buf)?;
            self.chunks_read += 1;
            let is_final = self.chunks_read == self.total_chunks;
            self.decryptor
                .decrypt_chunk_in_place(&mut self.buf, is_final)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
            self.pos = 0;
        }
    }
}

/// Built in-memory offline snapshot ready to stream over `Maintenance.Snapshot`.
#[derive(Debug, Clone)]
pub struct OfflineSnapshot {
    pub revision: i64,
    /// 512-byte-aligned container body (`KSDB` v1 header + `MVCP` payload + zero padding).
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
    pub encrypted: bool,
    pub key_id: Option<String>,
}

/// True end-to-end O(64 KiB) streaming offline snapshot exporter for `Maintenance.Snapshot`.
///
/// Streams `MvccStore::stream_portable_snapshot` (`MVCS`) into a temporary staging file inside
/// `<data_dir>/snap/`, patches the 64-byte `KSDB` v1 header + 512-byte alignment padding, and
/// streams 32 KiB chunks over a bounded `tx` channel while incrementally hashing SHA-256 —
/// eliminating any 2x–3x RSS spike even on multi-GiB databases.
pub fn stream_offline_snapshot(
    node: Arc<KvoxNode>,
    tx: mpsc::Sender<Result<etcdserverpb::SnapshotResponse, Status>>,
) {
    let snap_dir = node.cfg.data_dir.join("snap");
    let _ = fs::create_dir_all(&snap_dir);
    let seq = EXPORT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = snap_dir.join(format!(".export-{}-{seq}.tmp", std::process::id()));
    let _cleanup = TempFileCleanup(tmp_path.clone());

    let mut file = match OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&tmp_path)
    {
        Ok(f) => f,
        Err(e) => {
            let _ = tx.blocking_send(Err(Status::internal(format!(
                "failed to create snapshot staging file: {e}"
            ))));
            return;
        }
    };

    let raft_index = node.applied_index();
    let raft_term = node.current_term();

    // 1. Reserve 64-byte KSDB header and stream portable MVCS payload (plaintext v1 or encrypted v2)
    //    with a bounded 64 KiB buffer.
    let aad_ctx = ksdb_aad_ctx(raft_index, raft_term);
    let chunk_enc = node
        .encryption
        .as_deref()
        .and_then(|enc| enc.new_chunk_encryptor(KSDB_AAD_DOMAIN, &aad_ctx));
    let ksdb_version = if chunk_enc.is_some() {
        OFFLINE_SNAP_VERSION_V2
    } else {
        OFFLINE_SNAP_VERSION
    };
    let meta = {
        let mut bw = BufWriter::with_capacity(64 * 1024, &mut file);
        if let Err(e) = bw.write_all(&[0u8; OFFLINE_SNAP_HEADER_LEN]) {
            let _ = tx.blocking_send(Err(Status::internal(format!(
                "snapshot staging header write failed: {e}"
            ))));
            return;
        }
        let m = if let Some(enc) = chunk_enc {
            let mut ew = match KsdbEncryptWriter::new(&mut bw, enc) {
                Ok(w) => w,
                Err(e) => {
                    let _ = tx.blocking_send(Err(Status::internal(format!(
                        "encrypted snapshot header write failed: {e}"
                    ))));
                    return;
                }
            };
            let m = match node.mvcc.stream_portable_snapshot(&mut ew) {
                Ok(m) => m,
                Err(e) => {
                    let _ = tx.blocking_send(Err(Status::internal(format!(
                        "streaming encrypted snapshot capture failed: {e}"
                    ))));
                    return;
                }
            };
            if let Err(e) = ew.finish() {
                let _ = tx.blocking_send(Err(Status::internal(format!(
                    "encrypted snapshot finish failed: {e}"
                ))));
                return;
            }
            m
        } else {
            match node.mvcc.stream_portable_snapshot(&mut bw) {
                Ok(m) => m,
                Err(e) => {
                    let _ = tx.blocking_send(Err(Status::internal(format!(
                        "streaming snapshot capture failed: {e}"
                    ))));
                    return;
                }
            }
        };
        if let Err(e) = bw.flush() {
            let _ = tx.blocking_send(Err(Status::internal(format!(
                "snapshot staging flush failed: {e}"
            ))));
            return;
        }
        m
    };

    let raw_len = match file.seek(SeekFrom::End(0)) {
        Ok(n) => n,
        Err(e) => {
            let _ = tx.blocking_send(Err(Status::internal(format!("snapshot seek failed: {e}"))));
            return;
        }
    };
    let payload_len = raw_len.saturating_sub(OFFLINE_SNAP_HEADER_LEN as u64);
    let align = OFFLINE_SNAP_ALIGN as u64;
    let aligned_len = raw_len.div_ceil(align).max(1) * align;
    let pad = (aligned_len - raw_len) as usize;
    if pad > 0 {
        let zeros = [0u8; OFFLINE_SNAP_ALIGN];
        if let Err(e) = file.write_all(&zeros[..pad]) {
            let _ = tx.blocking_send(Err(Status::internal(format!(
                "snapshot padding write failed: {e}"
            ))));
            return;
        }
    }

    // 2. Patch the real 64-byte KSDB header at offset 0.
    let mut hdr = BytesMut::with_capacity(OFFLINE_SNAP_HEADER_LEN);
    hdr.put_slice(&OFFLINE_SNAP_MAGIC);
    hdr.put_u32_le(ksdb_version);
    hdr.put_i64_le(meta.revision);
    hdr.put_i64_le(meta.compact_revision);
    hdr.put_u64_le(raft_index);
    hdr.put_u64_le(raft_term);
    hdr.put_u32_le(meta.kv_hash);
    hdr.put_u32_le(0);
    hdr.put_u64_le(meta.key_count);
    hdr.put_u64_le(payload_len);
    debug_assert_eq!(hdr.len(), OFFLINE_SNAP_HEADER_LEN);

    if let Err(e) = file
        .seek(SeekFrom::Start(0))
        .and_then(|_| file.write_all(&hdr))
    {
        let _ = tx.blocking_send(Err(Status::internal(format!(
            "snapshot header patch failed: {e}"
        ))));
        return;
    }
    if let Err(e) = file.seek(SeekFrom::Start(0)) {
        let _ = tx.blocking_send(Err(Status::internal(format!(
            "snapshot rewind failed: {e}"
        ))));
        return;
    }

    // 3. Stream 32 KiB chunks with backpressure while computing trailing SHA-256 incrementally!
    let header = etcdserverpb::ResponseHeader {
        cluster_id: node.cfg.cluster_id,
        member_id: node.cfg.node_id,
        revision: meta.revision,
        raft_term,
    };
    let mut hasher = Sha256::new();
    let mut sent = 0u64;
    let mut chunk_buf = vec![0u8; OFFLINE_SNAP_STREAM_CHUNK];

    while sent < aligned_len {
        let want = ((aligned_len - sent) as usize).min(chunk_buf.len());
        if let Err(e) = file.read_exact(&mut chunk_buf[..want]) {
            let _ = tx.blocking_send(Err(Status::internal(format!(
                "snapshot staging read failed: {e}"
            ))));
            return;
        }
        hasher.update(&chunk_buf[..want]);
        let is_first = sent == 0;
        sent += want as u64;
        let remaining = aligned_len - sent;
        let resp = etcdserverpb::SnapshotResponse {
            header: if is_first { Some(header) } else { None },
            remaining_bytes: remaining,
            blob: Bytes::copy_from_slice(&chunk_buf[..want]),
            version: ETCD_COMPAT_VERSION.into(),
        };
        if tx.blocking_send(Ok(resp)).is_err() {
            return;
        }
    }

    // 4. Final 32-byte SHA-256 checksum chunk (etcdctl snapshot save contract).
    let digest = hasher.finalize();
    let _ = tx.blocking_send(Ok(etcdserverpb::SnapshotResponse {
        header: None,
        remaining_bytes: 0,
        blob: Bytes::copy_from_slice(digest.as_slice()),
        version: ETCD_COMPAT_VERSION.into(),
    }));
}

/// Captures a consistent, portable, SHA-256-protected offline snapshot from a live `KvoxNode`.
pub fn build_offline_snapshot(node: &KvoxNode) -> OfflineSnapshot {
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

/// Finalizes a streamed `KSDB` v1 (or v2 encrypted) snapshot file whose first
/// [`OFFLINE_SNAP_HEADER_LEN`] bytes were reserved as zero placeholder.
pub fn finalize_ksdb_file(
    file: &mut File,
    meta: kvox_mvcc::PortableSnapMeta,
    raft_index: u64,
    raft_term: u64,
) -> Result<(), String> {
    finalize_ksdb_file_with_version(file, OFFLINE_SNAP_VERSION, meta, raft_index, raft_term)
}

/// Finalizes a streamed `KSDB` snapshot file with explicit container version (`1` or `2`).
pub fn finalize_ksdb_file_with_version(
    file: &mut File,
    version: u32,
    meta: kvox_mvcc::PortableSnapMeta,
    raft_index: u64,
    raft_term: u64,
) -> Result<(), String> {
    let raw_len = file
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("snapshot seek end failed: {e}"))?;
    let payload_len = raw_len.saturating_sub(OFFLINE_SNAP_HEADER_LEN as u64);
    let align = OFFLINE_SNAP_ALIGN as u64;
    let aligned_len = raw_len.div_ceil(align).max(1) * align;
    let pad = (aligned_len - raw_len) as usize;
    if pad > 0 {
        let zeros = [0u8; OFFLINE_SNAP_ALIGN];
        file.write_all(&zeros[..pad])
            .map_err(|e| format!("snapshot padding write failed: {e}"))?;
    }

    let mut hdr = BytesMut::with_capacity(OFFLINE_SNAP_HEADER_LEN);
    hdr.put_slice(&OFFLINE_SNAP_MAGIC);
    hdr.put_u32_le(version);
    hdr.put_i64_le(meta.revision);
    hdr.put_i64_le(meta.compact_revision);
    hdr.put_u64_le(raft_index);
    hdr.put_u64_le(raft_term);
    hdr.put_u32_le(meta.kv_hash);
    hdr.put_u32_le(0);
    hdr.put_u64_le(meta.key_count);
    hdr.put_u64_le(payload_len);
    debug_assert_eq!(hdr.len(), OFFLINE_SNAP_HEADER_LEN);

    file.seek(SeekFrom::Start(0))
        .and_then(|_| file.write_all(&hdr))
        .and_then(|()| file.seek(SeekFrom::Start(0)))
        .map_err(|e| format!("snapshot header patch failed: {e}"))?;

    let mut hasher = Sha256::new();
    let mut remaining = aligned_len;
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        file.read_exact(&mut buf[..want])
            .map_err(|e| format!("snapshot SHA-256 read failed: {e}"))?;
        hasher.update(&buf[..want]);
        remaining -= want as u64;
    }
    let digest = hasher.finalize();
    file.seek(SeekFrom::End(0))
        .and_then(|_| file.write_all(digest.as_slice()))
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("snapshot trailer write/sync failed: {e}"))?;
    Ok(())
}

/// Validates framing, 512-byte alignment, trailing SHA-256 checksum, and `KSDB` v1 header,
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
        encrypted: false,
        key_id: None,
    };
    Ok((info, &body[OFFLINE_SNAP_HEADER_LEN..payload_end]))
}

/// Reads and verifies an offline snapshot file (`KSDB` v1 or v2) on disk in O(64 KiB) RAM.
/// For `KSDB` v2 without `encryption`, verifies 512-byte alignment, SHA-256, and framing metadata.
pub fn inspect_offline_snapshot(path: &Path) -> Result<OfflineSnapshotInfo, String> {
    inspect_offline_snapshot_with_encryption(path, None)
}

/// Reads and verifies an offline snapshot file (`KSDB` v1 or v2) on disk in O(64 KiB) RAM.
/// When `encryption` is provided for a `KSDB` v2 file, ALSO verifies every chunk's AES-256-GCM tag!
pub fn inspect_offline_snapshot_with_encryption(
    path: &Path,
    encryption: Option<&EncryptionProvider>,
) -> Result<OfflineSnapshotInfo, String> {
    let mut f = File::open(path)
        .map_err(|e| format!("failed to open snapshot '{}': {e}", path.display()))?;
    let total_size = f
        .metadata()
        .map_err(|e| format!("failed to stat snapshot '{}': {e}", path.display()))?
        .len();
    if total_size < (OFFLINE_SNAP_ALIGN + 32) as u64 {
        return Err(format!(
            "snapshot file too small ({total_size} bytes; expected >= {})",
            OFFLINE_SNAP_ALIGN + 32
        ));
    }
    if (total_size % OFFLINE_SNAP_ALIGN as u64) != 32 {
        return Err(format!(
            "snapshot file length {total_size} does not end with 512-byte-aligned body + 32-byte SHA-256 checksum"
        ));
    }

    let body_len = total_size - 32;
    let mut hdr = [0u8; OFFLINE_SNAP_HEADER_LEN];
    f.read_exact(&mut hdr)
        .map_err(|e| format!("failed to read snapshot header: {e}"))?;

    if hdr[0..4] != OFFLINE_SNAP_MAGIC {
        return Err(format!(
            "invalid snapshot magic {:?}; expected {:?}",
            &hdr[0..4],
            OFFLINE_SNAP_MAGIC
        ));
    }
    let version = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if version != OFFLINE_SNAP_VERSION && version != OFFLINE_SNAP_VERSION_V2 {
        return Err(format!(
            "unsupported snapshot container version {version} (expected {OFFLINE_SNAP_VERSION} or {OFFLINE_SNAP_VERSION_V2})"
        ));
    }
    let revision = i64::from_le_bytes(hdr[8..16].try_into().unwrap_or([0; 8]));
    let compact_revision = i64::from_le_bytes(hdr[16..24].try_into().unwrap_or([0; 8]));
    let raft_index = u64::from_le_bytes(hdr[24..32].try_into().unwrap_or([0; 8]));
    let raft_term = u64::from_le_bytes(hdr[32..40].try_into().unwrap_or([0; 8]));
    let kv_hash = u32::from_le_bytes([hdr[40], hdr[41], hdr[42], hdr[43]]);
    let key_count = u64::from_le_bytes(hdr[48..56].try_into().unwrap_or([0; 8]));
    let payload_len = u64::from_le_bytes(hdr[56..64].try_into().unwrap_or([0; 8]));

    let payload_end = (OFFLINE_SNAP_HEADER_LEN as u64)
        .checked_add(payload_len)
        .ok_or_else(|| "snapshot payload_len overflow".to_string())?;
    if payload_end > body_len {
        return Err(format!(
            "snapshot payload_len {payload_len} exceeds body size {}",
            body_len - OFFLINE_SNAP_HEADER_LEN as u64
        ));
    }

    // Stream-verify SHA-256 and zero padding in 64 KiB chunks.
    let mut hasher = Sha256::new();
    hasher.update(hdr);
    let mut pos = OFFLINE_SNAP_HEADER_LEN as u64;
    let mut buf = [0u8; 64 * 1024];
    while pos < body_len {
        let want = ((body_len - pos) as usize).min(buf.len());
        f.read_exact(&mut buf[..want])
            .map_err(|e| format!("failed to read snapshot body: {e}"))?;
        hasher.update(&buf[..want]);
        // Check alignment padding tail is strictly zero.
        let chunk_end = pos + want as u64;
        if chunk_end > payload_end {
            let pad_start = payload_end.saturating_sub(pos) as usize;
            if buf[pad_start..want].iter().any(|&b| b != 0) {
                return Err("non-zero bytes found in snapshot alignment padding".to_string());
            }
        }
        pos = chunk_end;
    }

    let mut expected_sha = [0u8; 32];
    f.read_exact(&mut expected_sha)
        .map_err(|e| format!("failed to read snapshot trailing sha256: {e}"))?;
    let actual_sha = hasher.finalize();
    if actual_sha.as_slice() != expected_sha {
        return Err(format!(
            "snapshot SHA-256 checksum mismatch (expected {}, got {})",
            hex_encode(&expected_sha),
            hex_encode(actual_sha.as_slice())
        ));
    }

    let encrypted = version == OFFLINE_SNAP_VERSION_V2;
    let mut key_id: Option<String> = None;
    if encrypted {
        let (kid, base_nonce, data_offset, total_chunks) =
            parse_ksdb_v2_envelope_header(&mut f, payload_len)?;
        if let Some(enc) = encryption {
            // Stream-verify every single encrypted chunk's AEAD tag!
            f.seek(SeekFrom::Start(data_offset))
                .map_err(|e| format!("failed to seek KSDB v2 chunks: {e}"))?;
            let aad_ctx = ksdb_aad_ctx(raft_index, raft_term);
            let dec = enc
                .new_chunk_decryptor(KSDB_AAD_DOMAIN, &aad_ctx, &kid, base_nonce)
                .map_err(|e| format!("KSDB v2 decryption key error: {e}"))?;
            let mut reader = KsdbDecryptReader {
                inner: BufReader::with_capacity(64 * 1024, &mut f),
                decryptor: dec,
                total_chunks,
                chunks_read: 0,
                buf: Vec::with_capacity(STREAM_CHUNK_MAX_PLAIN + AEAD_TAG_LEN),
                pos: 0,
            };
            let mut drain = [0u8; 64 * 1024];
            loop {
                let n = reader
                    .read(&mut drain)
                    .map_err(|e| format!("KSDB v2 AEAD verification failed: {e}"))?;
                if n == 0 {
                    break;
                }
            }
        }
        key_id = Some(kid);
    }

    Ok(OfflineSnapshotInfo {
        version,
        revision,
        compact_revision,
        raft_index,
        raft_term,
        kv_hash,
        key_count,
        payload_len,
        total_size,
        sha256_hex: hex_encode(actual_sha.as_slice()),
        encrypted,
        key_id,
    })
}

fn parse_ksdb_v2_envelope_header(
    f: &mut File,
    payload_len: u64,
) -> Result<(String, [u8; AEAD_NONCE_LEN], u64, u64), String> {
    if payload_len < (1 + 1 + AEAD_NONCE_LEN + 8) as u64 {
        return Err("KSDB v2 payload too short for encryption header".into());
    }
    f.seek(SeekFrom::Start(OFFLINE_SNAP_HEADER_LEN as u64))
        .map_err(|e| format!("failed to seek KSDB v2 header: {e}"))?;
    let mut klen_b = [0u8; 1];
    f.read_exact(&mut klen_b)
        .map_err(|e| format!("failed to read KSDB v2 key_id_len: {e}"))?;
    let klen = klen_b[0] as usize;
    if klen == 0 || klen > 64 {
        return Err(format!("invalid KSDB v2 key_id length {klen}"));
    }
    let min_payload = (1 + klen + AEAD_NONCE_LEN + 8) as u64;
    if payload_len < min_payload {
        return Err("KSDB v2 payload truncated inside encryption header".into());
    }
    let mut kid_bytes = vec![0u8; klen];
    f.read_exact(&mut kid_bytes)
        .map_err(|e| format!("failed to read KSDB v2 key_id: {e}"))?;
    let key_id = String::from_utf8(kid_bytes)
        .map_err(|_| "non-UTF-8 key_id in KSDB v2 header".to_string())?;
    let mut base_nonce = [0u8; AEAD_NONCE_LEN];
    f.read_exact(&mut base_nonce)
        .map_err(|e| format!("failed to read KSDB v2 base_nonce: {e}"))?;
    let data_offset = OFFLINE_SNAP_HEADER_LEN as u64 + 1 + klen as u64 + AEAD_NONCE_LEN as u64;
    let count_offset = OFFLINE_SNAP_HEADER_LEN as u64 + payload_len - 8;
    f.seek(SeekFrom::Start(count_offset))
        .map_err(|e| format!("failed to seek KSDB v2 chunk_count: {e}"))?;
    let mut count_b = [0u8; 8];
    f.read_exact(&mut count_b)
        .map_err(|e| format!("failed to read KSDB v2 chunk_count: {e}"))?;
    let total_chunks = u64::from_le_bytes(count_b);
    if total_chunks == 0 {
        return Err("KSDB v2 chunk_count cannot be 0".into());
    }
    Ok((key_id, base_nonce, data_offset, total_chunks))
}

/// Restores a verified offline snapshot into a fresh node `data_dir` initialized for a
/// brand-new Raft cluster topology (`wal/`, `snap/`, `cold/`) in O(64 KiB) streaming RAM.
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
    restore_offline_snapshot_with_encryption(
        snap_path, data_dir, node_id, name, peers, peer_tls, client_tls, sync_mode, None,
    )
}

/// Restores a verified offline snapshot (`KSDB` v1 or encrypted `KSDB` v2) into a fresh
/// `data_dir` in O(64 KiB) streaming RAM, encrypting the restored `wal/`, `cold/`, and `snap/`
/// under `encryption`'s active key when configured.
#[allow(clippy::too_many_arguments)]
pub fn restore_offline_snapshot_with_encryption(
    snap_path: &Path,
    data_dir: &Path,
    node_id: u64,
    name: String,
    peers: &[PeerSpec],
    peer_tls: bool,
    client_tls: bool,
    sync_mode: SyncMode,
    encryption: Option<Arc<EncryptionProvider>>,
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

    // 0. Stream-verify integrity & extract metadata in O(64 KiB) RAM.
    let info = inspect_offline_snapshot_with_encryption(snap_path, encryption.as_deref())?;
    if info.encrypted && encryption.is_none() {
        return Err(format!(
            "encrypted KSDB v2 snapshot (key_id={:?}) requires --encryption-config to restore",
            info.key_id
        ));
    }
    if !info.encrypted {
        if let Some(ref enc) = encryption {
            if !enc.allows_plaintext() {
                return Err(
                    "unencrypted KSDB v1 snapshot rejected because encryption config has no 'identity' provider".into(),
                );
            }
        }
    }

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

    // 1. Stream-restore portable MVCC payload directly from file into fresh DiskColdLog + MvccStore.
    let mut cold_cfg = ColdLogConfig::new(cold_dir, sync_mode);
    cold_cfg.encryption = encryption.clone();
    let cold_log = Arc::new(
        DiskColdLog::open(cold_cfg).map_err(|e| format!("failed to initialize cold log: {e}"))?,
    );
    let mvcc = MvccStore::with_cold_backend(cold_log.clone(), MvccConfig::default());
    let mut snap_file = File::open(snap_path)
        .map_err(|e| format!("failed to reopen snapshot '{}': {e}", snap_path.display()))?;
    if info.encrypted {
        let Some(ref enc) = encryption else {
            return Err("encryption provider missing for KSDB v2 restore".into());
        };
        let (kid, base_nonce, data_offset, total_chunks) =
            parse_ksdb_v2_envelope_header(&mut snap_file, info.payload_len)?;
        snap_file
            .seek(SeekFrom::Start(data_offset))
            .map_err(|e| format!("failed to seek KSDB v2 chunks: {e}"))?;
        let aad_ctx = ksdb_aad_ctx(info.raft_index, info.raft_term);
        let dec = enc
            .new_chunk_decryptor(KSDB_AAD_DOMAIN, &aad_ctx, &kid, base_nonce)
            .map_err(|e| format!("KSDB v2 decryption error: {e}"))?;
        let mut reader = KsdbDecryptReader {
            inner: BufReader::with_capacity(64 * 1024, snap_file),
            decryptor: dec,
            total_chunks,
            chunks_read: 0,
            buf: Vec::with_capacity(STREAM_CHUNK_MAX_PLAIN + AEAD_TAG_LEN),
            pos: 0,
        };
        mvcc.restore_snapshot_reader(&mut reader)
            .map_err(|e| format!("failed to restore MVCC state from encrypted snapshot: {e}"))?;
    } else {
        snap_file
            .seek(SeekFrom::Start(OFFLINE_SNAP_HEADER_LEN as u64))
            .map_err(|e| format!("failed to seek snapshot payload: {e}"))?;
        let mut reader = BufReader::with_capacity(64 * 1024, snap_file.take(info.payload_len));
        mvcc.restore_snapshot_reader(&mut reader)
            .map_err(|e| format!("failed to restore MVCC state from snapshot: {e}"))?;
    }
    cold_log
        .sync()
        .map_err(|e| format!("failed to sync restored cold log: {e}"))?;

    // 2. Stream-persist local full snapshot (`MVC3`, V3 plaintext or V4 encrypted) at (1, 1).
    let snap_store = SnapshotStore::open_with_encryption(snap_dir, sync_mode, encryption.clone())
        .map_err(|e| format!("failed to open snapshot store: {e}"))?;
    snap_store
        .save_streaming_paced(SnapshotKind::Full, 0, 1, 1, 0, None, |w| {
            write_snapshot_envelope_v2_header(&[], Some(&cluster_cfg), w)
                .map_err(kvox_storage::StorageError::Io)?;
            mvcc.stream_local_full(w).map_err(|e| {
                kvox_storage::StorageError::Io(std::io::Error::other(e.to_string()))
            })?;
            Ok(())
        })
        .map_err(|e| format!("failed to persist restored local snapshot: {e}"))?;

    // 3. Initialize WAL with HardState(term=1) and committed ClusterConfig at index 1.
    let mut wal_cfg = WalConfig::new(wal_dir, sync_mode);
    wal_cfg.encryption = encryption;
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

/// Streams an `MvccStore` into a `KSDB` v1 (plaintext) or `KSDB` v2 (AES-256-GCM encrypted)
/// offline backup file in O(64 KiB) RAM.
pub fn export_mvcc_to_ksdb_file(
    mvcc: &MvccStore,
    out_path: &Path,
    raft_index: u64,
    raft_term: u64,
    encryption: Option<&EncryptionProvider>,
) -> Result<OfflineSnapshotInfo, String> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!("failed to create snapshot dir '{}': {e}", parent.display())
            })?;
        }
    }
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(out_path)
        .map_err(|e| format!("failed to create snapshot '{}': {e}", out_path.display()))?;

    let aad_ctx = ksdb_aad_ctx(raft_index, raft_term);
    let chunk_enc = encryption.and_then(|enc| enc.new_chunk_encryptor(KSDB_AAD_DOMAIN, &aad_ctx));
    let version = if chunk_enc.is_some() {
        OFFLINE_SNAP_VERSION_V2
    } else {
        OFFLINE_SNAP_VERSION
    };

    let meta = {
        let mut bw = BufWriter::with_capacity(64 * 1024, &mut file);
        bw.write_all(&[0u8; OFFLINE_SNAP_HEADER_LEN])
            .map_err(|e| format!("snapshot header reserve failed: {e}"))?;
        let m = if let Some(enc) = chunk_enc {
            let mut ew = KsdbEncryptWriter::new(&mut bw, enc)
                .map_err(|e| format!("KSDB v2 header write failed: {e}"))?;
            let m = mvcc
                .stream_portable_snapshot(&mut ew)
                .map_err(|e| format!("streaming encrypted snapshot failed: {e}"))?;
            ew.finish()
                .map_err(|e| format!("KSDB v2 finish failed: {e}"))?;
            m
        } else {
            mvcc.stream_portable_snapshot(&mut bw)
                .map_err(|e| format!("streaming snapshot failed: {e}"))?
        };
        bw.flush()
            .map_err(|e| format!("snapshot flush failed: {e}"))?;
        m
    };

    finalize_ksdb_file_with_version(&mut file, version, meta, raft_index, raft_term)?;
    inspect_offline_snapshot_with_encryption(out_path, encryption)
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
    use kvox_mvcc::{PutCmd, StateMachineCommand};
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
                peer_addr: "127.0.0.1:2480".parse::<SocketAddr>().expect("addr").into(),
                client_addr: "127.0.0.1:2479".parse::<SocketAddr>().expect("addr").into(),
            },
            PeerSpec {
                id: 2,
                name: "node-2".into(),
                peer_addr: "127.0.0.1:2482".parse::<SocketAddr>().expect("addr").into(),
                client_addr: "127.0.0.1:2481".parse::<SocketAddr>().expect("addr").into(),
            },
            PeerSpec {
                id: 3,
                name: "node-3".into(),
                peer_addr: "127.0.0.1:2484".parse::<SocketAddr>().expect("addr").into(),
                client_addr: "127.0.0.1:2483".parse::<SocketAddr>().expect("addr").into(),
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
        let (_pids, cc, app) = kvox_consensus::decode_snapshot_envelope_v2(&base.data);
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

    #[test]
    fn test_encrypted_ksdb_v2_zero_plaintext_restore_and_tamper_rejection() {
        use kvox_storage::{EncryptionConfig, EncryptionKeySpec, EncryptionProvider};

        let store = MvccStore::new();
        let secret = b"TOP_SECRET_KSDB_V2_BACKUP_TOKEN_999888";
        store
            .apply(&StateMachineCommand::Put(PutCmd {
                key: Bytes::from_static(b"secrets/prod/db-pass"),
                value: Bytes::from_static(secret),
                lease: 0,
                prev_kv: false,
                ignore_value: false,
                ignore_lease: false,
            }))
            .expect("apply secret");

        let k1 = EncryptionKeySpec {
            name: "backup-k1".into(),
            secret: [0x77u8; 32],
        };
        let prov = EncryptionProvider::from_config(
            &EncryptionConfig::from_aesgcm_keys(vec![k1], false).expect("cfg"),
        )
        .expect("prov");

        let tmp = tempfile::tempdir().expect("tempdir");
        let ksdb_path = tmp.path().join("encrypted.ksdb");
        let info = export_mvcc_to_ksdb_file(&store, &ksdb_path, 7, 2, Some(&prov)).expect("export");
        assert_eq!(info.version, OFFLINE_SNAP_VERSION_V2);
        assert!(info.encrypted);
        assert_eq!(info.key_id.as_deref(), Some("backup-k1"));
        assert_eq!(info.total_size % 512, 32);

        // Zero plaintext secret bytes in `.ksdb`!
        let raw = fs::read(&ksdb_path).expect("read ksdb");
        assert!(
            !raw.windows(secret.len()).any(|w| w == secret),
            "plaintext secret MUST NOT appear in encrypted .ksdb backup!"
        );

        let peers = vec![PeerSpec {
            id: 1,
            name: "n1".into(),
            peer_addr: "127.0.0.1:2480".parse::<SocketAddr>().expect("addr").into(),
            client_addr: "127.0.0.1:2479".parse::<SocketAddr>().expect("addr").into(),
        }];

        // Restoring WITHOUT encryption config MUST fail closed!
        let bad_dir = tmp.path().join("restore-no-key");
        assert!(restore_offline_snapshot_with_encryption(
            &ksdb_path,
            &bad_dir,
            1,
            "n1".into(),
            &peers,
            false,
            false,
            SyncMode::None,
            None,
        )
        .is_err());

        // Restoring WITH matching encryption config succeeds and writes encrypted wal/cold/snap!
        let ok_dir = tmp.path().join("restore-ok");
        restore_offline_snapshot_with_encryption(
            &ksdb_path,
            &ok_dir,
            1,
            "n1".into(),
            &peers,
            false,
            false,
            SyncMode::None,
            Some(Arc::clone(&prov)),
        )
        .expect("restore encrypted ksdb");

        // Verify restored cold/snap/wal files contain ZERO plaintext secret bytes!
        for sub in ["wal", "cold", "snap"] {
            for entry in fs::read_dir(ok_dir.join(sub)).expect("readdir") {
                let p = entry.expect("entry").path();
                if p.is_file() {
                    let b = fs::read(&p).expect("read");
                    assert!(
                        !b.windows(secret.len()).any(|w| w == secret),
                        "plaintext secret leaked into restored {}",
                        p.display()
                    );
                }
            }
        }

        // Tamper 1 byte in KSDB v2 ciphertext AND recompute trailing SHA-256 -> AEAD MUST fail!
        let mut tampered = raw;
        tampered[120] ^= 0x01;
        let body_len = tampered.len() - 32;
        let new_sha = Sha256::digest(&tampered[..body_len]);
        tampered[body_len..].copy_from_slice(new_sha.as_slice());
        let tampered_path = tmp.path().join("tampered.ksdb");
        fs::write(&tampered_path, &tampered).expect("write tampered");
        assert!(
            inspect_offline_snapshot_with_encryption(&tampered_path, Some(&prov)).is_err(),
            "1-byte ciphertext tamper in KSDB v2 with recomputed SHA-256 MUST fail AEAD"
        );
    }
}
