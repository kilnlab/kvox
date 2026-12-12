use bytes::Bytes;

use crate::crypto::{peek_envelope_key_id, EncryptionProvider};
use crate::error::{Result, StorageError};

pub const FRAME_MAGIC: [u8; 2] = [0x52, 0x57]; // "RW"
pub const FRAME_HEADER_LEN: usize = 12; // magic(2) + kind(1) + flags(1) + len(4) + crc32c(4)
pub const FLAG_PLAIN: u8 = 0x00;
pub const FLAG_ENCRYPTED: u8 = 0x01;
const WAL_AAD_DOMAIN: &[u8] = b"kvox-wal-v1";

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    HardState = 1,
    EntryBatch = 2,
    Truncate = 3,
    CurpSpecInsert = 4,
    CurpSpecRemove = 5,
    CompactPrefix = 6,
    ClusterConfig = 7,
    ClusterId = 8,
}

impl RecordKind {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::HardState),
            2 => Some(Self::EntryBatch),
            3 => Some(Self::Truncate),
            4 => Some(Self::CurpSpecInsert),
            5 => Some(Self::CurpSpecRemove),
            6 => Some(Self::CompactPrefix),
            7 => Some(Self::ClusterConfig),
            8 => Some(Self::ClusterId),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalEntry {
    pub index: u64,
    pub term: u64,
    pub data: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalHardState {
    pub term: u64,
    pub voted_for: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalCurpSpec {
    pub client_id: u64,
    pub seq_num: u64,
    pub term: u64,
    pub data: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalRecord {
    HardState(WalHardState),
    EntryBatch(Vec<WalEntry>),
    Truncate { keep_through: u64 },
    CurpSpecInsert(WalCurpSpec),
    CurpSpecRemove { client_id: u64, seq_num: u64 },
    CompactPrefix { first_index: u64 },
    ClusterConfig { commit_index: u64, data: Bytes },
    ClusterId(u64),
}

/// Encodes a single `WalRecord` frame into `dst`, computing hardware-accelerated CRC32C
/// over `[kind, flags, len_bytes, payload]`.
pub fn encode_record(record: &WalRecord, dst: &mut Vec<u8>) {
    let _ = encode_record_with_crypto(record, None, dst);
}

/// Encodes a single `WalRecord` frame into `dst`, optionally sealing the payload in-place
/// with AES-256-GCM (`flags = FLAG_ENCRYPTED`) when `crypto` has an active encryption key.
/// Returns `Ok(true)` if the frame was encrypted, `Ok(false)` if plaintext.
pub fn encode_record_with_crypto(
    record: &WalRecord,
    crypto: Option<&EncryptionProvider>,
    dst: &mut Vec<u8>,
) -> Result<bool> {
    let start = dst.len();
    // Reserve header space.
    dst.extend_from_slice(&[0u8; FRAME_HEADER_LEN]);

    let envelope = crypto.and_then(|c| c.begin_in_place_envelope(dst));
    let kind = write_record_payload(record, dst);

    let flags = if let Some(env) = envelope {
        env.finish(WAL_AAD_DOMAIN, &[kind as u8], dst)?;
        FLAG_ENCRYPTED
    } else {
        FLAG_PLAIN
    };

    let payload_len = u32::try_from(dst.len() - start - FRAME_HEADER_LEN).map_err(|_| {
        StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "WAL frame payload exceeds u32::MAX",
        ))
    })?;
    dst[start..start + 2].copy_from_slice(&FRAME_MAGIC);
    dst[start + 2] = kind as u8;
    dst[start + 3] = flags;
    dst[start + 4..start + 8].copy_from_slice(&payload_len.to_le_bytes());

    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&dst[start + 2..start + 8]);
    hasher.update(&dst[start + FRAME_HEADER_LEN..]);
    let crc = hasher.finalize();
    dst[start + 8..start + 12].copy_from_slice(&crc.to_le_bytes());
    Ok(flags == FLAG_ENCRYPTED)
}

fn write_record_payload(record: &WalRecord, dst: &mut Vec<u8>) -> RecordKind {
    match record {
        WalRecord::HardState(hs) => {
            dst.extend_from_slice(&hs.term.to_le_bytes());
            match hs.voted_for {
                Some(v) => {
                    dst.push(1);
                    dst.extend_from_slice(&v.to_le_bytes());
                }
                None => {
                    dst.push(0);
                    dst.extend_from_slice(&0u64.to_le_bytes());
                }
            }
            RecordKind::HardState
        }
        WalRecord::EntryBatch(entries) => {
            let count = entries.len() as u32;
            dst.extend_from_slice(&count.to_le_bytes());
            for e in entries {
                dst.extend_from_slice(&e.index.to_le_bytes());
                dst.extend_from_slice(&e.term.to_le_bytes());
                let dlen = e.data.len() as u32;
                dst.extend_from_slice(&dlen.to_le_bytes());
                dst.extend_from_slice(&e.data);
            }
            RecordKind::EntryBatch
        }
        WalRecord::Truncate { keep_through } => {
            dst.extend_from_slice(&keep_through.to_le_bytes());
            RecordKind::Truncate
        }
        WalRecord::CurpSpecInsert(spec) => {
            dst.extend_from_slice(&spec.client_id.to_le_bytes());
            dst.extend_from_slice(&spec.seq_num.to_le_bytes());
            dst.extend_from_slice(&spec.term.to_le_bytes());
            let dlen = spec.data.len() as u32;
            dst.extend_from_slice(&dlen.to_le_bytes());
            dst.extend_from_slice(&spec.data);
            RecordKind::CurpSpecInsert
        }
        WalRecord::CurpSpecRemove { client_id, seq_num } => {
            dst.extend_from_slice(&client_id.to_le_bytes());
            dst.extend_from_slice(&seq_num.to_le_bytes());
            RecordKind::CurpSpecRemove
        }
        WalRecord::CompactPrefix { first_index } => {
            dst.extend_from_slice(&first_index.to_le_bytes());
            RecordKind::CompactPrefix
        }
        WalRecord::ClusterConfig { commit_index, data } => {
            dst.extend_from_slice(&commit_index.to_le_bytes());
            let dlen = data.len() as u32;
            dst.extend_from_slice(&dlen.to_le_bytes());
            dst.extend_from_slice(data);
            RecordKind::ClusterConfig
        }
        WalRecord::ClusterId(cluster_id) => {
            dst.extend_from_slice(&cluster_id.to_le_bytes());
            RecordKind::ClusterId
        }
    }
}

#[derive(Debug)]
pub enum DecodeOutcome {
    Record {
        record: WalRecord,
        consumed: usize,
    },
    /// Clean end of written data in a preallocated zero-filled segment.
    EofZero,
    /// Incomplete frame header/body at EOF (crash mid-write).
    TornTail,
    /// Invalid/partial magic or unknown record kind at current offset (may be a 1–2 byte
    /// torn write at the tail of an active segment, or mid-segment bit-rot if followed by
    /// valid frames or located in a closed segment).
    BadHeader {
        reason: String,
    },
    /// Full frame present in buffer, but CRC32C mismatch (bit-rot if followed by more data
    /// or in a non-tail segment; torn tail only if at the exact end of the active segment).
    CrcMismatch {
        frame_len: usize,
    },
}

/// Decodes one plaintext WAL frame from `buf` starting at byte 0 (fails closed on encrypted frames).
pub fn decode_record(buf: &[u8], file_offset: u64) -> Result<DecodeOutcome> {
    decode_record_with_crypto(buf, file_offset, None)
}

/// Metadata extracted from a CRC32C-verified WAL frame without decrypting payload (used by `kvoxutl inspect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalFrameMeta {
    pub kind: RecordKind,
    pub encrypted: bool,
    pub key_id: Option<String>,
    pub consumed: usize,
}

/// Inspects a single WAL frame header & CRC32C (and envelope KeyID if encrypted) without requiring decryption keys.
pub fn inspect_wal_frame(buf: &[u8]) -> Result<std::result::Result<WalFrameMeta, DecodeOutcome>> {
    if buf.is_empty()
        || (buf.len() == 1 && buf[0] == 0)
        || (buf.len() >= 2 && buf[0] == 0 && buf[1] == 0)
    {
        return Ok(Err(DecodeOutcome::EofZero));
    }
    if buf.len() < FRAME_HEADER_LEN {
        return Ok(Err(DecodeOutcome::TornTail));
    }
    if buf[0..2] != FRAME_MAGIC {
        return Ok(Err(DecodeOutcome::BadHeader {
            reason: format!("bad frame magic: {:02x?}", &buf[0..2]),
        }));
    }
    let Some(kind) = RecordKind::from_u8(buf[2]) else {
        return Ok(Err(DecodeOutcome::BadHeader {
            reason: format!("unknown record kind: {}", buf[2]),
        }));
    };
    let flags = buf[3];
    if flags != FLAG_PLAIN && flags != FLAG_ENCRYPTED {
        return Ok(Err(DecodeOutcome::BadHeader {
            reason: format!("unknown WAL frame flags: 0x{flags:02x}"),
        }));
    }
    let payload_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let stored_crc = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);

    let total_len = match FRAME_HEADER_LEN.checked_add(payload_len) {
        Some(n) if n <= buf.len() => n,
        _ => return Ok(Err(DecodeOutcome::TornTail)),
    };

    let payload = &buf[FRAME_HEADER_LEN..total_len];
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&buf[2..8]);
    hasher.update(payload);
    if hasher.finalize() != stored_crc {
        return Ok(Err(DecodeOutcome::CrcMismatch {
            frame_len: total_len,
        }));
    }

    let encrypted = flags == FLAG_ENCRYPTED;
    let key_id = if encrypted {
        Some(peek_envelope_key_id(payload)?.to_string())
    } else {
        None
    };

    Ok(Ok(WalFrameMeta {
        kind,
        encrypted,
        key_id,
        consumed: total_len,
    }))
}

/// Decodes one WAL frame from `buf` starting at byte 0, verifying CRC32C and (when encrypted)
/// AES-256-GCM authentication via `crypto`. Fails closed when:
/// - an encrypted frame is encountered without `crypto` or with missing/wrong key;
/// - an unencrypted frame is encountered while `crypto` is configured without `identity`.
pub fn decode_record_with_crypto(
    buf: &[u8],
    file_offset: u64,
    crypto: Option<&EncryptionProvider>,
) -> Result<DecodeOutcome> {
    if buf.is_empty()
        || (buf.len() == 1 && buf[0] == 0)
        || (buf.len() >= 2 && buf[0] == 0 && buf[1] == 0)
    {
        return Ok(DecodeOutcome::EofZero);
    }
    if buf.len() < FRAME_HEADER_LEN {
        return Ok(DecodeOutcome::TornTail);
    }
    if buf[0..2] != FRAME_MAGIC {
        return Ok(DecodeOutcome::BadHeader {
            reason: format!("bad frame magic: {:02x?}", &buf[0..2]),
        });
    }
    let Some(kind) = RecordKind::from_u8(buf[2]) else {
        return Ok(DecodeOutcome::BadHeader {
            reason: format!("unknown record kind: {}", buf[2]),
        });
    };
    let flags = buf[3];
    if flags != FLAG_PLAIN && flags != FLAG_ENCRYPTED {
        return Ok(DecodeOutcome::BadHeader {
            reason: format!("unknown WAL frame flags: 0x{flags:02x}"),
        });
    }
    let payload_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let stored_crc = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);

    let total_len = match FRAME_HEADER_LEN.checked_add(payload_len) {
        Some(n) if n <= buf.len() => n,
        _ => return Ok(DecodeOutcome::TornTail),
    };

    let payload = &buf[FRAME_HEADER_LEN..total_len];
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&buf[2..8]);
    hasher.update(payload);
    let computed_crc = hasher.finalize();
    if computed_crc != stored_crc {
        return Ok(DecodeOutcome::CrcMismatch {
            frame_len: total_len,
        });
    }

    let record = if flags == FLAG_ENCRYPTED {
        let Some(provider) = crypto else {
            let kid = peek_envelope_key_id(payload).unwrap_or("<corrupt>");
            return Err(StorageError::Encryption(format!(
                "encrypted WAL frame (key_id='{kid}') at offset {file_offset} requires --encryption-config"
            )));
        };
        let (_kid, plain) = provider.open_envelope(WAL_AAD_DOMAIN, &[kind as u8], payload)?;
        decode_payload(kind, &plain, file_offset)?
    } else {
        if let Some(provider) = crypto {
            if !provider.allows_plaintext() {
                return Err(StorageError::Encryption(format!(
                    "unencrypted WAL frame at offset {file_offset} rejected because encryption config does not include an 'identity' provider"
                )));
            }
        }
        decode_payload(kind, payload, file_offset)?
    };
    Ok(DecodeOutcome::Record {
        record,
        consumed: total_len,
    })
}

fn read_u64(slice: &[u8], pos: &mut usize, offset: u64) -> Result<u64> {
    if *pos + 8 > slice.len() {
        return Err(StorageError::Corruption {
            offset,
            reason: "truncated u64 field".into(),
        });
    }
    let val = u64::from_le_bytes(slice[*pos..*pos + 8].try_into().unwrap_or([0; 8]));
    *pos += 8;
    Ok(val)
}

fn read_u32(slice: &[u8], pos: &mut usize, offset: u64) -> Result<u32> {
    if *pos + 4 > slice.len() {
        return Err(StorageError::Corruption {
            offset,
            reason: "truncated u32 field".into(),
        });
    }
    let val = u32::from_le_bytes(slice[*pos..*pos + 4].try_into().unwrap_or([0; 4]));
    *pos += 4;
    Ok(val)
}

fn decode_payload(kind: RecordKind, payload: &[u8], offset: u64) -> Result<WalRecord> {
    let mut pos = 0usize;
    match kind {
        RecordKind::HardState => {
            let term = read_u64(payload, &mut pos, offset)?;
            if pos >= payload.len() {
                return Err(StorageError::Corruption {
                    offset,
                    reason: "missing voted_for flag".into(),
                });
            }
            let has_vote = payload[pos] != 0;
            pos += 1;
            let v = read_u64(payload, &mut pos, offset)?;
            Ok(WalRecord::HardState(WalHardState {
                term,
                voted_for: if has_vote { Some(v) } else { None },
            }))
        }
        RecordKind::EntryBatch => {
            let count = read_u32(payload, &mut pos, offset)? as usize;
            let max_possible = payload.len().saturating_sub(pos) / 20;
            if count > max_possible {
                return Err(StorageError::Corruption {
                    offset,
                    reason: format!("entry batch count {count} exceeds payload capacity"),
                });
            }
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let index = read_u64(payload, &mut pos, offset)?;
                let term = read_u64(payload, &mut pos, offset)?;
                let dlen = read_u32(payload, &mut pos, offset)? as usize;
                if pos.checked_add(dlen).is_none_or(|end| end > payload.len()) {
                    return Err(StorageError::Corruption {
                        offset,
                        reason: "truncated entry payload".into(),
                    });
                }
                let data = Bytes::copy_from_slice(&payload[pos..pos + dlen]);
                pos += dlen;
                entries.push(WalEntry { index, term, data });
            }
            Ok(WalRecord::EntryBatch(entries))
        }
        RecordKind::Truncate => {
            let keep_through = read_u64(payload, &mut pos, offset)?;
            Ok(WalRecord::Truncate { keep_through })
        }
        RecordKind::CurpSpecInsert => {
            let client_id = read_u64(payload, &mut pos, offset)?;
            let seq_num = read_u64(payload, &mut pos, offset)?;
            let term = read_u64(payload, &mut pos, offset)?;
            let dlen = read_u32(payload, &mut pos, offset)? as usize;
            if pos.checked_add(dlen).is_none_or(|end| end > payload.len()) {
                return Err(StorageError::Corruption {
                    offset,
                    reason: "truncated curp spec payload".into(),
                });
            }
            let data = Bytes::copy_from_slice(&payload[pos..pos + dlen]);
            Ok(WalRecord::CurpSpecInsert(WalCurpSpec {
                client_id,
                seq_num,
                term,
                data,
            }))
        }
        RecordKind::CurpSpecRemove => {
            let client_id = read_u64(payload, &mut pos, offset)?;
            let seq_num = read_u64(payload, &mut pos, offset)?;
            Ok(WalRecord::CurpSpecRemove { client_id, seq_num })
        }
        RecordKind::CompactPrefix => {
            let first_index = read_u64(payload, &mut pos, offset)?;
            Ok(WalRecord::CompactPrefix { first_index })
        }
        RecordKind::ClusterConfig => {
            let commit_index = read_u64(payload, &mut pos, offset)?;
            let dlen = read_u32(payload, &mut pos, offset)? as usize;
            if pos.checked_add(dlen).is_none_or(|end| end > payload.len()) {
                return Err(StorageError::Corruption {
                    offset,
                    reason: "truncated cluster config payload".into(),
                });
            }
            let data = Bytes::copy_from_slice(&payload[pos..pos + dlen]);
            Ok(WalRecord::ClusterConfig { commit_index, data })
        }
        RecordKind::ClusterId => {
            let cluster_id = read_u64(payload, &mut pos, offset)?;
            Ok(WalRecord::ClusterId(cluster_id))
        }
    }
}
