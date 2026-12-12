//! Segmented preallocated Group-Commit WAL, Cold Value/History Log, I/O Pacer,
//! incremental streaming Snapshot store, and isolated OS resource probes for `kvox`.

pub mod codec;
pub mod cold_log;
pub mod crypto;
pub mod error;
pub mod fsync;
pub mod pacer;
pub mod snapshot;
pub mod sys;
pub mod wal;

pub use codec::{WalCurpSpec, WalEntry, WalHardState, WalRecord};
pub use cold_log::{
    cold_seg_path, inspect_cold_segment, list_cold_segment_ids, read_cold_record_readonly,
    ColdBackend, ColdLogConfig, ColdPtr, ColdSegmentInspection, DiskColdLog, MemColdLog,
    DEFAULT_COLD_CACHE_BYTES, DEFAULT_COLD_SEGMENT_BYTES,
};
pub use crypto::{
    decode_base64, encode_base64, peek_envelope_key_id, ChunkDecryptor, ChunkEncryptor,
    EncryptionConfig, EncryptionKeySpec, EncryptionProvider, EncryptionProviderSpec,
    AEAD_NONCE_LEN, AEAD_TAG_LEN, AES_256_KEY_LEN, STREAM_CHUNK_MAX_PLAIN,
};
pub use error::{Result, StorageError};
pub use fsync::{set_nocache, SyncMode};
pub use pacer::{write_rate_limited, IoPacer};
pub use snapshot::{
    inspect_snapshot_file, peek_snapshot_key_id, verify_snapshot_streaming,
    verify_snapshot_streaming_with_encryption, Snapshot, SnapshotKind, SnapshotPayloadReader,
    SnapshotStore, StreamingSnapshotWriter, VerifiedSnapshotFile, DEFAULT_SNAP_RATE_BYTES_PER_SEC,
};
pub use sys::{
    adaptive_disk_min_free_bytes, adaptive_max_client_conns, configure_allocator_low_rss,
    current_rss_bytes, default_memory_budget_bytes, detect_memory_limit_bytes,
    effective_memory_usage_bytes, rlimit_nofile, stat_disk_space, trim_process_allocator,
    DiskSpaceInfo,
};
pub use wal::{
    list_segment_ids, segment_path, GroupCommitWal, Wal, WalConfig, WalEntryReader, WalMetrics,
    WalMetricsSnapshot, WalRecovery, WAL_FSYNC_BUCKET_BOUNDS_US,
};
