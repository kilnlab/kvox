//! Segmented preallocated Group-Commit WAL, Cold Value/History Log, I/O Pacer,
//! incremental streaming Snapshot store, and isolated OS resource probes for `kvox`.

pub mod codec;
pub mod cold_log;
pub mod error;
pub mod fsync;
pub mod pacer;
pub mod snapshot;
pub mod sys;
pub mod wal;

pub use codec::{WalCurpSpec, WalEntry, WalHardState, WalRecord};
pub use cold_log::{
    ColdBackend, ColdLogConfig, ColdPtr, DiskColdLog, MemColdLog, DEFAULT_COLD_CACHE_BYTES,
    DEFAULT_COLD_SEGMENT_BYTES,
};
pub use error::{Result, StorageError};
pub use fsync::{set_nocache, SyncMode};
pub use pacer::{write_rate_limited, IoPacer};
pub use snapshot::{
    verify_snapshot_streaming, Snapshot, SnapshotKind, SnapshotStore, StreamingSnapshotWriter,
    VerifiedSnapshotFile, DEFAULT_SNAP_RATE_BYTES_PER_SEC,
};
pub use sys::{
    adaptive_disk_min_free_bytes, adaptive_max_client_conns, configure_allocator_low_rss,
    current_rss_bytes, default_memory_budget_bytes, detect_memory_limit_bytes,
    effective_memory_usage_bytes, rlimit_nofile, stat_disk_space, trim_process_allocator,
    DiskSpaceInfo,
};
pub use wal::{
    GroupCommitWal, Wal, WalConfig, WalEntryReader, WalMetrics, WalMetricsSnapshot, WalRecovery,
    WAL_FSYNC_BUCKET_BOUNDS_US,
};
