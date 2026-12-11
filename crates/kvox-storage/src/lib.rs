//! Segmented preallocated Group-Commit WAL, Cold Value/History Log, I/O Pacer,
//! and incremental Snapshot store for `kvox`.

pub mod codec;
pub mod cold_log;
pub mod error;
pub mod fsync;
pub mod pacer;
pub mod snapshot;
pub mod wal;

pub use codec::{WalCurpSpec, WalEntry, WalHardState, WalRecord};
pub use cold_log::{
    ColdBackend, ColdLogConfig, ColdPtr, DiskColdLog, MemColdLog, DEFAULT_COLD_CACHE_BYTES,
    DEFAULT_COLD_SEGMENT_BYTES,
};
pub use error::{Result, StorageError};
pub use fsync::{set_nocache, SyncMode};
pub use pacer::{write_rate_limited, IoPacer};
pub use snapshot::{Snapshot, SnapshotKind, SnapshotStore, DEFAULT_SNAP_RATE_BYTES_PER_SEC};
pub use wal::{
    GroupCommitWal, Wal, WalConfig, WalMetrics, WalMetricsSnapshot, WalRecovery,
    WAL_FSYNC_BUCKET_BOUNDS_US,
};
