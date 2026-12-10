//! Segmented preallocated Group-Commit WAL and Snapshot store for `retcd`.

pub mod codec;
pub mod error;
pub mod fsync;
pub mod snapshot;
pub mod wal;

pub use codec::{WalCurpSpec, WalEntry, WalHardState, WalRecord};
pub use error::{Result, StorageError};
pub use fsync::SyncMode;
pub use snapshot::{Snapshot, SnapshotStore};
pub use wal::{GroupCommitWal, Wal, WalConfig, WalMetrics, WalMetricsSnapshot, WalRecovery};
