//! High-concurrency zero-copy MVCC KV and Lease state machine for `retcd`.

pub mod command;
pub mod error;
pub mod key_range;
pub mod store;

pub use command::{
    ApplyOutput, CommandResult, CompareCmd, CompareOp, CompareTargetValue, DeleteRangeCmd,
    DeleteRangeOutput, PutCmd, PutOutput, RangeCmd, RangeOutput, StateMachineCommand, TxnCmd,
    TxnOp, TxnOpResult, TxnOutput,
};
pub use error::{MvccError, Result};
pub use key_range::{prefix_end, KeyRange};
pub use store::{EventKind, LeaseInfo, MvccEvent, MvccStore, StoredKv};
