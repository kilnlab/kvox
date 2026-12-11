//! High-concurrency zero-copy hybrid cold/hot MVCC KV, Lease, Alarm & Auth/RBAC state machine for `kvox`.

pub mod auth;
pub mod command;
pub mod error;
pub mod key_range;
pub(crate) mod paged;
pub mod store;

pub use auth::{
    hash_password_with_salt, verify_password, AuthCommand, AuthIdentity, AuthPermType,
    AuthPermission, AuthRole, AuthState, AuthUser,
};
pub use command::{
    AlarmAction, AlarmMember, AlarmType, ApplyOutput, CommandResult, CompareCmd, CompareOp,
    CompareTargetValue, DeleteRangeCmd, DeleteRangeOutput, PutCmd, PutOutput, RangeCmd,
    RangeOutput, StateMachineCommand, TxnCmd, TxnOp, TxnOpResult, TxnOutput,
};
pub use error::{MvccError, Result};
pub use key_range::{prefix_end, KeyRange};
pub use store::{
    CapturedLocalSnapshot, EventKind, LeaseInfo, MvccConfig, MvccEvent, MvccStore,
    PortableSnapMeta, SnapshotPointInTime, StoredKv,
};
