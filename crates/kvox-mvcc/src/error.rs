use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MvccError {
    #[error("etcdserver: key is not provided")]
    EmptyKey,

    #[error("etcdserver: mvcc: required revision has been compacted")]
    Compacted(i64),

    #[error("etcdserver: mvcc: required revision is a future revision")]
    FutureRev(i64),

    #[error("etcdserver: key not found")]
    KeyNotFound,

    #[error("etcdserver: value is provided")]
    ValueProvided,

    #[error("etcdserver: lease is provided")]
    LeaseProvided,

    #[error("etcdserver: invalid sort option")]
    InvalidSortOption,

    #[error("etcdserver: too many operations in txn request")]
    TooManyOps,

    #[error("etcdserver: mvcc: database space exceeded")]
    NoSpace,

    #[error("etcdserver: range response exceeds maximum byte limit ({0} bytes); use paginated Range (--limit) or RangeStream")]
    ResponseTooLarge(usize),

    #[error("etcdserver: requested lease not found")]
    LeaseNotFound(i64),

    #[error("etcdserver: lease already exists")]
    LeaseAlreadyExists(i64),

    #[error("etcdserver: too large lease TTL")]
    LeaseTtlTooLarge,

    #[error("etcdserver: duplicate key given in txn request")]
    DuplicateKeyInTxn,

    #[error("etcdserver: root user does not exist")]
    RootUserNotExist,

    #[error("etcdserver: root user does not have root role")]
    RootRoleNotExist,

    #[error("etcdserver: user name already exists")]
    UserAlreadyExist,

    #[error("etcdserver: user name is empty")]
    UserEmpty,

    #[error("etcdserver: user name not found")]
    UserNotFound,

    #[error("etcdserver: role name already exists")]
    RoleAlreadyExist,

    #[error("etcdserver: role name not found")]
    RoleNotFound,

    #[error("etcdserver: role name is empty")]
    RoleEmpty,

    #[error("etcdserver: role is not granted to the user")]
    RoleNotGranted,

    #[error("etcdserver: permission is not granted to the role")]
    PermissionNotGranted,

    #[error("etcdserver: invalid auth management")]
    InvalidAuthMgmt,

    #[error("etcdserver: authentication failed, invalid user ID or password")]
    AuthFailed,

    #[error("etcdserver: permission denied")]
    PermissionDenied,

    #[error("etcdserver: authentication is not enabled")]
    AuthNotEnabled,

    #[error("etcdserver: invalid auth token")]
    InvalidAuthToken,

    #[error("cold storage error: {0}")]
    ColdStorage(String),

    #[error("codec error: {0}")]
    Codec(String),

    #[error("invalid snapshot: {0}")]
    InvalidSnapshot(String),
}

pub type Result<T> = std::result::Result<T, MvccError>;
