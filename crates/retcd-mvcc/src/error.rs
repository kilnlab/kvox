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

    #[error("etcdserver: requested lease not found")]
    LeaseNotFound(i64),

    #[error("etcdserver: lease already exists")]
    LeaseAlreadyExists(i64),

    #[error("etcdserver: too large lease TTL")]
    LeaseTtlTooLarge,

    #[error("etcdserver: duplicate key given in txn request")]
    DuplicateKeyInTxn,

    #[error("cold storage error: {0}")]
    ColdStorage(String),

    #[error("codec error: {0}")]
    Codec(String),

    #[error("invalid snapshot: {0}")]
    InvalidSnapshot(String),
}

pub type Result<T> = std::result::Result<T, MvccError>;
