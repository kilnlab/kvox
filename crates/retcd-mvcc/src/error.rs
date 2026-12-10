use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MvccError {
    #[error("etcdserver: key is not provided")]
    EmptyKey,

    #[error("etcdserver: mvcc: required revision has been compacted (compacted={0})")]
    Compacted(i64),

    #[error("etcdserver: mvcc: required revision is a future revision (current={0})")]
    FutureRev(i64),

    #[error("etcdserver: key not found")]
    KeyNotFound,

    #[error("etcdserver: requested lease not found (id={0})")]
    LeaseNotFound(i64),

    #[error("etcdserver: lease already exists (id={0})")]
    LeaseAlreadyExists(i64),

    #[error("etcdserver: duplicate key given in txn request")]
    DuplicateKeyInTxn,

    #[error("codec error: {0}")]
    Codec(String),

    #[error("invalid snapshot: {0}")]
    InvalidSnapshot(String),
}

pub type Result<T> = std::result::Result<T, MvccError>;
