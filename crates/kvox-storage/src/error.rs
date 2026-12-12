use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("corrupted record at offset {offset}: {reason}")]
    Corruption { offset: u64, reason: String },

    #[error("invalid snapshot format: {0}")]
    InvalidSnapshot(String),

    #[error("encryption-at-rest error: {0}")]
    Encryption(String),

    #[error("wal writer thread shut down")]
    Closed,
}

pub type Result<T> = std::result::Result<T, StorageError>;
