use thiserror::Error;

#[derive(Debug, Error)]
pub enum SdError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("manifest error: {0}")]
    Manifest(String),

    #[error("signature verification failed: {0}")]
    Signature(String),

    #[error("manifest expired at {0}")]
    Expired(String),

    #[error("unsafe path rejected: {0}")]
    UnsafePath(String),

    #[error("download failed for {id}: {reason}")]
    Download { id: String, reason: String },

    #[error("digest mismatch for {id}: expected {expected}, got {actual}")]
    DigestMismatch {
        id: String,
        expected: String,
        actual: String,
    },

    #[error("size mismatch for {id}: expected {expected} bytes, got {actual} bytes")]
    SizeMismatch {
        id: String,
        expected: u64,
        actual: u64,
    },

    #[error(
        "insufficient free space: need {needed_bytes} bytes, available {available_bytes} bytes"
    )]
    InsufficientSpace {
        needed_bytes: u64,
        available_bytes: u64,
    },

    #[error("archive error: {0}")]
    Archive(String),

    #[error("recovery error: {0}")]
    Recovery(String),

    #[error("unsupported console: {0}")]
    UnsupportedConsole(String),

    #[error("transaction error: {0}")]
    Transaction(String),
}

pub type Result<T> = std::result::Result<T, SdError>;

impl SdError {
    pub fn io(path: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
