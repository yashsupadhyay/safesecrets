use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("authentication failed: incorrect key or corrupted data")]
    Authentication,
    #[error("invalid SafeSecret key")]
    InvalidKey,
    #[error("unsupported vault format or version")]
    UnsupportedFormat,
    #[error("invalid secret name")]
    InvalidName,
    #[error("randomness provider failed")]
    Randomness,
    #[error("serialization failed")]
    Serialization(#[from] serde_json::Error),
    #[error("I/O operation failed")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
