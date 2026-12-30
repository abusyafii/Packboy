use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, PackboyError>;

#[derive(Debug, Error)]
pub enum PackboyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Invalid or unrecognized archive format: {0}")]
    InvalidArchive(String),

    #[error("Unsupported archive version: {0}")]
    UnsupportedVersion(u16),

    #[error("Data integrity failure: {0}")]
    ChecksumMismatch(String),

    #[error("Archive corruption detected in {corrupted_blocks} block(s); {recoverable} recoverable via ECC")]
    CorruptionDetected {
        corrupted_blocks: usize,
        recoverable: usize,
    },

    #[error("ECC self-healing failed: {0}")]
    EccRecoveryFailed(String),

    #[error("Compression codec error ({codec}): {message}")]
    Codec { codec: &'static str, message: String },

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Operation cancelled by user")]
    Cancelled,

    #[error("Invalid or unsafe path: {0}")]
    InvalidPath(PathBuf),

    #[error("ZIP archive error: {0}")]
    Zip(#[from] zip::result::ZipError),

    #[error("Archive is encrypted; a password is required")]
    PasswordRequired,

    #[error("Decryption failed: wrong password or corrupted encrypted archive")]
    DecryptionFailed,

    #[error("Cryptography error: {0}")]
    Crypto(String),

    #[error("{0}")]
    Other(String),
}

impl From<bincode::Error> for PackboyError {
    fn from(err: bincode::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}
