use thiserror::Error;

/// Failures raised by blob storage operations.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum StorageError {
    /// No blob exists under the given key.
    #[error("blob not found: {0}")]
    NotFound(String),

    /// The value is not a 64-character hex SHA256 digest.
    #[error("invalid SHA256 hash: expected 64 hex characters, got `{0}`")]
    InvalidHash(String),

    /// The object store backend failed.
    #[error("object store error: {0}")]
    ObjectStore(#[from] object_store::Error),

    /// Underlying filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The S3 secret access key file cannot be read.
    #[error("cannot read S3 secret access key file `{}`", path.display())]
    SecretFile {
        /// Configured path of the secret file.
        path: std::path::PathBuf,
        /// Underlying read failure.
        #[source]
        source: std::io::Error,
    },

    /// The object store client cannot be built from the configuration.
    #[error("cannot build S3 client from storage configuration")]
    Client(#[source] object_store::Error),

    /// The storage configuration cannot be used.
    #[error("invalid storage configuration: {0}")]
    Config(String),
}

/// Result alias for storage operations.
pub type Result<T, E = StorageError> = std::result::Result<T, E>;
