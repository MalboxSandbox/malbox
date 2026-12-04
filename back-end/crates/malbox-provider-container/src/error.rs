use std::time::Duration;
use thiserror::Error;

use malbox_container::EngineError;
pub(crate) use malbox_container::error::{status, tolerate};

/// Error type for container provider operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ContainerError {
    /// Error returned by the container engine API.
    #[error("Container engine error: {0}")]
    Docker(#[from] bollard::errors::Error),
    /// Invalid provider or machine configuration.
    #[error("Configuration error: {0}")]
    Config(String),
    /// Operation or platform not supported by this provider.
    #[error("Unsupported: {0}")]
    Unsupported(String),
    /// A container, image or snapshot does not exist.
    #[error("Not found: {0}")]
    NotFound(String),
    /// Image archive could not be loaded.
    #[error("Image error: {0}")]
    Image(String),
    /// Host I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON (de)serialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Timeout error.
    #[error("Operation `{operation}` timed out after {duration:?}")]
    Timeout {
        /// Name of the operation that timed out.
        operation: String,
        /// How long the operation was allowed to run.
        duration: Duration,
    },
    /// An exec's output outgrew its cap.
    #[error("command output exceeded {limit} bytes")]
    OutputLimit {
        /// The cap, in bytes.
        limit: u64,
    },
}

impl From<EngineError> for ContainerError {
    fn from(e: EngineError) -> Self {
        match e {
            EngineError::Docker(e) => Self::Docker(e),
            EngineError::Config(m) => Self::Config(m),
            EngineError::Image(m) => Self::Image(m),
            EngineError::Io(e) => Self::Io(e),
            EngineError::Json(e) => Self::Json(e),
            EngineError::Timeout {
                operation,
                duration,
            } => Self::Timeout {
                operation,
                duration,
            },
            // `EngineError` is non-exhaustive; future variants surface as text.
            other => Self::Config(other.to_string()),
        }
    }
}
