//! Errors of loading, editing and watching identification sources.

use std::path::{Path, PathBuf};

use serde::Serialize;

/// One problem in one identification source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceError {
    /// Source at fault: `rules/<file>`, `magic/<file>`, `magic`,
    /// `identify.toml` or `stock`.
    pub source: String,
    /// What is wrong.
    pub message: String,
}

impl SourceError {
    pub(crate) fn new(source: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            source: source.into(),
            message: message.into(),
        }
    }
}

/// Why identification sources could not be loaded, changed or watched.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IdentifyError {
    /// One or more sources are invalid; nothing was changed.
    #[error("{}", format_sources(.0))]
    Sources(Vec<SourceError>),
    /// A file or directory could not be read or written.
    #[error("cannot access {path}: {source}")]
    Io {
        /// File or directory that failed.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// A source file name does not match the allowed pattern.
    #[error("invalid file name `{0}`")]
    InvalidName(String),
    /// A source exceeds its size limit.
    #[error("content larger than {limit} bytes")]
    TooLarge {
        /// Size limit in bytes.
        limit: usize,
    },
    /// The named source does not exist.
    #[error("{0} not found")]
    NotFound(String),
    /// The `If-Match` precondition of a write does not hold.
    #[error("{0}")]
    PreconditionFailed(String),
    /// The source directory could not be watched for changes.
    #[error("cannot watch {path}: {source}")]
    Watch {
        /// Directory that could not be watched.
        path: PathBuf,
        /// Underlying watcher error.
        source: notify::Error,
    },
}

fn format_sources(errors: &[SourceError]) -> String {
    errors
        .iter()
        .map(|e| format!("{}: {}", e.source, e.message))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Maps an I/O error on `path` to [`IdentifyError::Io`].
pub(crate) fn io(path: &Path) -> impl FnOnce(std::io::Error) -> IdentifyError + use<> {
    let path = path.to_path_buf();
    move |source| IdentifyError::Io { path, source }
}
