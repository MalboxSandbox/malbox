//! Search errors.

use crate::query::QueryError;

/// Anything that can go wrong while indexing or searching.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum SearchError {
    /// The query string does not parse.
    #[error("{0}")]
    Query(#[from] QueryError),
    /// The query needs an operator the active backend lacks.
    #[error("{0}")]
    Unsupported(String),
    /// A request parameter (including a well-formed but invalid query) is rejected.
    #[error("invalid {param}: {message}")]
    InvalidParam {
        /// Parameter name, e.g. `q`, `limit`, `cursor`.
        param: &'static str,
        /// Human-readable reason.
        message: String,
    },
    /// No index with this name.
    #[error("unknown search index `{0}`")]
    UnknownIndex(String),
    /// The search backend failed or is unreachable.
    #[error("search backend error: {0}")]
    Backend(String),
    /// An internal invariant failed (e.g. an unreadable stored document).
    #[error("internal search error: {0}")]
    Internal(String),
    /// A database query failed.
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    /// The search configuration is unusable.
    #[error("search configuration error: {0}")]
    Config(String),
}

impl SearchError {
    /// An [`SearchError::InvalidParam`] on the query string.
    pub(crate) fn invalid_query(message: impl Into<String>) -> Self {
        Self::InvalidParam {
            param: "q",
            message: message.into(),
        }
    }

    /// A short client-safe description of the error's category, without
    /// backend or database detail.
    pub(crate) fn summary(&self) -> &'static str {
        match self {
            Self::Backend(_) => "search backend unavailable",
            Self::Database(_) => "database unavailable",
            Self::Config(_) => "invalid search configuration",
            Self::Internal(_) => "internal indexing error",
            Self::Query(_)
            | Self::Unsupported(_)
            | Self::InvalidParam { .. }
            | Self::UnknownIndex(_) => "indexing failed",
        }
    }
}
