//! Error types for the plugin SDK.
//!
//! [`SdkError`] covers everything that can go wrong during plugin
//! initialization, task execution, and result transport. It is
//! `#[non_exhaustive]` so new variants can be added without breaking
//! downstream code.

use thiserror::Error;

/// Errors that can occur within the plugin SDK or be propagated from plugins.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SdkError {
    /// An error originating from the IPC or gRPC transport layer.
    #[error("transport error: {0}")]
    Transport(#[from] malbox_plugin_transport::error::TransportError),

    /// A failure during plugin or runtime initialization.
    #[error("initialization error: {0}")]
    Init(String),

    /// A `blocking_send` / `try_send` on a result or event channel failed.
    /// Almost always means the receiver was dropped (daemon disconnected).
    #[error("channel send failed: {0}")]
    Channel(String),

    /// An operation timed out waiting for an external signal.
    #[error("{operation} timed out after {elapsed:?}")]
    Timeout {
        /// Short name of the operation that was waiting.
        operation: &'static str,
        /// How long the operation waited before giving up.
        elapsed: std::time::Duration,
    },

    /// A `Context` method was called from a place where the required
    /// state isn't set up (e.g. pushing a result outside a task, `note`
    /// outside a host detonation).
    #[error("invalid context: {0}")]
    InvalidContext(&'static str),

    /// The `malbox.detonation_jobs` task config value names a job this SDK
    /// does not know: the daemon is newer than the SDK.
    #[error("unknown detonation jobs in malbox.detonation_jobs: {0:?}")]
    UnknownDetonationJobs(String),

    /// A JSON serialization or deserialization error (e.g. config parsing).
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// A standard I/O error (e.g. reading a sample file).
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// The job's analysed-artifact budget (`malbox.max_artifacts`) is spent.
    #[error("artifact limit reached ({limit})")]
    ArtifactLimit {
        /// Maximum number of analysed artifacts the job may push.
        limit: u64,
    },

    /// The daemon's detonation session refused or failed a request.
    #[error("session {code}: {message}")]
    Session {
        /// Why the session refused or failed the request.
        code: SessionErrorCode,
        /// Human-readable detail.
        message: String,
    },

    /// A session event's JSON payload plus kind exceeds
    /// [`MAX_SESSION_EVENT_BYTES`](malbox_plugin_transport::MAX_SESSION_EVENT_BYTES).
    #[error("session event of {bytes} bytes exceeds the {limit}-byte limit")]
    SessionEventTooLarge {
        /// Encoded payload bytes plus kind bytes.
        bytes: usize,
        /// The limit.
        limit: usize,
    },

    /// An opaque error returned by plugin handler code.
    #[error("plugin error: {0}")]
    Plugin(Box<dyn std::error::Error + Send + Sync>),
}

/// A [`Result`](std::result::Result) alias using [`SdkError`] as the error type.
pub type Result<T> = std::result::Result<T, SdkError>;

/// Why the daemon's detonation session refused or failed a request, as sent
/// on the wire in `SessionResponse::Err { code }`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SessionErrorCode {
    /// The daemon does not implement the request (e.g. GUI input), or the
    /// machine cannot do it.
    Unsupported,
    /// The plugin's detonation jobs do not allow the request.
    Forbidden,
    /// The detonation session has ended.
    Stopped,
    /// The operation timed out on the daemon side.
    Timeout,
    /// The operation was attempted and failed.
    Failed,
    /// The request was malformed or named something unusable.
    Invalid,
    /// A code this SDK version does not know.
    Other(String),
}

impl SessionErrorCode {
    /// The code as sent on the wire.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Forbidden => "forbidden",
            Self::Stopped => "stopped",
            Self::Timeout => "timeout",
            Self::Failed => "failed",
            Self::Invalid => "invalid",
            Self::Other(code) => code,
        }
    }
}

impl From<&str> for SessionErrorCode {
    fn from(code: &str) -> Self {
        match code {
            "unsupported" => Self::Unsupported,
            "forbidden" => Self::Forbidden,
            "stopped" => Self::Stopped,
            "timeout" => Self::Timeout,
            "failed" => Self::Failed,
            "invalid" => Self::Invalid,
            other => Self::Other(other.to_owned()),
        }
    }
}

impl From<String> for SessionErrorCode {
    fn from(code: String) -> Self {
        match Self::from(code.as_str()) {
            Self::Other(_) => Self::Other(code),
            known => known,
        }
    }
}

impl std::fmt::Display for SessionErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_error_converts_to_sdk_error() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let sdk_err: SdkError = io_err.into();
        assert!(matches!(sdk_err, SdkError::Io(_)));
    }

    #[test]
    fn plugin_variant_wraps_custom_error() {
        #[derive(Debug)]
        struct MyErr(&'static str);
        impl std::fmt::Display for MyErr {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}", self.0)
            }
        }
        impl std::error::Error for MyErr {}

        let err: SdkError = SdkError::Plugin(Box::new(MyErr("custom boom")));
        assert!(err.to_string().contains("custom boom"));
    }

    #[test]
    fn serde_error_converts_to_sdk_error() {
        let json_err = serde_json::from_str::<String>("not json").unwrap_err();
        let sdk_err: SdkError = json_err.into();
        assert!(matches!(sdk_err, SdkError::Serialization(_)));
    }

    use std::time::Duration;

    #[test]
    fn channel_variant_formats_correctly() {
        let err = SdkError::Channel("push_result: receiver dropped".to_string());
        assert!(err.to_string().contains("channel send failed"));
        assert!(err.to_string().contains("push_result"));
    }

    #[test]
    fn timeout_variant_formats_correctly() {
        let err = SdkError::Timeout {
            operation: "some_operation",
            elapsed: Duration::from_secs(5),
        };
        let s = err.to_string();
        assert!(s.contains("some_operation"));
        assert!(s.contains("timed out"));
    }

    #[test]
    fn invalid_context_variant_formats_correctly() {
        let err = SdkError::InvalidContext("push_result called outside a task");
        assert!(err.to_string().contains("invalid context"));
        assert!(err.to_string().contains("push_result"));
    }
}
