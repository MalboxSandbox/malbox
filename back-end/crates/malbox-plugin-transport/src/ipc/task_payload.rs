//! Postcard payload of a task request (daemon -> host plugin).
//!
//! Wire form: postcard `(format: u16, TaskRequestPayload)`. The leading
//! [`TASK_PAYLOAD_FORMAT`] is checked before the rest is decoded, so a layout
//! change surfaces as [`TaskPayloadError::UnsupportedFormat`] instead of a
//! silent misdecode. Bump it whenever [`TaskRequestPayload`]'s wire layout
//! changes.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Layout version of the task request payload this build writes and reads.
pub const TASK_PAYLOAD_FORMAT: u16 = 1;

/// A task request as carried in the payload of a `TaskRequestHeader`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRequestPayload {
    /// Path to the sample file on the host filesystem.
    pub sample_path: String,
    /// Key-value configuration for this task.
    pub config: HashMap<String, String>,
}

/// A task request payload could not be encoded or decoded.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TaskPayloadError {
    /// The payload was written in a layout this build does not read.
    #[error(
        "unsupported task payload format {found} (expected {expected}); the daemon and the plugin SDK were built against different plugin APIs"
    )]
    UnsupportedFormat {
        /// [`TASK_PAYLOAD_FORMAT`] of this build.
        expected: u16,
        /// Format announced by the payload.
        found: u16,
    },
    /// Postcard encoding or decoding failed.
    #[error("malformed task payload: {0}")]
    Malformed(#[from] postcard::Error),
}

/// Encode `payload` behind the current [`TASK_PAYLOAD_FORMAT`].
///
/// # Errors
///
/// Returns [`TaskPayloadError::Malformed`] if postcard serialization fails.
pub fn encode_task_request(payload: &TaskRequestPayload) -> Result<Vec<u8>, TaskPayloadError> {
    Ok(postcard::to_allocvec(&(TASK_PAYLOAD_FORMAT, payload))?)
}

/// Decode a task request payload, checking its format first.
///
/// # Errors
///
/// Returns [`TaskPayloadError::UnsupportedFormat`] if the payload announces a
/// format other than [`TASK_PAYLOAD_FORMAT`], or
/// [`TaskPayloadError::Malformed`] if it is not valid postcard.
pub fn decode_task_request(bytes: &[u8]) -> Result<TaskRequestPayload, TaskPayloadError> {
    let (found, rest) = postcard::take_from_bytes::<u16>(bytes)?;
    if found != TASK_PAYLOAD_FORMAT {
        return Err(TaskPayloadError::UnsupportedFormat {
            expected: TASK_PAYLOAD_FORMAT,
            found,
        });
    }
    Ok(postcard::from_bytes(rest)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let payload = TaskRequestPayload {
            sample_path: "/samples/abc".into(),
            config: HashMap::from([("mode".into(), "deep".into()), ("x".into(), String::new())]),
        };
        let bytes = encode_task_request(&payload).unwrap();
        assert_eq!(decode_task_request(&bytes).unwrap(), payload);
    }

    #[test]
    fn wrong_format_rejected() {
        let bytes =
            postcard::to_allocvec(&(TASK_PAYLOAD_FORMAT + 1, TaskRequestPayload::default()))
                .unwrap();
        let err = decode_task_request(&bytes).unwrap_err();
        assert!(matches!(
            err,
            TaskPayloadError::UnsupportedFormat { expected, found }
                if expected == TASK_PAYLOAD_FORMAT && found == TASK_PAYLOAD_FORMAT + 1
        ));
        assert!(err.to_string().contains("format 2 (expected 1)"));
    }

    #[test]
    fn truncated_payload_rejected() {
        assert!(matches!(
            decode_task_request(&[]),
            Err(TaskPayloadError::Malformed(_))
        ));
    }
}
