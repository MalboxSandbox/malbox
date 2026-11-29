//! Opaque pagination cursor.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::error::SearchError;

/// Position after the last hit of a page: its creation time and id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    /// Creation time of the last hit, in microseconds since the Unix epoch.
    #[serde(rename = "t")]
    pub created_us: i64,
    /// Id of the last hit.
    pub id: i64,
}

impl Cursor {
    /// Encode as base64url (no padding) JSON.
    pub fn encode(&self) -> String {
        // Same JSON as the serde derive produces, without a fallible serializer.
        let json = format!(r#"{{"t":{},"id":{}}}"#, self.created_us, self.id);
        URL_SAFE_NO_PAD.encode(json)
    }

    /// The creation time in nanoseconds since the Unix epoch, the sort value
    /// of a `date_nanos` field: only 1970 up to 2262 is representable.
    ///
    /// # Errors
    ///
    /// [`SearchError::InvalidParam`] on `cursor` when the time is out of that range.
    pub fn created_ns(&self) -> Result<i64, SearchError> {
        self.created_us
            .checked_mul(1000)
            .filter(|ns| *ns >= 0)
            .ok_or_else(|| SearchError::InvalidParam {
                param: "cursor",
                message: "cursor time out of range".into(),
            })
    }

    /// Decode a cursor produced by [`Cursor::encode`].
    ///
    /// # Errors
    ///
    /// [`SearchError::InvalidParam`] on `cursor` when the string is not a
    /// cursor or its time is out of range (see [`Cursor::created_ns`]).
    pub fn decode(s: &str) -> Result<Self, SearchError> {
        let invalid = || SearchError::InvalidParam {
            param: "cursor",
            message: "invalid cursor".into(),
        };
        let bytes = URL_SAFE_NO_PAD.decode(s).map_err(|_| invalid())?;
        let cursor: Self = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        cursor.created_ns()?;
        Ok(cursor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_rejects_garbage() {
        let c = Cursor {
            created_us: 1_764_000_000_123_456,
            id: 42,
        };
        assert_eq!(Cursor::decode(&c.encode()).expect("decode"), c);
        assert!(matches!(
            Cursor::decode("not a cursor"),
            Err(SearchError::InvalidParam {
                param: "cursor",
                ..
            })
        ));
    }

    #[test]
    fn rejects_times_outside_date_nanos() {
        for created_us in [-1, i64::MAX / 1000 + 1, i64::MAX, i64::MIN] {
            let c = Cursor { created_us, id: 1 };
            assert!(
                matches!(
                    Cursor::decode(&c.encode()),
                    Err(SearchError::InvalidParam {
                        param: "cursor",
                        ..
                    })
                ),
                "{created_us} should be rejected"
            );
        }
        let max = Cursor {
            created_us: i64::MAX / 1000,
            id: 1,
        };
        assert_eq!(Cursor::decode(&max.encode()).expect("decode"), max);
    }
}
