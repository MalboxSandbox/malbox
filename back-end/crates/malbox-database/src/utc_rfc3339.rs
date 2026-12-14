//! Serde adapter for `timestamp without time zone` columns holding UTC
//! values: serializes a [`PrimitiveDateTime`] as an RFC 3339 string in UTC
//! (`2026-12-14T14:03:07Z`) and parses any RFC 3339 string back, converting
//! its offset to UTC.
//!
//! Use with `#[serde(with = "crate::utc_rfc3339")]`, or
//! `crate::utc_rfc3339::option` for `Option<PrimitiveDateTime>`.

use serde::{Deserializer, Serializer};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, PrimitiveDateTime, UtcOffset};

/// Serializes `t`, taken as UTC, as an RFC 3339 string.
///
/// # Errors
///
/// Fails when the serializer does or the year is outside 0..=9999.
pub fn serialize<S: Serializer>(t: &PrimitiveDateTime, s: S) -> Result<S::Ok, S::Error> {
    time::serde::rfc3339::serialize(&t.assume_utc(), s)
}

/// Parses an RFC 3339 string into the UTC wall-clock time it denotes.
///
/// # Errors
///
/// Fails when the input is not an RFC 3339 string.
pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PrimitiveDateTime, D::Error> {
    time::serde::rfc3339::deserialize(d).map(to_utc)
}

/// Formats `t`, taken as UTC, as an RFC 3339 string ending in `Z`.
///
/// # Panics
///
/// Panics when the year is outside 0..=9999, which Postgres timestamps
/// stored by malbox never are.
#[must_use]
pub fn format(t: PrimitiveDateTime) -> String {
    t.assume_utc()
        .format(&Rfc3339)
        .expect("Postgres timestamps have four-digit years, which RFC 3339 can represent")
}

fn to_utc(t: OffsetDateTime) -> PrimitiveDateTime {
    let t = t.to_offset(UtcOffset::UTC);
    PrimitiveDateTime::new(t.date(), t.time())
}

/// The same adapter for `Option<PrimitiveDateTime>`, with `None` as `null`.
pub mod option {
    use super::{Deserializer, PrimitiveDateTime, Serializer, to_utc};

    /// Serializes `t`, taken as UTC, as an RFC 3339 string or `null`.
    ///
    /// # Errors
    ///
    /// Fails when the serializer does or the year is outside 0..=9999.
    pub fn serialize<S: Serializer>(
        t: &Option<PrimitiveDateTime>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        time::serde::rfc3339::option::serialize(&t.map(PrimitiveDateTime::assume_utc), s)
    }

    /// Parses an RFC 3339 string or `null`.
    ///
    /// # Errors
    ///
    /// Fails when the input is neither `null` nor an RFC 3339 string.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<PrimitiveDateTime>, D::Error> {
        time::serde::rfc3339::option::deserialize(d).map(|t| t.map(to_utc))
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};
    use time::macros::datetime;

    use super::*;

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Row {
        #[serde(with = "crate::utc_rfc3339")]
        at: PrimitiveDateTime,
        #[serde(with = "crate::utc_rfc3339::option")]
        maybe: Option<PrimitiveDateTime>,
    }

    #[test]
    fn round_trips_as_utc_rfc3339() {
        let row = Row {
            at: datetime!(2026-12-14 9:03:07.123456),
            maybe: None,
        };
        let json = serde_json::to_string(&row).unwrap();
        assert_eq!(json, r#"{"at":"2026-12-14T09:03:07.123456Z","maybe":null}"#);
        assert_eq!(serde_json::from_str::<Row>(&json).unwrap(), row);
    }

    #[test]
    fn parses_other_offsets_into_utc() {
        let row: Row = serde_json::from_str(
            r#"{"at":"2026-12-14T10:00:00+01:00","maybe":"2026-12-14T09:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(row.at, datetime!(2026-12-14 9:00));
        assert_eq!(row.maybe, Some(datetime!(2026-12-14 9:00)));
        assert_eq!(format(row.at), "2026-12-14T09:00:00Z");
    }
}
