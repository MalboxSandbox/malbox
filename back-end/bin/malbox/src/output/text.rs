//! Turning daemon data into text that is safe and short enough to print.

use crate::error::Result;
use crate::output::format::Brand;
use chrono::{DateTime, Local, NaiveDateTime, Utc};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::borrow::Cow;

/// Reads the fields of `T` from `value` with every string made safe to print.
///
/// File names, tags and report texts come from samples: escape sequences in
/// them must not drive the terminal, and bidirectional overrides must not
/// disguise an extension.
pub(crate) fn view<T: DeserializeOwned>(value: &Value) -> Result<T> {
    Ok(serde_json::from_value(clean_value(value))?)
}

fn clean_value(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(clean(s).into_owned()),
        Value::Array(items) => items.iter().map(clean_value).collect(),
        Value::Object(fields) => fields
            .iter()
            .map(|(key, value)| (clean(key).into_owned(), clean_value(value)))
            .collect(),
        other => other.clone(),
    }
}

/// `s` with control and text-direction characters replaced by `?`; line
/// breaks and tabs are kept.
pub(crate) fn clean(s: &str) -> Cow<'_, str> {
    let unsafe_char = |c: char| {
        (c.is_control() && !matches!(c, '\n' | '\t'))
            || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    if s.contains(unsafe_char) {
        Cow::Owned(s.replace(unsafe_char, "?"))
    } else {
        Cow::Borrowed(s)
    }
}

/// A plain file name for something a sample named: its last path component
/// with unusual characters replaced, or `fallback` when nothing is left.
pub(crate) fn file_name(name: &str, fallback: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let safe = last.replace(
        |c: char| !(c.is_alphanumeric() || matches!(c, '.' | '-' | '_')),
        "_",
    );
    let safe = safe.trim_start_matches(['.', '-']);
    if safe.is_empty() {
        fallback.to_owned()
    } else {
        safe.to_owned()
    }
}

fn parse_timestamp(timestamp: &str) -> Option<DateTime<Utc>> {
    if let Ok(at) = DateTime::parse_from_rfc3339(timestamp) {
        return Some(at.to_utc());
    }
    // Machines and snapshots carry UTC times without an offset.
    ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"]
        .iter()
        .find_map(|format| NaiveDateTime::parse_from_str(timestamp, format).ok())
        .map(|at| at.and_utc())
}

/// How long ago (or until) `at` is, seen from `now`: `3m ago`, `in 2d`.
fn relative(at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let seconds = now.signed_duration_since(at).num_seconds();
    let size = match seconds.unsigned_abs() {
        0..60 => return "just now".into(),
        s @ 60..3600 => format!("{}m", s / 60),
        s @ 3600..86_400 => format!("{}h", s / 3600),
        s @ 86_400..2_592_000 => format!("{}d", s / 86_400),
        s @ 2_592_000..31_536_000 => format!("{}mo", s / 2_592_000),
        s => format!("{}y", s / 31_536_000),
    };
    if seconds > 0 {
        format!("{size} ago")
    } else {
        format!("in {size}")
    }
}

/// `timestamp` as an age for table cells; unparseable input is returned unchanged.
pub(crate) fn age(timestamp: &str) -> String {
    parse_timestamp(timestamp).map_or_else(|| timestamp.to_owned(), |at| relative(at, Utc::now()))
}

/// [`age`], or `-` when absent.
pub(crate) fn age_or_dash(timestamp: Option<&str>) -> String {
    timestamp.map_or_else(|| "-".to_owned(), age)
}

/// `timestamp` as local date and time plus its dimmed age.
///
/// Unparseable input is returned unchanged.
pub(crate) fn time(timestamp: &str) -> String {
    let Some(at) = parse_timestamp(timestamp) else {
        return timestamp.to_owned();
    };
    let local = at.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S");
    let age = Brand::dim().apply_to(format!("({})", relative(at, Utc::now())));
    format!("{local} {age}")
}

/// Time between two timestamps, such as `3m 12s`.
pub(crate) fn elapsed(start: &str, end: Option<&str>) -> Option<String> {
    let start = parse_timestamp(start)?;
    let end = match end {
        Some(end) => parse_timestamp(end)?,
        None => Utc::now(),
    };
    let seconds = u64::try_from(end.signed_duration_since(start).num_seconds()).ok()?;
    Some(duration(seconds))
}

/// `seconds` in its two largest units.
pub(crate) fn duration(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds}s"),
        60..3600 => format!("{}m {}s", seconds / 60, seconds % 60),
        _ => format!("{}h {}m", seconds / 3600, seconds / 60 % 60),
    }
}

/// `n noun`, with an `s` unless `n` is 1.
pub(crate) fn plural(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

/// `items` joined by commas, or `-` when there are none.
pub(crate) fn join<S: AsRef<str>>(items: &[S]) -> String {
    if items.is_empty() {
        return "-".into();
    }
    items
        .iter()
        .map(AsRef::as_ref)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The first and last characters of a digest.
pub(crate) fn short_hash(hash: &str) -> String {
    match (hash.get(..8), hash.get(hash.len().saturating_sub(4)..)) {
        (Some(head), Some(tail)) if hash.len() > 16 => format!("{head}\u{2026}{tail}"),
        _ => hash.to_owned(),
    }
}

/// Formats a byte count with binary units; negative sizes render as `-`.
#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "approximate value only used for one-decimal display"
)]
pub(crate) fn bytes(size: i64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    if size < 0 {
        return "-".to_string();
    }
    let mut value = size as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{size} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;

    #[test]
    fn names_cannot_drive_the_terminal_or_hide_their_extension() {
        assert_eq!(clean("a\u{1b}[31mb.exe"), "a?[31mb.exe");
        assert_eq!(clean("inv\u{202e}fdp.exe"), "inv?fdp.exe");
        assert!(matches!(clean("plain.txt"), Cow::Borrowed(_)));
        let cleaned: Vec<String> = view(&serde_json::json!(["x\u{7}"])).unwrap();
        assert_eq!(cleaned, ["x?"]);
    }

    #[test]
    fn file_names_stay_in_their_directory() {
        for (name, want) in [
            ("speakeasy/image/a.unpacked.exe", "a.unpacked.exe"),
            ("C:\\Windows\\x y.dll", "x_y.dll"),
            ("../../.bashrc", "bashrc"),
            ("..", "artifact-1"),
            ("dir/", "artifact-1"),
            ("-rf", "rf"),
        ] {
            assert_eq!(file_name(name, "artifact-1"), want, "{name}");
        }
    }

    #[test]
    fn ages_count_both_ways() {
        let now = Utc::now();
        for (seconds, want) in [
            (0, "just now"),
            (-59, "just now"),
            (60, "1m ago"),
            (7200, "2h ago"),
            (-172_800, "in 2d"),
        ] {
            assert_eq!(relative(now - TimeDelta::seconds(seconds), now), want);
        }
    }

    #[test]
    fn timestamps_with_and_without_offset_are_utc() {
        assert_eq!(
            elapsed("2026-12-14T09:00:00Z", Some("2026-12-14T09:03:12.5")).as_deref(),
            Some("3m 12s")
        );
        assert_eq!(age("not a time"), "not a time");
    }
}
