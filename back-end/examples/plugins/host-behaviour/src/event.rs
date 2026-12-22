//! The normalised event format `malbox.behaviour/1`, shared by every
//! collector normaliser and every rule engine.

use chrono::{DateTime, SecondsFormat};
use malbox::prelude::CalloutLevel;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The collector an event came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Rustinel,
    Capemon,
}

/// What an event describes. Serialised in snake case; sequence rules name
/// kinds the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    ProcessCreation,
    ProcessExit,
    ProcessAccess,
    CreateRemoteThread,
    FileEvent,
    RegistryEvent,
    NetworkConnection,
    DnsQuery,
    ImageLoad,
    DriverLoad,
    PsScript,
    PsModule,
    PsClassicStart,
    WmiEvent,
    ServiceCreation,
    TaskCreation,
    Security,
    Defender,
    Application,
    ApiCall,
    Other,
}

/// A Sigma log source an event satisfies (its product is the event's).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Route {
    pub category: Option<&'static str>,
    pub service: Option<&'static str>,
}

impl Route {
    pub const fn new(category: Option<&'static str>, service: Option<&'static str>) -> Self {
        Self { category, service }
    }

    pub const fn category(category: &'static str) -> Self {
        Self::new(Some(category), None)
    }

    pub const fn both(category: &'static str, service: &'static str) -> Self {
        Self::new(Some(category), Some(service))
    }

    pub const fn service(service: &'static str) -> Self {
        Self::new(None, Some(service))
    }
}

/// One normalised event.
#[derive(Debug, Clone)]
pub struct Event {
    /// Position in the bundle, after ordering.
    pub seq: u64,
    /// Unix milliseconds.
    pub ts_ms: i64,
    pub source: Source,
    pub kind: Kind,
    /// `windows`, `linux` or `macos`.
    pub product: &'static str,
    pub routes: Vec<Route>,
    pub pid: Option<u32>,
    pub tid: Option<u32>,
    /// Sysmon-style field names.
    pub fields: Value,
}

/// The serialised form of an [`Event`], one per line of
/// `behaviour/events.ndjson.gz`.
#[derive(Serialize)]
struct Line<'a> {
    seq: u64,
    ts: String,
    source: Source,
    kind: Kind,
    product: &'static str,
    routes: &'a [Route],
    pid: Option<u32>,
    tid: Option<u32>,
    fields: &'a Value,
}

impl Event {
    /// Stream one JSON line (without the newline) to the events artifact.
    pub fn write_line(&self, writer: impl std::io::Write) -> serde_json::Result<()> {
        serde_json::to_writer(
            writer,
            &Line {
                seq: self.seq,
                ts: rfc3339_ms(self.ts_ms),
                source: self.source,
                kind: self.kind,
                product: self.product,
                routes: &self.routes,
                pid: self.pid,
                tid: self.tid,
                fields: &self.fields,
            },
        )
    }

    /// A top-level field as text: strings as is, numbers and booleans
    /// formatted.
    pub fn text(&self, name: &str) -> Option<String> {
        self.fields.get(name).and_then(value_text)
    }

    /// A top-level field as a process id: a number or a numeric string.
    pub fn pid_field(&self, name: &str) -> Option<u32> {
        self.fields.get(name).and_then(value_u32)
    }

    /// The field at a dotted path (`Arguments.ProcessHandle`).
    pub fn path(&self, path: &[String]) -> Option<&Value> {
        let (first, rest) = path.split_first()?;
        let mut value = self.fields.get(first)?;
        for key in rest {
            value = value.as_object()?.get(key)?;
        }
        Some(value)
    }

    pub fn has_route(&self, category: &str) -> bool {
        self.routes.iter().any(|r| r.category == Some(category))
    }
}

/// A remark about the bundle, shown as a report callout.
#[derive(Debug, Clone)]
pub struct Note {
    pub level: CalloutLevel,
    pub text: String,
}

impl Note {
    pub fn new(level: CalloutLevel, text: impl Into<String>) -> Self {
        Self {
            level,
            text: text.into(),
        }
    }
}

/// A process the collector was told about (`malbox.json` `roots`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Root {
    pub pid: u32,
    pub image: Option<String>,
}

/// `malbox.json` of a collector bundle; every field is optional so a
/// partial file still loads.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Meta {
    pub collector: Option<String>,
    pub rustinel_version: Option<String>,
    pub cape_commit: Option<String>,
    pub started_at: Option<Value>,
    pub stop_outcome: Option<String>,
    pub roots: Vec<Root>,
    pub sample_name: Option<String>,
    pub plugin_pids: Vec<u32>,
    pub late_attach: bool,
    pub status: Option<String>,
    pub description: Option<String>,
}

impl Meta {
    /// `started_at` as Unix milliseconds: an RFC 3339 string or a number of
    /// milliseconds.
    pub fn started_ms(&self) -> Option<i64> {
        match self.started_at.as_ref()? {
            Value::String(s) => parse_rfc3339_ms(s),
            Value::Number(n) => n.as_i64(),
            _ => None,
        }
    }
}

/// Counters a normaliser reports alongside the events.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Stats {
    pub lines: u64,
    pub oversized_lines: u64,
    pub unparsed_lines: u64,
    pub lost: Option<u64>,
    pub source_lost: Option<u64>,
    pub capture_status: Option<String>,
    pub streams: u64,
    pub truncated_streams: u64,
    pub unknown_index: u64,
    pub uploaded_files: u64,
    pub truncated_values: u64,
    pub events_truncated: bool,
    pub event_bytes: usize,
}

const MAX_EVENTS: usize = 100_000;
const MAX_EVENT_BYTES: usize = 128 << 20;

// Charge owned heap storage as well as payload bytes. In particular a tiny
// JSON object may allocate a whole B-tree node and BSON stream definitions
// (including image and argument names) are copied into many events.
fn field_bytes(value: &Value) -> usize {
    match value {
        Value::String(s) => s.capacity(),
        Value::Array(values) => {
            values.capacity() * size_of::<Value>() + values.iter().map(field_bytes).sum::<usize>()
        }
        Value::Object(map) => {
            768 + map
                .iter()
                .map(|(key, v)| 128 + key.capacity() + field_bytes(v))
                .sum::<usize>()
        }
        _ => 0,
    }
}

impl Stats {
    /// Stop at a prefix so that a large event cannot cause unrelated steps
    /// on opposite sides of a gap to appear consecutive.
    pub fn admit(&mut self, index: usize, event: &Event) -> bool {
        let bytes = size_of::<Event>()
            + event.routes.capacity() * size_of::<Route>()
            + field_bytes(&event.fields);
        if index >= MAX_EVENTS || bytes > MAX_EVENT_BYTES - self.event_bytes {
            self.events_truncated = true;
            return false;
        }
        self.event_bytes += bytes;
        true
    }
}

/// A normalised collector bundle.
#[derive(Debug, Clone)]
pub struct Bundle {
    pub source: Source,
    pub meta: Meta,
    pub events: Vec<Event>,
    pub notes: Vec<Note>,
    pub stats: Stats,
}

impl Bundle {
    pub fn collector_version(&self) -> &str {
        match self.source {
            Source::Rustinel => self.meta.rustinel_version.as_deref(),
            Source::Capemon => self.meta.cape_commit.as_deref(),
        }
        .unwrap_or("unknown")
    }
}

pub fn rfc3339_ms(ts_ms: i64) -> String {
    DateTime::from_timestamp_millis(ts_ms)
        .map(|t| t.to_rfc3339_opts(SecondsFormat::Millis, true))
        .unwrap_or_default()
}

pub fn parse_rfc3339_ms(s: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|t| t.timestamp_millis())
}

/// A scalar JSON value as text.
pub fn value_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// A number or numeric string as a `u32`.
pub fn value_u32(value: &Value) -> Option<u32> {
    match value {
        Value::Number(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// An integer written as `0x…` hex or decimal.
pub fn parse_int(text: &str) -> Option<u64> {
    let text = text.trim();
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text
            .parse::<u64>()
            .ok()
            .or_else(|| text.parse::<i64>().ok().map(i64::cast_unsigned)),
    }
}

/// Registry roots normalised to their short names; the rest of the path
/// keeps its case.
const REGISTRY_ROOTS: [(&str, &str); 6] = [
    ("\\REGISTRY\\MACHINE\\", "HKLM\\"),
    ("\\REGISTRY\\USER\\", "HKU\\"),
    ("HKEY_LOCAL_MACHINE\\", "HKLM\\"),
    ("HKEY_CURRENT_USER\\", "HKCU\\"),
    ("HKEY_USERS\\", "HKU\\"),
    ("HKEY_CLASSES_ROOT\\", "HKCR\\"),
];

pub fn normalize_registry(path: &str) -> String {
    for (long, short) in REGISTRY_ROOTS {
        if let Some(head) = path.get(..long.len())
            && head.eq_ignore_ascii_case(long)
        {
            return format!("{short}{}", &path[long.len()..]);
        }
    }
    path.to_string()
}

/// The file name of a Windows or POSIX path.
pub fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_roots_are_shortened() {
        assert_eq!(
            normalize_registry("\\REGISTRY\\MACHINE\\SOFTWARE\\x"),
            "HKLM\\SOFTWARE\\x"
        );
        assert_eq!(
            normalize_registry("HKEY_CURRENT_USER\\Software\\Run"),
            "HKCU\\Software\\Run"
        );
        assert_eq!(normalize_registry("HKLM\\x"), "HKLM\\x");
    }

    #[test]
    fn integers_parse_in_hex_and_decimal() {
        assert_eq!(parse_int("0x4"), Some(4));
        assert_eq!(parse_int("12"), Some(12));
        assert_eq!(parse_int("-1"), Some(u64::MAX));
        assert_eq!(parse_int("x"), None);
    }

    #[test]
    fn normalisation_bounds_both_count_and_resident_fields() {
        let e = crate::scope::tests::event(1, Kind::Other, 1, serde_json::json!({"a": ["x"]}));
        let mut stats = Stats::default();
        assert!(!stats.admit(MAX_EVENTS, &e));
        assert!(stats.events_truncated);
        let mut stats = Stats {
            event_bytes: MAX_EVENT_BYTES - size_of::<Event>(),
            ..Stats::default()
        };
        assert!(!stats.admit(0, &e));
        assert!(stats.events_truncated);
    }

    #[test]
    fn lines_carry_rfc3339_millisecond_times() {
        let event = Event {
            seq: 3,
            ts_ms: 1_766_340_000_123,
            source: Source::Rustinel,
            kind: Kind::RegistryEvent,
            product: "windows",
            routes: vec![Route::category("registry_set")],
            pid: Some(4),
            tid: None,
            fields: serde_json::json!({}),
        };
        let mut bytes = Vec::new();
        event.write_line(&mut bytes).unwrap();
        let line: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(line["ts"], "2025-12-21T18:00:00.123Z");
        assert_eq!(line["kind"], "registry_event");
        assert_eq!(line["routes"][0]["category"], "registry_set");
        assert!(line["routes"][0]["service"].is_null());
    }
}
