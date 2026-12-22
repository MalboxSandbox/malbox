//! capemon BSON API-call logs (`logs/<pid>.bson`) into
//! `malbox.behaviour/1` events: one `api_call` event per call, plus Sigma
//! events derived from the calls listed in `research/behaviour-detection.md`
//! ("capemon argument mapping").

use crate::bundle::Files;
use crate::event::{
    Bundle, Event, Kind, Meta, Note, Route, Source, Stats, normalize_registry, value_text,
    value_u32,
};
use bson::RawDocument;
use bson::raw::RawBsonRef;
use malbox::prelude::CalloutLevel;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};

/// Largest BSON record read; a larger length ends the stream.
const MAX_FRAME_BYTES: usize = 20 << 20;
/// Limit expansion of compact BSON collections before event admission.
const MAX_DEPTH: usize = 16;
const MAX_VALUES_PER_CALL: usize = 16_384;
const MAX_DEFINITION_BYTES: usize = 4 << 20;
/// Smallest valid BSON document: a length and the terminating zero.
const MIN_FRAME_BYTES: usize = 5;
/// Milliseconds between 1601-01-01 (FILETIME) and 1970-01-01.
const FILETIME_UNIX_OFFSET_MS: i64 = 11_644_473_600_000;

/// One API as the stream's `info` record announced it.
struct ApiDef {
    name: String,
    category: String,
    /// Argument names in record order, with whether the value is a handle or
    /// pointer (logged as an integer, shown as hex).
    args: Vec<(String, bool)>,
}

/// What one process's stream has told so far.
struct Stream {
    pid: u32,
    image: Option<String>,
    first_seen_ms: Option<i64>,
    apis: HashMap<i64, ApiDef>,
    definition_bytes: usize,
}

/// An event and whether it is the `__process__` announcement, which a
/// parent's `CreateProcessInternalW` event replaces.
struct Pending {
    event: Event,
    announced_pid: Option<u32>,
}

pub fn normalize(files: &Files) -> Result<Bundle, String> {
    let meta: Meta = match files.get("malbox.json") {
        Some(data) => serde_json::from_slice(data).map_err(|e| format!("malbox.json: {e}"))?,
        None => return Err("malbox.json missing from the bundle".into()),
    };
    let mut stats = Stats {
        uploaded_files: files.get("files.json").map_or(0, |data| {
            data.split(|b| *b == b'\n')
                .filter(|line| !line.iter().all(u8::is_ascii_whitespace))
                .count() as u64
        }),
        ..Stats::default()
    };
    let start_ms = meta.started_ms().unwrap_or(0);
    let mut pending = Vec::new();
    let mut created = HashSet::new();
    for (path, data) in files {
        let Some(pid) = path
            .strip_prefix("logs/")
            .and_then(|name| name.strip_suffix(".bson"))
            .and_then(|stem| stem.parse::<u32>().ok())
        else {
            continue;
        };
        stats.streams += 1;
        let image = meta
            .roots
            .iter()
            .find(|root| root.pid == pid)
            .and_then(|root| root.image.clone());
        let mut stream = Stream {
            pid,
            image,
            first_seen_ms: None,
            apis: HashMap::new(),
            definition_bytes: 0,
        };
        let complete = read_stream(data, |doc| {
            let from = pending.len();
            handle(doc, &mut stream, start_ms, &mut stats, &mut pending);
            for index in from..pending.len() {
                let item = &pending[index];
                if !stats.admit(index, &item.event) {
                    pending.truncate(index);
                    return false;
                }
                if item.event.kind == Kind::ProcessCreation && item.announced_pid.is_none() {
                    created.extend(item.event.pid);
                }
            }
            !stats.events_truncated
        });
        if stats.events_truncated {
            break;
        }
        if !complete {
            stats.truncated_streams += 1;
        }
    }

    pending.retain(|p| p.announced_pid.is_none_or(|pid| !created.contains(&pid)));
    let mut events: Vec<Event> = pending.into_iter().map(|p| p.event).collect();
    events.sort_by_key(|e| e.ts_ms);
    for (seq, event) in events.iter_mut().enumerate() {
        event.seq = seq as u64;
    }

    let notes = notes(&meta, &stats);
    Ok(Bundle {
        source: Source::Capemon,
        meta,
        events,
        notes,
        stats,
    })
}

fn notes(meta: &Meta, stats: &Stats) -> Vec<Note> {
    let mut notes = Vec::new();
    if meta.late_attach {
        notes.push(Note::new(
            CalloutLevel::Warn,
            "capemon attached after the sample started running: its first actions may be missing",
        ));
    }
    let status = meta.status.as_deref().unwrap_or("unknown");
    if status != "complete" {
        let description = meta.description.as_deref().unwrap_or("no description");
        notes.push(Note::new(
            CalloutLevel::Warn,
            format!("CAPE analyzer status {status}: {description}"),
        ));
    }
    if stats.truncated_streams > 0 {
        notes.push(Note::new(
            CalloutLevel::Warn,
            format!(
                "{} capemon log streams end in a truncated or invalid record",
                stats.truncated_streams
            ),
        ));
    }
    if stats.unknown_index > 0 {
        notes.push(Note::new(
            CalloutLevel::Note,
            format!(
                "{} API calls skipped: their API was never announced",
                stats.unknown_index
            ),
        ));
    }
    notes
}

/// Call `each` with every record of a BSON stream; `false` when the stream
/// ends in a truncated or invalid record.
fn read_stream(data: &[u8], mut each: impl FnMut(&RawDocument) -> bool) -> bool {
    let mut rest = data;
    while !rest.is_empty() {
        let Some(len) = rest
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .map(|b| u32::from_le_bytes(b) as usize)
        else {
            return false;
        };
        if !(MIN_FRAME_BYTES..=MAX_FRAME_BYTES).contains(&len) || len > rest.len() {
            return false;
        }
        let (frame, tail) = rest.split_at(len);
        let Ok(doc) = RawDocument::from_bytes(frame) else {
            return false;
        };
        if !each(doc) {
            break;
        }
        rest = tail;
    }
    true
}

fn get<'a>(doc: &'a RawDocument, key: &str) -> Option<RawBsonRef<'a>> {
    doc.get(key).ok().flatten()
}

fn int(value: RawBsonRef<'_>) -> Option<i64> {
    match value {
        RawBsonRef::Int32(v) => Some(i64::from(v)),
        RawBsonRef::Int64(v) => Some(v),
        RawBsonRef::Boolean(v) => Some(i64::from(v)),
        _ => None,
    }
}

fn hex(v: i64) -> String {
    format!("0x{:x}", v.cast_unsigned())
}

/// One shared traversal budget for positional and auxiliary arguments.
struct Conversion {
    left: usize,
    truncated: u64,
}

impl Conversion {
    fn full(&mut self) -> bool {
        if self.left == 0 {
            self.truncated += 1;
            return true;
        }
        false
    }

    /// The caller checks the node budget before allocating each key or slot.
    fn convert(&mut self, value: RawBsonRef<'_>, handle: bool, depth: usize) -> Value {
        self.left -= 1;
        match value {
            RawBsonRef::Array(_) | RawBsonRef::Document(_) if depth >= MAX_DEPTH => {
                self.truncated += 1;
                Value::Null
            }
            RawBsonRef::Int32(_) | RawBsonRef::Int64(_) if handle => {
                Value::String(hex(int(value).unwrap_or_default()))
            }
            RawBsonRef::Int32(v) => json!(v),
            RawBsonRef::Int64(v) => json!(v),
            RawBsonRef::Double(v) => json!(v),
            RawBsonRef::Boolean(v) => json!(v),
            RawBsonRef::String(s) => Value::String(s.to_string()),
            RawBsonRef::Binary(b) => match std::str::from_utf8(b.bytes) {
                Ok(s) => Value::String(s.to_string()),
                Err(_) => Value::String(format!("<bytes:{}>", b.bytes.len())),
            },
            RawBsonRef::Array(items) => {
                let mut array = Vec::new();
                for item in items {
                    if self.full() {
                        break;
                    }
                    array.push(item.map_or(Value::Null, |v| self.convert(v, false, depth + 1)));
                }
                Value::Array(array)
            }
            RawBsonRef::Document(doc) => {
                let mut fields = Map::new();
                self.object(doc, &mut fields, depth + 1);
                Value::Object(fields)
            }
            _ => Value::Null,
        }
    }

    fn object(&mut self, doc: &RawDocument, fields: &mut Map<String, Value>, depth: usize) {
        for (key, value) in doc.iter().filter_map(Result::ok) {
            if self.full() {
                break;
            }
            fields.insert(key.as_str().to_owned(), self.convert(value, false, depth));
        }
    }
}

/// An `info` record: the API's name, category and argument names.
fn announce(doc: &RawDocument, stream: &mut Stream) {
    let Some(index) = get(doc, "I").and_then(int) else {
        return;
    };
    let text = |key| match get(doc, key) {
        Some(RawBsonRef::String(s)) => s.to_string(),
        _ => String::new(),
    };
    let mut args = Vec::new();
    if let Some(RawBsonRef::Array(names)) = get(doc, "args") {
        for item in names.into_iter().filter_map(Result::ok) {
            match item {
                RawBsonRef::String(name) => args.push((name.to_string(), false)),
                RawBsonRef::Array(pair) => {
                    let mut parts = pair.into_iter().filter_map(Result::ok);
                    let name = match parts.next() {
                        Some(RawBsonRef::String(name)) => name.to_string(),
                        _ => String::new(),
                    };
                    let handle = matches!(parts.next(), Some(RawBsonRef::String("h" | "p")));
                    args.push((name, handle));
                }
                _ => args.push((String::new(), false)),
            }
        }
    }
    stream.apis.insert(
        index,
        ApiDef {
            name: text("name"),
            category: text("category"),
            args,
        },
    );
}

fn handle(
    doc: &RawDocument,
    stream: &mut Stream,
    start_ms: i64,
    stats: &mut Stats,
    out: &mut Vec<Pending>,
) {
    if let Some(kind) = get(doc, "type") {
        if matches!(kind, RawBsonRef::String("info")) {
            stream.definition_bytes += doc.as_bytes().len();
            if stream.definition_bytes > MAX_DEFINITION_BYTES {
                stats.events_truncated = true;
                return;
            }
            announce(doc, stream);
        }
        return;
    }
    let Some(index) = get(doc, "I").and_then(int) else {
        return;
    };
    let Some(api) = stream.apis.get(&index) else {
        stats.unknown_index += 1;
        return;
    };

    let mut args = Map::new();
    let mut conversion = Conversion {
        left: MAX_VALUES_PER_CALL,
        truncated: 0,
    };
    if let Some(RawBsonRef::Array(values)) = get(doc, "args") {
        for (value, (name, is_handle)) in values.into_iter().zip(&api.args) {
            if conversion.full() {
                break;
            }
            if let Ok(value) = value {
                args.insert(name.clone(), conversion.convert(value, *is_handle, 0));
            }
        }
    }
    if let Some(RawBsonRef::Document(aux)) = get(doc, "aux") {
        conversion.object(aux, &mut args, 0);
    }
    stats.truncated_values += conversion.truncated;
    let status = args
        .remove("is_success")
        .is_none_or(|v| v.as_i64().map_or(v.as_bool() != Some(false), |n| n != 0));
    let retval = match args.remove("retval") {
        Some(Value::Number(n)) => hex(n.as_i64().unwrap_or_default()),
        Some(Value::String(s)) => s,
        _ => hex(0),
    };
    let offset = get(doc, "t").and_then(int).unwrap_or(0);
    let tid = get(doc, "T")
        .and_then(int)
        .and_then(|t| u32::try_from(t).ok());
    let repeated = get(doc, "r").and_then(int).unwrap_or(0);

    if api.name == "__process__" {
        process_announced(&args, stream, start_ms, out);
        return;
    }
    if api.name.starts_with("__") {
        return;
    }

    let ts_ms = stream
        .first_seen_ms
        .unwrap_or(start_ms)
        .saturating_add(offset);
    let name = api.name.clone();
    let derived = if status {
        derive(&name, &args, stream)
    } else {
        None
    };

    let mut fields = Map::new();
    fields.insert("Api".into(), Value::String(name));
    fields.insert("Category".into(), Value::String(api.category.clone()));
    fields.insert("Status".into(), Value::Bool(status));
    fields.insert("Return".into(), Value::String(retval));
    fields.insert("Repeated".into(), json!(repeated));
    caller(&mut fields, stream);
    fields.insert("Arguments".into(), Value::Object(args));
    out.push(Pending {
        event: event(ts_ms, Kind::ApiCall, vec![], Some(stream.pid), tid, fields),
        announced_pid: None,
    });

    if let Some((kind, routes, fields)) = derived {
        let pid = if kind == Kind::ProcessCreation {
            fields.get("ProcessId").and_then(value_u32)
        } else {
            Some(stream.pid)
        };
        out.push(Pending {
            event: event(ts_ms, kind, routes, pid, tid, fields),
            announced_pid: None,
        });
    }
}

fn event(
    ts_ms: i64,
    kind: Kind,
    routes: Vec<Route>,
    pid: Option<u32>,
    tid: Option<u32>,
    fields: Map<String, Value>,
) -> Event {
    Event {
        seq: 0,
        ts_ms,
        source: Source::Capemon,
        kind,
        product: "windows",
        routes,
        pid,
        tid,
        fields: Value::Object(fields),
    }
}

/// `Image` and `ProcessId` of the stream's process.
fn caller(fields: &mut Map<String, Value>, stream: &Stream) {
    if let Some(image) = &stream.image {
        fields.insert("Image".into(), Value::String(image.clone()));
    }
    fields.insert("ProcessId".into(), json!(stream.pid));
}

/// `__process__`: the monitored process announces its image, parent and
/// start time.
fn process_announced(
    args: &Map<String, Value>,
    stream: &mut Stream,
    start_ms: i64,
    out: &mut Vec<Pending>,
) {
    // Each half can be logged as either signed or unsigned 32-bit.
    let half = |key| {
        let v = args.get(key).and_then(Value::as_i64)?;
        u32::try_from(v)
            .ok()
            .or_else(|| i32::try_from(v).ok().map(i32::cast_unsigned))
    };
    if let (Some(low), Some(high)) = (half("TimeLow"), half("TimeHigh")) {
        let filetime = (u64::from(high) << 32) | u64::from(low);
        let ms = i64::try_from(filetime / 10_000).unwrap_or(i64::MAX) - FILETIME_UNIX_OFFSET_MS;
        stream.first_seen_ms = Some(ms);
    }
    if let Some(Value::String(path)) = args.get("ModulePath") {
        stream.image = Some(path.clone());
    }
    let parent = args.get("ParentProcessIdentifier").and_then(value_u32);
    let mut fields = Map::new();
    caller(&mut fields, stream);
    if let Some(parent) = parent {
        fields.insert("ParentProcessId".into(), json!(parent));
    }
    out.push(Pending {
        event: event(
            stream.first_seen_ms.unwrap_or(start_ms),
            Kind::ProcessCreation,
            vec![Route::both("process_creation", "sysmon")],
            Some(stream.pid),
            None,
            fields,
        ),
        announced_pid: Some(stream.pid),
    });
}

fn arg(args: &Map<String, Value>, name: &str) -> Option<String> {
    args.get(name)
        .and_then(value_text)
        .filter(|s| !s.is_empty())
}

/// Native object names (`\??\C:\x`) as Win32 paths.
fn win32_path(path: String) -> String {
    match path.strip_prefix("\\??\\") {
        Some(rest) => rest.to_string(),
        None => path,
    }
}

/// The executable a command line starts.
fn first_token(command_line: &str) -> &str {
    let line = command_line.trim_start();
    match line.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next().unwrap_or(quoted),
        None => line.split_whitespace().next().unwrap_or(line),
    }
}

/// The Sigma event a successful call stands for, if any.
fn derive(
    api: &str,
    args: &Map<String, Value>,
    stream: &Stream,
) -> Option<(Kind, Vec<Route>, Map<String, Value>)> {
    let mut fields = Map::new();
    let (kind, routes) = match api {
        "CreateProcessInternalW" => {
            let command_line = arg(args, "CommandLine");
            let image = arg(args, "ApplicationName")
                .or_else(|| command_line.as_deref().map(|c| first_token(c).to_string()))?;
            fields.insert("Image".into(), Value::String(image));
            if let Some(command_line) = command_line {
                fields.insert("CommandLine".into(), Value::String(command_line));
            }
            fields.insert("ProcessId".into(), args.get("ProcessId")?.clone());
            fields.insert("ParentProcessId".into(), json!(stream.pid));
            if let Some(parent) = &stream.image {
                fields.insert("ParentImage".into(), Value::String(parent.clone()));
            }
            return Some((
                Kind::ProcessCreation,
                vec![Route::both("process_creation", "sysmon")],
                fields,
            ));
        }
        "NtCreateFile" => {
            let disposition = args.get("CreateDisposition").and_then(Value::as_i64)?;
            let existed = arg(args, "ExistedBefore").as_deref() == Some("yes");
            // FILE_CREATE, FILE_OPEN_IF (unless it opened an existing file),
            // FILE_OVERWRITE_IF.
            if !(disposition == 2 || disposition == 5 || (disposition == 3 && !existed)) {
                return None;
            }
            fields.insert(
                "TargetFilename".into(),
                Value::String(win32_path(arg(args, "FileName")?)),
            );
            (
                Kind::FileEvent,
                vec![
                    Route::category("file_event"),
                    Route::category("file_create"),
                ],
            )
        }
        "NtSetValueKey" | "RegSetValueExA" | "RegSetValueExW" => {
            fields.insert(
                "TargetObject".into(),
                Value::String(normalize_registry(&arg(args, "FullName")?)),
            );
            if let Some(details) = arg(args, "Buffer") {
                fields.insert("Details".into(), Value::String(details));
            }
            (
                Kind::RegistryEvent,
                vec![
                    Route::category("registry_event"),
                    Route::category("registry_set"),
                ],
            )
        }
        "connect" | "WSAConnect" => {
            fields.insert("DestinationIp".into(), Value::String(arg(args, "ip")?));
            if let Some(port) = args.get("port") {
                fields.insert("DestinationPort".into(), port.clone());
            }
            fields.insert("Initiated".into(), Value::String("true".into()));
            network_connection()
        }
        "InternetConnectA" | "InternetConnectW" => {
            fields.insert(
                "DestinationHostname".into(),
                Value::String(arg(args, "ServerName")?),
            );
            if let Some(port) = args.get("ServerPort") {
                fields.insert("DestinationPort".into(), port.clone());
            }
            fields.insert("Initiated".into(), Value::String("true".into()));
            network_connection()
        }
        "DnsQuery_A" | "DnsQuery_W" | "getaddrinfo" | "GetAddrInfoW" => {
            let name = arg(args, "Name").or_else(|| arg(args, "NodeName"))?;
            fields.insert("QueryName".into(), Value::String(name));
            (Kind::DnsQuery, vec![Route::both("dns_query", "sysmon")])
        }
        "LdrLoadDll" => {
            fields.insert(
                "ImageLoaded".into(),
                Value::String(win32_path(arg(args, "FileName")?)),
            );
            (Kind::ImageLoad, vec![Route::both("image_load", "sysmon")])
        }
        _ => return None,
    };
    caller(&mut fields, stream);
    Some((kind, routes, fields))
}

fn network_connection() -> (Kind, Vec<Route>) {
    (
        Kind::NetworkConnection,
        vec![Route::both("network_connection", "sysmon")],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use bson::{Document, doc};

    fn stream(docs: &[Document]) -> Vec<u8> {
        docs.iter().flat_map(|d| d.to_vec().unwrap()).collect()
    }

    fn files(logs: &[(u32, Vec<u8>)]) -> Files {
        let mut files = Files::new();
        files.insert(
            "malbox.json".into(),
            br#"{"collector":"capemon","status":"complete","started_at":"2026-12-21T10:00:00Z"}"#
                .to_vec(),
        );
        for (pid, data) in logs {
            files.insert(format!("logs/{pid}.bson"), data.clone());
        }
        files
    }

    fn write_memory() -> Vec<Document> {
        vec![
            doc! {
                "I": 1, "name": "NtWriteVirtualMemory", "type": "info", "category": "process",
                "args": [["ProcessHandle", "h"], "is_success", "retval"],
            },
            doc! { "I": 1, "T": 7, "t": 250, "r": 0, "args": [-1, 1, 0] },
        ]
    }

    #[test]
    fn calls_become_api_call_events() {
        let bundle = normalize(&files(&[(42, stream(&write_memory()))])).unwrap();
        assert_eq!(bundle.events.len(), 1);
        let call = &bundle.events[0];
        assert_eq!(call.kind, Kind::ApiCall);
        assert_eq!(call.text("Api").unwrap(), "NtWriteVirtualMemory");
        assert_eq!(
            call.fields["Arguments"]["ProcessHandle"],
            "0xffffffffffffffff"
        );
        assert_eq!(call.fields["Status"], true);
        assert_eq!(call.fields["Return"], "0x0");
        assert_eq!(call.pid, Some(42));
        assert_eq!(call.tid, Some(7));
        assert!(call.routes.is_empty());
        assert_eq!(bundle.stats.truncated_streams, 0);
    }

    #[test]
    fn nested_arrays_documents_and_aux_are_bounded() {
        let mut array = bson::Bson::Int32(1);
        let mut object = bson::Bson::Int32(2);
        for _ in 0..MAX_DEPTH + 2 {
            array = bson::Bson::Array(vec![array]);
            object = bson::Bson::Document(doc! {"child": object});
        }
        let data = stream(&[
            doc! {"type": "info", "I": 1, "name": "test", "args": ["array", "doc"]},
            doc! {"I": 1, "args": [array, object.clone()], "aux": {"extra": object, "flat": 3}},
        ]);
        let bundle = normalize(&files(&[(42, data)])).unwrap();
        assert_eq!(bundle.stats.truncated_values, 3);
        let args = &bundle.events[0].fields["Arguments"];
        assert_eq!(args["flat"], 3);
        assert_eq!(
            args["array"].pointer(&"/0".repeat(MAX_DEPTH)),
            Some(&Value::Null)
        );
        for key in ["doc", "extra"] {
            assert_eq!(
                args[key].pointer(&"/child".repeat(MAX_DEPTH)),
                Some(&Value::Null)
            );
        }
    }

    #[test]
    fn extreme_offsets_do_not_wrap_to_earlier_times() {
        let mut docs = write_memory();
        docs[1].insert("t", i64::MAX);
        let bundle = normalize(&files(&[(42, stream(&docs))])).unwrap();
        assert_eq!(bundle.events[0].ts_ms, i64::MAX);
    }

    #[test]
    fn truncated_last_frame_is_counted() {
        let mut data = stream(&write_memory());
        let extra = doc! { "I": 1, "args": [-1, 1, 0] }.to_vec().unwrap();
        data.extend_from_slice(&extra[..extra.len() - 3]);
        let bundle = normalize(&files(&[(42, data)])).unwrap();
        assert_eq!(bundle.events.len(), 1);
        assert_eq!(bundle.stats.truncated_streams, 1);
        assert!(bundle.notes.iter().any(|n| n.level == CalloutLevel::Warn));
    }

    #[test]
    fn unknown_index_is_counted() {
        let data = stream(&[doc! { "I": 9, "args": [1, 0] }]);
        let bundle = normalize(&files(&[(42, data)])).unwrap();
        assert!(bundle.events.is_empty());
        assert_eq!(bundle.stats.unknown_index, 1);
    }

    #[test]
    fn process_announcement_and_derived_events() {
        // 2026-12-21T10:00:00Z as FILETIME, halves as signed 32-bit values.
        let filetime: u64 = (1_766_311_200_000 + 11_644_473_600_000) * 10_000;
        let low = u32::try_from(filetime & u64::from(u32::MAX))
            .unwrap()
            .cast_signed();
        let high = i32::try_from(filetime >> 32).unwrap();
        let parent = stream(&[
            doc! {
                "I": 0, "name": "__process__", "type": "info", "category": "__notification__",
                "args": ["is_success", "retval", "TimeLow", "TimeHigh", "ProcessIdentifier",
                         "ParentProcessIdentifier", "ModulePath"],
            },
            doc! { "I": 0, "t": 0, "args": [1, 0, low, high, 42, 4, "C:\\s\\sample.exe"] },
            doc! {
                "I": 2, "name": "CreateProcessInternalW", "type": "info", "category": "process",
                "args": ["is_success", "retval", "ApplicationName", "CommandLine", ["CreationFlags", "h"],
                         "ProcessId", "ThreadId", ["ProcessHandle", "p"], ["ThreadHandle", "p"], "StackPivoted"],
            },
            doc! { "I": 2, "t": 100, "args": [1, 1, "", "\"C:\\x\\a.exe\" -run", 4, 43, 9, 0x1c4_i64, 0x1c8_i64, "no"] },
            doc! {
                "I": 3, "name": "NtSetValueKey", "type": "info", "category": "registry",
                "args": ["is_success", "retval", ["KeyHandle", "p"], "ValueName", "Type", "Buffer", "BufferLength", "FullName"],
            },
            doc! { "I": 3, "t": 200, "args": [1, 0, 0x88_i64, "x", 1, "C:\\x\\a.exe", 20,
            "\\REGISTRY\\USER\\S-1-5-21\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x"] },
        ]);
        let child = stream(&[
            doc! {
                "I": 0, "name": "__process__", "type": "info", "category": "__notification__",
                "args": ["is_success", "retval", "TimeLow", "TimeHigh", "ProcessIdentifier",
                         "ParentProcessIdentifier", "ModulePath"],
            },
            doc! { "I": 0, "t": 0, "args": [1, 0, low, high, 43, 42, "C:\\x\\a.exe"] },
        ]);
        let bundle = normalize(&files(&[(42, parent), (43, child)])).unwrap();
        let creations: Vec<_> = bundle
            .events
            .iter()
            .filter(|e| e.kind == Kind::ProcessCreation)
            .collect();
        // The sample's own announcement plus the child from the parent's
        // CreateProcessInternalW; the child's announcement is replaced.
        assert_eq!(creations.len(), 2);
        assert_eq!(creations[0].text("Image").unwrap(), "C:\\s\\sample.exe");
        assert_eq!(creations[0].ts_ms, 1_766_311_200_000);
        let spawned = creations[1];
        assert_eq!(spawned.text("Image").unwrap(), "C:\\x\\a.exe");
        assert_eq!(spawned.pid, Some(43));
        assert_eq!(spawned.text("ParentImage").unwrap(), "C:\\s\\sample.exe");
        assert_eq!(spawned.ts_ms, 1_766_311_200_100);

        let call = bundle
            .events
            .iter()
            .find(|e| e.text("Api").as_deref() == Some("CreateProcessInternalW"))
            .unwrap();
        assert_eq!(call.fields["Arguments"]["CreationFlags"], "0x4");
        assert_eq!(call.fields["Arguments"]["ProcessHandle"], "0x1c4");
        assert_eq!(call.fields["Return"], "0x1");

        let registry = bundle
            .events
            .iter()
            .find(|e| e.kind == Kind::RegistryEvent)
            .unwrap();
        assert_eq!(
            registry.text("TargetObject").unwrap(),
            "HKU\\S-1-5-21\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x"
        );
        assert_eq!(registry.text("Details").unwrap(), "C:\\x\\a.exe");
        assert!(registry.has_route("registry_set"));
        assert!(
            bundle
                .events
                .windows(2)
                .all(|w| w[0].ts_ms <= w[1].ts_ms && w[0].seq < w[1].seq)
        );
    }
}
