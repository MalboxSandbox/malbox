//! The `report` and `detections` results.

use crate::event::{Bundle, Event, Kind, Note, Source, basename, rfc3339_ms};
use crate::scope::{Member, Scope};
use crate::score::{Level, Score};
use crate::sequence::SeqHit;
use crate::sigma::{LoadStats, SigmaHit, SigmaMatches};
use malbox::prelude::*;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

pub const PLUGIN_ID: &str = "host-behaviour";
const DISPLAY_NAME: &str = "Behaviour";
/// Rows of the timeline.
const TIMELINE_LIMIT: usize = 500;
/// Rows of the network, file, registry and out-of-scope tables.
const ROW_LIMIT: usize = 1000;
/// Rows of the API call table.
const API_LIMIT: usize = 100;
const INDICATOR_LIMIT: usize = 1000;
const SEQUENCE_HIT_LIMIT: usize = 10_000;
const TREE_NODE_LIMIT: usize = 1000;
// Each node adds an object and a children array to the JSON nesting.
const TREE_DEPTH_LIMIT: usize = 24;
const TEXT_LIMIT: usize = 512;

fn display(text: &str) -> std::borrow::Cow<'_, str> {
    if text.len() <= TEXT_LIMIT {
        text.into()
    } else {
        format!("{}…", &text[..text.floor_char_boundary(TEXT_LIMIT)]).into()
    }
}

/// Everything the report shows.
#[derive(Debug)]
pub struct Analysis<'a> {
    pub bundle: &'a Bundle,
    pub scope: &'a Scope,
    pub sigma_stats: LoadStats,
    pub sequence_rules: usize,
    pub sigma: &'a SigmaMatches,
    pub sequence: &'a [SeqHit],
    pub score: Score,
    pub list_out_of_scope: bool,
    /// Remarks of the plugin itself (e.g. the events artifact was skipped).
    pub notes: &'a [Note],
}

/// A report for a bundle that could not be read.
pub fn failure(message: &str) -> Report {
    ReportBuilder::new(PLUGIN_ID, env!("CARGO_PKG_VERSION"))
        .display_name(DISPLAY_NAME)
        .summary("The collector bundle could not be evaluated")
        .section("overview", "Overview", |s| {
            s.topic("behavior")
                .callout(CalloutLevel::Error, display(message))
        })
        .build()
}

#[derive(Serialize)]
struct Detections<'a> {
    sigma: &'a [SigmaHit],
    sigma_total: usize,
    sigma_in_scope: usize,
    sequence: &'a [SeqHit],
    sequence_total: usize,
    truncated: bool,
    events: usize,
    events_truncated: bool,
    #[serde(flatten)]
    score: Score,
}

fn json_bytes(value: &impl Serialize) -> Result<Option<Vec<u8>>> {
    crate::encode(crate::MAX_JSON_BYTES, |out| {
        serde_json::to_writer(out, value)?;
        Ok(())
    })
}

pub fn results(a: &Analysis<'_>) -> Result<[PluginResult; 2]> {
    let mut detections = Detections {
        sigma: &a.sigma.hits,
        sigma_total: a.sigma.total,
        sigma_in_scope: a.sigma.in_scope,
        sequence: &a.sequence[..a.sequence.len().min(SEQUENCE_HIT_LIMIT)],
        sequence_total: a.sequence.len(),
        truncated: a.sigma.total > a.sigma.hits.len() || a.sequence.len() > SEQUENCE_HIT_LIMIT,
        events: a.bundle.events.len(),
        events_truncated: a.bundle.stats.events_truncated,
        score: a.score,
    };
    let data = match json_bytes(&detections)? {
        Some(bytes) => bytes,
        None => {
            detections.sigma = &[];
            detections.sequence = &[];
            detections.truncated = true;
            serde_json::to_vec(&detections)?
        }
    };
    let shown = (detections.sigma.len(), detections.sequence.len());
    let report =
        match json_bytes(&build(a, shown))? {
            Some(data) => PluginResult::Json {
                name: REPORT_RESULT_NAME.into(),
                data,
            },
            None => header(a)
                .section("overview", "Overview", |s| {
                    overview(s, a, shown).callout(CalloutLevel::Warn,
                    "Report details omitted because the encoded report exceeded its byte limit.")
                })
                .build()
                .into_plugin_result()?,
        };
    Ok([
        report,
        PluginResult::Json {
            name: "detections".into(),
            data,
        },
    ])
}

fn header(a: &Analysis<'_>) -> ReportBuilder {
    let mut report = ReportBuilder::new(PLUGIN_ID, env!("CARGO_PKG_VERSION"))
        .display_name(DISPLAY_NAME)
        .summary(summary(a));
    if let Some(classification) = a.score.classification {
        report = report.verdict(
            classification,
            Some(a.score.score),
            Some(a.score.confidence),
        );
    }
    report
}

fn build(a: &Analysis<'_>, shown: (usize, usize)) -> Report {
    let mut report = header(a);
    for ttp in ttps(a.sigma, a.sequence) {
        report = report.ttp(ttp);
    }
    let in_scope: Vec<&Event> = a
        .bundle
        .events
        .iter()
        .enumerate()
        .filter(|(i, _)| a.scope.contains(*i))
        .map(|(_, e)| e)
        .collect();
    let (indicators, indicators_truncated) = indicators(&in_scope);
    for indicator in &indicators {
        report = report.indicator(indicator.clone());
    }

    report = report.section("overview", "Overview", |s| {
        let mut s = overview(s, a, shown);
        if indicators_truncated {
            s = s.callout(
                CalloutLevel::Note,
                format!("Only the first {INDICATOR_LIMIT} unique indicators are shown."),
            );
        }
        s
    });
    if !a.scope.members.is_empty() {
        report = report.section("processes", "Processes", |s| {
            let (tree, count) = process_tree(&a.scope.members);
            let mut s = s.topic("processes").tree(tree);
            if count < a.scope.members.len() {
                s = s.callout(
                    CalloutLevel::Note,
                    format!(
                        "Process tree truncated: showing {count} of {} process entries.",
                        a.scope.members.len()
                    ),
                );
            }
            s
        });
    }
    report = report.section("detections", "Detections", |s| {
        let mut s = s.topic("detections");
        let rows = detection_rows(a.sigma, a.sequence);
        let count = a.sigma.rules.len() + a.sequence.len();
        if count > rows.len() {
            s = s.callout(
                CalloutLevel::Note,
                format!("Showing {} of {count} detection rows.", rows.len()),
            );
        }
        if rows.is_empty() {
            s.markdown("No Sigma or sequence rule matched the sample's processes.")
        } else {
            s.table(
                [
                    col("rule", "Rule", "string"),
                    col("level", "Level", "string"),
                    col("source", "Source", "string"),
                    col("pid", "PID", "number"),
                    col("first_seen", "First seen", "datetime"),
                    col("count", "Count", "number"),
                    col("attack", "ATT&CK", "string"),
                ],
                rows,
            )
        }
    });
    let timeline = timeline(&in_scope);
    if !timeline.is_empty() {
        report = report.section("timeline", "Timeline", |s| {
            s.topic("behavior").timeline(timeline)
        });
    }
    let network = network_rows(&in_scope);
    if !network.is_empty() {
        report = report.section("network", "Network", |s| {
            s.topic("network")
                .table(
                    [
                        col("kind", "Kind", "string"),
                        col("destination", "Destination", "mono"),
                        col("port", "Port", "number"),
                        col("pid", "PID", "number"),
                        col("image", "Process", "mono"),
                        col("first_seen", "First seen", "datetime"),
                        col("count", "Count", "number"),
                    ],
                    network,
                )
                .iocs(indicators)
        });
    }
    let files = event_rows(
        &in_scope,
        |e| e.kind == Kind::FileEvent && e.has_route("file_create"),
        &[("path", "TargetFilename")],
    );
    if !files.is_empty() {
        report = report.section("files", "Files created", |s| {
            s.topic("filesystem").table(
                [
                    col("time", "Time", "datetime"),
                    col("pid", "PID", "number"),
                    col("image", "Process", "mono"),
                    col("path", "Path", "mono"),
                ],
                files,
            )
        });
    }
    let registry = event_rows(
        &in_scope,
        |e| e.kind == Kind::RegistryEvent && e.has_route("registry_set"),
        &[("key", "TargetObject"), ("details", "Details")],
    );
    if !registry.is_empty() {
        report = report.section("registry", "Registry values set", |s| {
            s.topic("registry").table(
                [
                    col("time", "Time", "datetime"),
                    col("pid", "PID", "number"),
                    col("image", "Process", "mono"),
                    col("key", "Key", "mono"),
                    col("details", "Data", "mono"),
                ],
                registry,
            )
        });
    }
    if a.bundle.source == Source::Capemon {
        let calls = api_rows(&in_scope);
        if !calls.is_empty() {
            report = report.section("api_calls", "API calls", |s| {
                s.topic("behavior").collapsed().table(
                    [
                        col("api", "API", "mono"),
                        col("count", "Count", "number"),
                        col("pid", "First PID", "number"),
                    ],
                    calls,
                )
            });
        }
    }
    if a.list_out_of_scope {
        let rows: Vec<Value> = a
            .sigma
            .hits
            .iter()
            .filter(|h| !h.in_scope)
            .take(ROW_LIMIT)
            .map(|h| {
                json!({
                    "rule": display(&h.title),
                    "level": h.level.as_str(),
                    "pid": h.pid,
                    "time": rfc3339_ms(h.ts_ms),
                })
            })
            .collect();
        if !rows.is_empty() {
            report = report.section("out_of_scope", "Sigma matches outside the sample", |s| {
                s.topic("detections").collapsed().table(
                    [
                        col("rule", "Rule", "string"),
                        col("level", "Level", "string"),
                        col("pid", "PID", "number"),
                        col("time", "Time", "datetime"),
                    ],
                    rows,
                )
            });
        }
    }
    report.build()
}

fn col(key: &str, label: &str, kind: &str) -> Column {
    Column {
        key: key.into(),
        label: label.into(),
        r#type: kind.into(),
    }
}

fn kv(key: &str, value: impl ToString) -> KvPair {
    KvPair {
        key: key.into(),
        value: value.to_string(),
        mono: false,
    }
}

fn summary(a: &Analysis<'_>) -> String {
    let rules: HashSet<&str> = a
        .sigma
        .rules
        .keys()
        .map(String::as_str)
        .chain(a.sequence.iter().map(|h| h.rule_id.as_str()))
        .collect();
    format!(
        "{} rules matched ({} Sigma matches, {} sequences) over {} events; score {}",
        rules.len(),
        a.sigma.in_scope,
        a.sequence.len(),
        a.bundle.events.len(),
        a.score.score
    )
}

fn overview(s: SectionBuilder, a: &Analysis<'_>, shown: (usize, usize)) -> SectionBuilder {
    let bundle = a.bundle;
    let stats = &bundle.stats;
    let mut pairs = vec![
        kv(
            "Collector",
            match bundle.source {
                Source::Rustinel => "Rustinel (ETW)",
                Source::Capemon => "capemon (CAPE)",
            },
        ),
        kv("Collector version", display(bundle.collector_version())),
        kv("Events", bundle.events.len()),
        kv("Out-of-scope events", a.scope.out_of_scope()),
    ];
    match bundle.source {
        Source::Rustinel => {
            let count = |v: Option<u64>| v.map_or_else(|| "unknown".to_string(), |n| n.to_string());
            pairs.push(kv("Lost events", count(stats.lost)));
            pairs.push(kv("Lost at the source", count(stats.source_lost)));
        }
        Source::Capemon => {
            pairs.push(kv("Monitored processes", stats.streams));
            pairs.push(kv("Truncated streams", stats.truncated_streams));
            pairs.push(kv("Uploaded files", stats.uploaded_files));
        }
    }
    let sigma_stats = a.sigma_stats;
    pairs.push(kv(
        "Sigma rules",
        format!(
            "{} loaded, {} failed, {} correlation skipped",
            sigma_stats.loaded, sigma_stats.failed, sigma_stats.correlation_skipped
        ),
    ));
    pairs.push(kv("Sequence rules", a.sequence_rules));
    pairs.push(kv(
        "Matches",
        format!(
            "{} in-scope Sigma ({} total), {} sequence",
            a.sigma.in_scope,
            a.sigma.total,
            a.sequence.len()
        ),
    ));
    pairs.push(kv("Score", a.score.score));
    let mut s = s.topic("behavior").kv(pairs);
    for note in bundle.notes.iter().chain(a.notes) {
        s = s.callout(note.level, display(&note.text));
    }
    if stats.events_truncated {
        s = s.callout(CalloutLevel::Warn, format!(
            "Normalisation truncated at {} events by the event or memory limit. Only retained events were evaluated.", bundle.events.len()));
    }
    if stats.truncated_values != 0 {
        s = s.callout(
            CalloutLevel::Warn,
            format!(
                "{} BSON values or collections truncated by nesting or size limits.",
                stats.truncated_values
            ),
        );
    }
    if shown != (a.sigma.total, a.sequence.len()) {
        s = s.callout(CalloutLevel::Note, format!(
            "Detection details truncated: kept {} of {} Sigma matches and {} of {} sequences. Scoring includes all in-scope matches.",
            shown.0, a.sigma.total, shown.1, a.sequence.len()));
    }
    if a.scope.fallback {
        s = s.callout(
            CalloutLevel::Note,
            "The sample's processes could not be identified. All events are out of scope. Sigma matches are unscored and sequences were not evaluated.",
        );
    }
    s
}

fn process_tree(members: &[Member]) -> (Vec<TreeNode>, usize) {
    let members = &members[..members.len().min(TREE_NODE_LIMIT)];
    let pids: HashSet<u32> = members.iter().map(|m| m.pid).collect();
    let mut children: HashMap<u32, Vec<&Member>> = HashMap::new();
    let mut roots = Vec::new();
    for member in members {
        match member
            .parent
            .filter(|p| pids.contains(p) && *p != member.pid)
        {
            Some(parent) => children.entry(parent).or_default().push(member),
            None => roots.push(member),
        }
    }
    // Walk iteratively and assemble children bottom-up. Bound nesting for
    // downstream serializers and renderers as well as this traversal.
    let mut stack: Vec<_> = roots.into_iter().map(|m| (m, 1)).collect();
    let mut seen = HashSet::new();
    let mut order = Vec::new();
    while let Some((member, depth)) = stack.pop() {
        if !seen.insert(member.pid) {
            continue;
        }
        order.push((member, depth));
        if depth < TREE_DEPTH_LIMIT
            && let Some(kids) = children.remove(&member.pid)
        {
            stack.extend(kids.into_iter().map(|m| (m, depth + 1)));
        }
    }
    let mut tree = Vec::new();
    let mut built: HashMap<u32, Vec<TreeNode>> = HashMap::new();
    for (member, depth) in order.into_iter().rev() {
        let name = display(member.image.as_deref().map_or("unknown", basename));
        let mut label = format!("{name} (PID {})", member.pid);
        if member.injected {
            label.push_str(" [injected]");
        }
        let node = TreeNode {
            label,
            children: built.remove(&member.pid).unwrap_or_default(),
            meta: member
                .image
                .as_ref()
                .map_or(Value::Null, |path| json!({"path": display(path)})),
        };
        if let Some(parent) = member.parent
            && depth > 1
        {
            built.entry(parent).or_default().push(node);
        } else {
            tree.push(node);
        }
    }
    (tree, seen.len())
}

/// `attack.t1055.012` → `T1055.012`.
fn technique(tag: &str) -> Option<String> {
    let id = tag.strip_prefix("attack.t")?;
    let (main, sub) = id.split_once('.').unwrap_or((id, ""));
    let digits = |s: &str, n| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    (digits(main, 4) && (sub.is_empty() || digits(sub, 3))).then(|| format!("T{id}"))
}

fn ttps(sigma: &SigmaMatches, sequence: &[SeqHit]) -> Vec<Ttp> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let tagged = sequence.iter().map(|h| (&h.title, &h.tags)).chain(
        sigma
            .rules
            .values()
            .map(|r| (&r.first.title, &r.first.tags)),
    );
    for (title, tags) in tagged {
        for id in tags.iter().filter_map(|t| technique(t)) {
            if seen.insert(id.clone()) {
                out.push(Ttp::new(id, display(title)));
                if out.len() == ROW_LIMIT {
                    return out;
                }
            }
        }
    }
    out
}

fn attack(tags: &[String]) -> String {
    tags.iter()
        .filter_map(|t| technique(t))
        .collect::<Vec<_>>()
        .join(", ")
}

fn detection_rows(sigma: &SigmaMatches, sequence: &[SeqHit]) -> Vec<Value> {
    struct Row<'a> {
        title: &'a str,
        level: Level,
        source: &'static str,
        pid: Option<u32>,
        first_ts: i64,
        count: u64,
        tags: &'a [String],
    }
    let mut rows: Vec<Row<'_>> = sigma
        .rules
        .values()
        .map(|rule| {
            let hit = &rule.first;
            Row {
                title: &hit.title,
                level: hit.level,
                source: "sigma",
                pid: hit.pid,
                first_ts: hit.ts_ms,
                count: rule.count,
                tags: &hit.tags,
            }
        })
        .collect();
    rows.extend(sequence.iter().map(|hit| Row {
        title: &hit.title,
        level: hit.level,
        source: "sequence",
        pid: hit.pids.first().copied(),
        first_ts: hit.first_ts,
        count: hit.count,
        tags: &hit.tags,
    }));
    rows.sort_by(|a, b| b.level.cmp(&a.level).then(a.first_ts.cmp(&b.first_ts)));
    rows.into_iter()
        .take(ROW_LIMIT)
        .map(|row| {
            json!({
                "rule": display(row.title),
                "level": row.level.as_str(),
                "source": row.source,
                "pid": row.pid,
                "first_seen": rfc3339_ms(row.first_ts),
                "count": row.count,
                "attack": attack(row.tags),
            })
        })
        .collect()
}

fn text_or(event: &Event, names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|n| event.text(n).filter(|v| !v.is_empty()))
}

fn displayed_field(event: &Event, name: &str) -> Option<String> {
    match event.fields.get(name)? {
        Value::String(s) => Some(display(s).into_owned()),
        v => crate::event::value_text(v),
    }
}

fn timeline(events: &[&Event]) -> Vec<TimelineEvent> {
    let mut ordered = events.to_vec();
    ordered.sort_unstable_by_key(|e| (e.ts_ms, e.seq));
    ordered
        .into_iter()
        .filter_map(|e| {
            let what = |names: &[&str]| {
                names
                    .iter()
                    .find_map(|n| displayed_field(e, n).filter(|s| !s.is_empty()))
                    .unwrap_or_default()
            };
            let label = match e.kind {
                Kind::ProcessCreation => format!(
                    "Process started: {} (PID {})",
                    what(&["CommandLine", "Image"]),
                    e.pid.map_or_else(|| "?".into(), |p| p.to_string())
                ),
                Kind::NetworkConnection => format!(
                    "Connection to {}:{}",
                    what(&["DestinationHostname", "DestinationIp"]),
                    what(&["DestinationPort"])
                ),
                Kind::DnsQuery => format!("DNS query {}", what(&["QueryName"])),
                Kind::FileEvent if e.has_route("file_create") => {
                    format!("File created {}", what(&["TargetFilename"]))
                }
                Kind::RegistryEvent if e.has_route("registry_set") => {
                    format!("Registry value set {}", what(&["TargetObject"]))
                }
                Kind::ServiceCreation => {
                    format!("Service installed {}", what(&["ServiceName", "ImagePath"]))
                }
                Kind::TaskCreation => {
                    format!("Scheduled task created {}", what(&["TaskName"]))
                }
                Kind::WmiEvent => format!("WMI activity {}", what(&["Operation", "EventType"])),
                _ => return None,
            };
            Some((e, label))
        })
        .take(TIMELINE_LIMIT)
        .map(|(e, label)| TimelineEvent {
            ts: rfc3339_ms(e.ts_ms),
            label,
            severity: None,
            meta: json!({ "pid": e.pid, "image": displayed_field(e, "Image") }),
        })
        .collect()
}

fn network_rows(events: &[&Event]) -> Vec<Value> {
    struct Row {
        kind: &'static str,
        destination: String,
        port: String,
        pid: Option<u32>,
        image: Option<String>,
        first_ts: i64,
        count: u64,
    }
    let mut rows: Vec<Row> = Vec::new();
    let mut index: HashMap<(&'static str, String, String, Option<u32>), usize> = HashMap::new();
    for e in events {
        let (kind, destination, port) = match e.kind {
            Kind::NetworkConnection => (
                "connection",
                text_or(e, &["DestinationHostname", "DestinationIp"]),
                e.text("DestinationPort").unwrap_or_default(),
            ),
            Kind::DnsQuery => ("dns", e.text("QueryName"), String::new()),
            _ => continue,
        };
        let Some(destination) = destination else {
            continue;
        };
        let key = (kind, destination.clone(), port.clone(), e.pid);
        match index.get(&key) {
            Some(&i) => rows[i].count += 1,
            None if rows.len() < ROW_LIMIT => {
                index.insert(key, rows.len());
                rows.push(Row {
                    kind,
                    destination,
                    port,
                    pid: e.pid,
                    image: displayed_field(e, "Image"),
                    first_ts: e.ts_ms,
                    count: 1,
                });
            }
            None => {}
        }
    }
    rows.into_iter()
        .map(|row| {
            json!({
                "kind": row.kind,
                "destination": display(&row.destination),
                "port": row.port.parse::<u64>().ok(),
                "pid": row.pid,
                "image": row.image,
                "first_seen": rfc3339_ms(row.first_ts),
                "count": row.count,
            })
        })
        .collect()
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast())
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xffc0) == 0xfe80
                || (first & 0xfe00) == 0xfc00)
        }
    }
}

fn domain(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let valid = name.contains('.')
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        && !name.split('.').any(str::is_empty);
    valid.then_some(name)
}

fn indicators(events: &[&Event]) -> (Vec<Indicator>, bool) {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for e in events {
        let candidates: &[&str] = match e.kind {
            Kind::NetworkConnection => &["DestinationIp", "DestinationHostname"],
            Kind::DnsQuery => &["QueryName"],
            _ => continue,
        };
        let process = e.text("Image").map_or_else(
            || format!("PID {}", e.pid.unwrap_or_default()),
            |i| {
                format!(
                    "{} (PID {})",
                    display(basename(&i)),
                    e.pid.unwrap_or_default()
                )
            },
        );
        for name in candidates {
            let Some(value) = e.text(name) else { continue };
            let (kind, value, context) = if let Ok(ip) = value.trim().parse::<IpAddr>() {
                if !public_ip(ip) {
                    continue;
                }
                let kind = if ip.is_ipv4() {
                    IndicatorKind::NetworkIpv4
                } else {
                    IndicatorKind::NetworkIpv6
                };
                (kind, ip.to_string(), "contacted by")
            } else if let Some(domain) = domain(&value) {
                (
                    IndicatorKind::NetworkDomain,
                    domain,
                    "resolved or contacted by",
                )
            } else {
                continue;
            };
            if !seen.insert(value.clone()) {
                continue;
            }
            if out.len() == INDICATOR_LIMIT {
                return (out, true);
            }
            out.push(Indicator::new(kind, value).context(format!("{context} {process}")));
        }
    }
    (out, false)
}

fn event_rows(
    events: &[&Event],
    keep: impl Fn(&Event) -> bool,
    columns: &[(&str, &str)],
) -> Vec<Value> {
    events
        .iter()
        .filter(|e| keep(e))
        .take(ROW_LIMIT)
        .map(|e| {
            let mut row = json!({
                "time": rfc3339_ms(e.ts_ms),
                "pid": e.pid,
                "image": displayed_field(e, "Image"),
            });
            for (key, field) in columns {
                row[*key] = displayed_field(e, field).map_or(Value::Null, Value::String);
            }
            row
        })
        .collect()
}

fn api_rows(events: &[&Event]) -> Vec<Value> {
    let mut counts: HashMap<String, (u64, Option<u32>)> = HashMap::new();
    for e in events.iter().filter(|e| e.kind == Kind::ApiCall) {
        let Some(api) = e.text("Api") else { continue };
        let repeated = e
            .fields
            .get("Repeated")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let (count, _) = counts.entry(api).or_insert((0, e.pid));
        *count = count.saturating_add(repeated).saturating_add(1);
    }
    let mut rows: Vec<_> = counts.into_iter().collect();
    rows.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(&b.0)));
    rows.into_iter()
        .take(API_LIMIT)
        .map(|(api, (count, pid))| json!({ "api": display(&api), "count": count, "pid": pid }))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Meta, Route, Stats};
    use crate::scope::tests::event;
    use malbox::prelude::{Classification, Confidence};

    fn analysis_report(events: Vec<Event>, sequence: &[SeqHit], score: Score) -> Report {
        let bundle = Bundle {
            source: Source::Capemon,
            meta: Meta::default(),
            events,
            notes: vec![Note::new(CalloutLevel::Warn, "late")],
            stats: Stats::default(),
        };
        let scope = Scope {
            in_scope: vec![true; bundle.events.len()],
            fallback: false,
            members: vec![
                Member {
                    pid: 1,
                    image: Some("C:\\s.exe".into()),
                    parent: None,
                    injected: false,
                },
                Member {
                    pid: 2,
                    image: Some("C:\\a.exe".into()),
                    parent: Some(1),
                    injected: true,
                },
            ],
        };
        build(
            &Analysis {
                bundle: &bundle,
                scope: &scope,
                sigma_stats: LoadStats::default(),
                sequence_rules: 4,
                sigma: &SigmaMatches::default(),
                sequence,
                score,
                list_out_of_scope: false,
                notes: &[],
            },
            (0, sequence.len()),
        )
    }

    #[test]
    fn report_has_tree_ttps_indicators_and_verdict() {
        let mut connect = event(
            0,
            Kind::NetworkConnection,
            2,
            json!({"DestinationIp": "203.0.113.7", "DestinationPort": 443}),
        );
        connect.routes = vec![Route::both("network_connection", "sysmon")];
        let private = event(
            1,
            Kind::NetworkConnection,
            2,
            json!({"DestinationIp": "10.0.0.1"}),
        );
        let dns = event(
            2,
            Kind::DnsQuery,
            2,
            json!({"QueryName": "Evil.Example.com."}),
        );
        let api = event(
            3,
            Kind::ApiCall,
            2,
            json!({"Api": "NtWriteVirtualMemory", "Repeated": 2}),
        );
        let hit = SeqHit {
            rule_id: "mbx-seq-0002".into(),
            title: "Process hollowing".into(),
            level: Level::Critical,
            tags: vec!["attack.defense-evasion".into(), "attack.t1055.012".into()],
            pids: vec![2],
            first_ts: 0,
            last_ts: 0,
            seqs: vec![],
            count: 1,
        };
        let score = Score {
            score: 90,
            classification: Some(Classification::Malicious),
            confidence: Confidence::High,
        };
        let report = serde_json::to_value(analysis_report(
            vec![connect, private, dns, api],
            &[hit],
            score,
        ))
        .unwrap();
        let text = report.to_string();
        assert_eq!(report["verdict"]["classification"], "malicious");
        assert_eq!(report["ttps"][0]["id"], "T1055.012");
        let iocs: Vec<_> = report["indicators"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                (
                    i["kind"].as_str().unwrap().to_string(),
                    i["value"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            iocs,
            [
                ("network.ipv4".to_string(), "203.0.113.7".to_string()),
                ("network.domain".to_string(), "evil.example.com".to_string()),
            ]
        );
        assert!(text.contains("a.exe (PID 2) [injected]"), "{text}");
        assert!(
            text.contains("\"api\":\"NtWriteVirtualMemory\",\"count\":3"),
            "{text}"
        );
        let ids: Vec<_> = report["sections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            [
                "overview",
                "processes",
                "detections",
                "timeline",
                "network",
                "api_calls"
            ]
        );
    }

    #[test]
    fn no_classification_means_no_verdict() {
        let score = Score {
            score: 10,
            classification: None,
            confidence: Confidence::Medium,
        };
        let report = serde_json::to_value(analysis_report(vec![], &[], score)).unwrap();
        assert!(report.get("verdict").is_none_or(Value::is_null));
    }

    #[test]
    fn techniques_need_attack_ids() {
        assert_eq!(technique("attack.t1547.001").as_deref(), Some("T1547.001"));
        assert_eq!(technique("attack.t1204").as_deref(), Some("T1204"));
        assert_eq!(technique("attack.execution"), None);
        assert_eq!(technique("attack.t12"), None);
    }
}
