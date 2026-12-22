//! Malbox sequence rules: ordered steps over the in-scope events of one
//! process (or of the whole process set) within a time window.

use crate::event::{Event, Kind, parse_int, value_text};
use crate::scope::Scope;
use crate::score::Level;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};

/// The rules shipped with the plugin, compiled in so a binary-only install
/// carries them.
pub const SHIPPED: &[(&str, &str)] = &[
    (
        "mbx-seq-0001.yml",
        include_str!("../rules/sequence/mbx-seq-0001.yml"),
    ),
    (
        "mbx-seq-0002.yml",
        include_str!("../rules/sequence/mbx-seq-0002.yml"),
    ),
    (
        "mbx-seq-0003.yml",
        include_str!("../rules/sequence/mbx-seq-0003.yml"),
    ),
    (
        "mbx-seq-0004.yml",
        include_str!("../rules/sequence/mbx-seq-0004.yml"),
    ),
];

/// Partial matches kept per rule and scope key; the oldest is dropped.
const MAX_PARTIALS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleScope {
    /// Every step from the same process.
    Process,
    /// Steps from any process of the set.
    Tree,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    id: String,
    title: String,
    description: String,
    level: Level,
    #[serde(default)]
    tags: Vec<String>,
    scope: RuleScope,
    within_secs: u64,
    steps: Vec<StepFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StepFile {
    kind: Kind,
    #[serde(default, rename = "match")]
    conditions: BTreeMap<String, Values>,
    #[serde(default)]
    bind: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Values {
    Many(Vec<Scalar>),
    One(Scalar),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Scalar {
    Int(i64),
    Bool(bool),
    Str(String),
}

impl Scalar {
    fn text(self) -> String {
        match self {
            Self::Int(i) => i.to_string(),
            Self::Bool(b) => b.to_string(),
            Self::Str(s) => s,
        }
    }
}

/// A validated rule.
#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub level: Level,
    pub tags: Vec<String>,
    pub scope: RuleScope,
    within_ms: i64,
    steps: Vec<Step>,
}

#[derive(Debug)]
struct Step {
    kind: Kind,
    conditions: Vec<Condition>,
    binds: Vec<(String, Vec<String>)>,
}

#[derive(Debug)]
struct Condition {
    path: Vec<String>,
    op: Op,
}

/// A compared value: lowercase text, or a variable bound by an earlier step.
#[derive(Debug)]
enum Operand {
    Text(String),
    Var(String),
}

#[derive(Debug)]
enum Op {
    Equals(Vec<Operand>),
    Contains(Vec<Operand>),
    StartsWith(Vec<Operand>),
    EndsWith(Vec<Operand>),
    Not(Vec<Operand>),
    Regex(Vec<Regex>),
    FlagsAny(u64),
}

/// Parse and validate one rule file.
pub fn parse(name: &str, text: &str) -> Result<Rule, String> {
    let file: RuleFile = yaml_serde::from_str(text).map_err(|e| format!("{name}: {e}"))?;
    compile(file).map_err(|e| format!("{name}: {e}"))
}

/// The shipped rules, validated, with unique ids.
pub fn shipped() -> Result<Vec<Rule>, String> {
    let rules = SHIPPED
        .iter()
        .map(|(name, text)| parse(name, text))
        .collect::<Result<Vec<_>, _>>()?;
    let mut ids = std::collections::HashSet::new();
    for rule in &rules {
        if !ids.insert(rule.id.as_str()) {
            return Err(format!("duplicate sequence rule id {}", rule.id));
        }
    }
    Ok(rules)
}

fn valid_id(id: &str) -> bool {
    id.strip_prefix("mbx-seq-")
        .is_some_and(|n| n.len() == 4 && n.bytes().all(|b| b.is_ascii_digit()))
}

fn compile(file: RuleFile) -> Result<Rule, String> {
    if !valid_id(&file.id) {
        return Err(format!("id {:?} must match mbx-seq-NNNN", file.id));
    }
    if file.title.trim().is_empty() || file.description.trim().is_empty() {
        return Err("title and description must not be empty".into());
    }
    if !(1..=3600).contains(&file.within_secs) {
        return Err(format!("within_secs {} must be 1..=3600", file.within_secs));
    }
    if !(2..=8).contains(&file.steps.len()) {
        return Err(format!("{} steps; a rule has 2 to 8", file.steps.len()));
    }
    let mut bound = Vec::<String>::new();
    let mut steps = Vec::new();
    for (number, step) in file.steps.into_iter().enumerate() {
        let mut conditions = Vec::new();
        for (key, values) in step.conditions {
            conditions.push(
                condition(&key, values, &bound)
                    .map_err(|e| format!("step {}: {key}: {e}", number + 1))?,
            );
        }
        let mut binds = Vec::new();
        for (var, path) in step.bind {
            if var.is_empty() || path.is_empty() {
                return Err(format!("step {}: empty bind", number + 1));
            }
            binds.push((var.clone(), split_path(&path)));
            bound.push(var);
        }
        steps.push(Step {
            kind: step.kind,
            conditions,
            binds,
        });
    }
    Ok(Rule {
        id: file.id,
        title: file.title,
        level: file.level,
        tags: file.tags,
        scope: file.scope,
        within_ms: i64::try_from(file.within_secs * 1000).unwrap_or(i64::MAX),
        steps,
    })
}

fn split_path(path: &str) -> Vec<String> {
    path.split('.').map(str::to_string).collect()
}

fn condition(key: &str, values: Values, bound: &[String]) -> Result<Condition, String> {
    let (path, op) = key.split_once('|').unwrap_or((key, ""));
    if path.is_empty() || path.split('.').any(str::is_empty) {
        return Err("bad field path".into());
    }
    let values: Vec<String> = match values {
        Values::Many(items) => items.into_iter().map(Scalar::text).collect(),
        Values::One(item) => vec![item.text()],
    };
    if values.is_empty() {
        return Err("no values".into());
    }
    let operands = || {
        values
            .iter()
            .map(|v| match v.strip_prefix('$') {
                Some(var) if bound.iter().any(|b| b == var) => Ok(Operand::Var(var.to_string())),
                Some(var) => Err(format!("variable ${var} is not bound by an earlier step")),
                None => Ok(Operand::Text(v.to_lowercase())),
            })
            .collect::<Result<Vec<_>, _>>()
    };
    let op = match op {
        "" => Op::Equals(operands()?),
        "contains" => Op::Contains(operands()?),
        "startswith" => Op::StartsWith(operands()?),
        "endswith" => Op::EndsWith(operands()?),
        "not" => Op::Not(operands()?),
        "re" => Op::Regex(
            values
                .iter()
                .map(|v| {
                    RegexBuilder::new(v)
                        .case_insensitive(true)
                        .build()
                        .map_err(|e| e.to_string())
                })
                .collect::<Result<_, _>>()?,
        ),
        "flags_any" => Op::FlagsAny(values.iter().try_fold(0u64, |mask, v| {
            parse_int(v)
                .map(|n| mask | n)
                .ok_or_else(|| format!("{v:?} is not an integer"))
        })?),
        other => return Err(format!("unknown operator {other:?}")),
    };
    Ok(Condition {
        path: split_path(path),
        op,
    })
}

type Bindings = Vec<(String, String)>;

/// A field as text: scalars as they read, anything else as JSON.
fn field(event: &Event, path: &[String]) -> Option<String> {
    let value = event.path(path)?;
    value_text(value).or_else(|| Some(value.to_string()))
}

fn resolve<'a>(operand: &'a Operand, bindings: &'a Bindings) -> Option<String> {
    match operand {
        Operand::Text(text) => Some(text.clone()),
        Operand::Var(var) => bindings
            .iter()
            .find(|(name, _)| name == var)
            .map(|(_, value)| value.to_lowercase()),
    }
}

fn any(operands: &[Operand], bindings: &Bindings, test: impl Fn(&str) -> bool) -> bool {
    operands
        .iter()
        .filter_map(|o| resolve(o, bindings))
        .any(|v| test(&v))
}

impl Condition {
    fn holds(&self, event: &Event, bindings: &Bindings) -> bool {
        let Some(value) = field(event, &self.path) else {
            return matches!(self.op, Op::Not(_));
        };
        match &self.op {
            Op::Regex(patterns) => patterns.iter().any(|p| p.is_match(&value)),
            Op::FlagsAny(mask) => parse_int(&value).is_some_and(|v| v & mask != 0),
            op => {
                let value = value.to_lowercase();
                match op {
                    Op::Equals(o) => any(o, bindings, |v| value == v),
                    Op::Contains(o) => any(o, bindings, |v| value.contains(v)),
                    Op::StartsWith(o) => any(o, bindings, |v| value.starts_with(v)),
                    Op::EndsWith(o) => any(o, bindings, |v| value.ends_with(v)),
                    Op::Not(o) => !any(o, bindings, |v| value == v),
                    Op::Regex(_) | Op::FlagsAny(_) => unreachable!("handled above"),
                }
            }
        }
    }
}

impl Step {
    /// The bindings after this step, when `event` satisfies it.
    fn matches(&self, event: &Event, bindings: &Bindings) -> Option<Bindings> {
        if event.kind != self.kind || !self.conditions.iter().all(|c| c.holds(event, bindings)) {
            return None;
        }
        let mut next = bindings.clone();
        for (var, path) in &self.binds {
            next.push((var.clone(), field(event, path)?));
        }
        Some(next)
    }
}

/// A completed sequence, with how many completed for the same rule and key.
#[derive(Debug, Clone, Serialize)]
pub struct SeqHit {
    pub rule_id: String,
    pub title: String,
    pub level: Level,
    pub tags: Vec<String>,
    pub pids: Vec<u32>,
    pub first_ts: i64,
    pub last_ts: i64,
    pub seqs: Vec<u64>,
    pub count: u64,
}

struct Partial {
    next: usize,
    first_ts: i64,
    last_ts: i64,
    bindings: Bindings,
    seqs: Vec<u64>,
    pids: Vec<u32>,
}

impl Partial {
    fn push(&mut self, event: &Event, bindings: Bindings) {
        self.next += 1;
        self.last_ts = event.ts_ms;
        self.bindings = bindings;
        self.seqs.push(event.seq);
        if let Some(pid) = event.pid
            && !self.pids.contains(&pid)
        {
            self.pids.push(pid);
        }
    }
}

/// Run `rules` over the in-scope events in `(ts_ms, seq)` order.
pub fn run(rules: &[Rule], events: &[Event], scope: &Scope) -> Vec<SeqHit> {
    if scope.fallback {
        return Vec::new();
    }
    let mut order: Vec<&Event> = events
        .iter()
        .enumerate()
        .filter(|(index, _)| scope.contains(*index))
        .map(|(_, event)| event)
        .collect();
    order.sort_by_key(|e| (e.ts_ms, e.seq));

    let mut partials: Vec<HashMap<Option<u32>, VecDeque<Partial>>> =
        rules.iter().map(|_| HashMap::new()).collect();
    let mut hits: Vec<SeqHit> = Vec::new();
    let mut first_hit: HashMap<(usize, Option<u32>), usize> = HashMap::new();

    for event in order {
        for (index, rule) in rules.iter().enumerate() {
            let key = match rule.scope {
                RuleScope::Process => match event.pid {
                    Some(pid) => Some(pid),
                    None => continue,
                },
                RuleScope::Tree => None,
            };
            let open = partials[index].entry(key).or_default();
            open.retain(|p| event.ts_ms.saturating_sub(p.first_ts) <= rule.within_ms);
            for partial in open.iter_mut() {
                if let Some(bindings) = rule.steps[partial.next].matches(event, &partial.bindings) {
                    partial.push(event, bindings);
                }
            }
            let done = rule.steps.len();
            for partial in open.iter().filter(|p| p.next == done) {
                match first_hit.get(&(index, key)) {
                    Some(&hit) => hits[hit].count = hits[hit].count.saturating_add(1),
                    None => {
                        first_hit.insert((index, key), hits.len());
                        hits.push(SeqHit {
                            rule_id: rule.id.clone(),
                            title: rule.title.clone(),
                            level: rule.level,
                            tags: rule.tags.clone(),
                            pids: partial.pids.clone(),
                            first_ts: partial.first_ts,
                            last_ts: partial.last_ts,
                            seqs: partial.seqs.clone(),
                            count: 1,
                        });
                    }
                }
            }
            open.retain(|p| p.next < done);
            if let Some(bindings) = rule.steps[0].matches(event, &Vec::new()) {
                let mut partial = Partial {
                    next: 0,
                    first_ts: event.ts_ms,
                    last_ts: event.ts_ms,
                    bindings: Vec::new(),
                    seqs: Vec::new(),
                    pids: Vec::new(),
                };
                partial.push(event, bindings);
                open.push_back(partial);
                if open.len() > MAX_PARTIALS {
                    open.pop_front();
                }
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::tests::event;
    use serde_json::json;

    fn all_in(events: &[Event]) -> Scope {
        Scope {
            in_scope: vec![true; events.len()],
            fallback: false,
            members: vec![],
        }
    }

    fn drop_and_execute() -> Rule {
        shipped()
            .unwrap()
            .into_iter()
            .find(|r| r.id == "mbx-seq-0003")
            .unwrap()
    }

    fn file(seq: u64, ts_ms: i64, path: &str) -> Event {
        let mut e = event(seq, Kind::FileEvent, 100, json!({"TargetFilename": path}));
        e.ts_ms = ts_ms;
        e
    }

    fn process(seq: u64, ts_ms: i64, image: &str) -> Event {
        let mut e = event(seq, Kind::ProcessCreation, 200, json!({"Image": image}));
        e.ts_ms = ts_ms;
        e
    }

    #[test]
    fn every_shipped_rule_file_loads() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("rules/sequence");
        let mut on_disk: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".yml"))
            .collect();
        on_disk.sort();
        let shipped: Vec<_> = SHIPPED
            .iter()
            .map(|(name, _)| (*name).to_string())
            .collect();
        assert_eq!(on_disk, shipped, "every rule file is compiled in");
        let rules = super::shipped().unwrap();
        assert_eq!(rules.len(), 4);
        for (rule, (name, _)) in rules.iter().zip(SHIPPED) {
            assert_eq!(format!("{}.yml", rule.id), *name);
        }
    }

    #[test]
    fn drop_then_execute_matches() {
        let events = [
            file(0, 1_000, "C:\\x\\a.exe"),
            process(1, 5_000, "c:\\X\\A.exe"),
        ];
        let hits = run(&[drop_and_execute()], &events, &all_in(&events));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "mbx-seq-0003");
        assert_eq!(hits[0].seqs, [0, 1]);
        assert_eq!(hits[0].pids, [100, 200]);
    }

    #[test]
    fn no_match_after_the_window() {
        let events = [
            file(0, 1_000, "C:\\x\\a.exe"),
            process(1, 1_000 + 601_000, "C:\\x\\a.exe"),
        ];
        assert!(run(&[drop_and_execute()], &events, &all_in(&events)).is_empty());
    }

    #[test]
    fn extreme_timestamps_are_outside_the_window() {
        let events = [file(0, i64::MIN, "a.exe"), process(1, i64::MAX, "a.exe")];
        assert!(run(&[drop_and_execute()], &events, &all_in(&events)).is_empty());
    }

    #[test]
    fn fallback_never_builds_sequences() {
        let events = [file(0, 0, "C:\\a.exe"), process(1, 1, "C:\\a.exe")];
        let scope = Scope {
            fallback: true,
            ..all_in(&events)
        };
        assert!(run(&[drop_and_execute()], &events, &scope).is_empty());
    }

    #[test]
    fn no_match_for_another_path() {
        let events = [
            file(0, 1_000, "C:\\x\\a.exe"),
            process(1, 2_000, "C:\\x\\b.exe"),
        ];
        assert!(run(&[drop_and_execute()], &events, &all_in(&events)).is_empty());
    }

    #[test]
    fn out_of_scope_events_are_not_fed() {
        let events = [
            file(0, 1_000, "C:\\x\\a.exe"),
            process(1, 2_000, "C:\\x\\a.exe"),
        ];
        let scope = Scope {
            in_scope: vec![true, false],
            ..all_in(&events)
        };
        assert!(run(&[drop_and_execute()], &events, &scope).is_empty());
    }

    #[test]
    fn repeated_completions_are_counted_once() {
        let events = [
            file(0, 1_000, "C:\\x\\a.exe"),
            process(1, 2_000, "C:\\x\\a.exe"),
            file(2, 3_000, "C:\\x\\b.exe"),
            process(3, 4_000, "C:\\x\\b.exe"),
        ];
        let hits = run(&[drop_and_execute()], &events, &all_in(&events));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].count, 2);
    }

    fn api(seq: u64, name: &str, args: serde_json::Value) -> Event {
        let mut e = event(
            seq,
            Kind::ApiCall,
            42,
            json!({"Api": name, "Status": true, "Arguments": args}),
        );
        e.ts_ms = i64::try_from(seq).unwrap();
        e
    }

    #[test]
    fn remote_injection_binds_the_process_handle() {
        let rule = shipped()
            .unwrap()
            .into_iter()
            .find(|r| r.id == "mbx-seq-0001")
            .unwrap();
        let events = [
            api(
                0,
                "NtAllocateVirtualMemory",
                json!({"ProcessHandle": "0xffffffffffffffff"}),
            ),
            api(
                1,
                "NtAllocateVirtualMemory",
                json!({"ProcessHandle": "0x1c4"}),
            ),
            api(2, "NtWriteVirtualMemory", json!({"ProcessHandle": "0x1c4"})),
            api(3, "NtCreateThreadEx", json!({"ProcessHandle": "0x2a0"})),
            api(4, "NtCreateThreadEx", json!({"ProcessHandle": "0x1C4"})),
        ];
        let hits = run(std::slice::from_ref(&rule), &events, &all_in(&events));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].seqs, [1, 2, 4]);
        let self_only = &events[..1];
        assert!(run(&[rule], self_only, &all_in(self_only)).is_empty());
    }

    #[test]
    fn hollowing_uses_creation_flags() {
        let rule = shipped()
            .unwrap()
            .into_iter()
            .find(|r| r.id == "mbx-seq-0002")
            .unwrap();
        let chain = |flags: &str| {
            [
                api(
                    0,
                    "CreateProcessInternalW",
                    json!({"CreationFlags": flags, "ProcessHandle": "0x10", "ThreadHandle": "0x14"}),
                ),
                api(1, "NtUnmapViewOfSection", json!({"ProcessHandle": "0x10"})),
                api(2, "NtWriteVirtualMemory", json!({"ProcessHandle": "0x10"})),
                api(3, "NtSetContextThread", json!({"ThreadHandle": "0x14"})),
                api(4, "NtResumeThread", json!({"ThreadHandle": "0x14"})),
            ]
        };
        let suspended = chain("0x8000004");
        assert_eq!(
            run(std::slice::from_ref(&rule), &suspended, &all_in(&suspended)).len(),
            1
        );
        let running = chain("0x8000000");
        assert!(run(&[rule], &running, &all_in(&running)).is_empty());
    }

    #[test]
    fn invalid_rules_are_refused() {
        let base = "id: mbx-seq-0100\ntitle: t\ndescription: d\nlevel: low\nscope: tree\nwithin_secs: 10\n";
        let step = "  - kind: file_event\n    match: { TargetFilename: x }\n";
        assert!(parse("ok", &format!("{base}steps:\n{step}{step}")).is_ok());
        assert!(parse("one step", &format!("{base}steps:\n{step}")).is_err());
        let unbound = "  - kind: file_event\n    match: { TargetFilename: $p }\n";
        assert!(parse("unbound", &format!("{base}steps:\n{unbound}{step}")).is_err());
        let op = "  - kind: file_event\n    match: { TargetFilename|near: x }\n";
        assert!(parse("op", &format!("{base}steps:\n{step}{op}")).is_err());
        let extra = format!("{base}color: red\nsteps:\n{step}{step}");
        assert!(parse("unknown key", &extra).is_err());
        let id = base.replace("mbx-seq-0100", "seq-1");
        assert!(parse("id", &format!("{id}steps:\n{step}{step}")).is_err());
        let window = base.replace("within_secs: 10", "within_secs: 4000");
        assert!(parse("window", &format!("{window}steps:\n{step}{step}")).is_err());
    }
}
