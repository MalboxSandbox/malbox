//! Turning tool output into reports, and combining the reports of one task.

use jaq_core::load::{Arena, File, Loader};
use jaq_core::{Compiler, Ctx, Native, RcIter};
use jaq_json::Val;
use malbox_plugin_sdk::report::{Block, CalloutLevel, ReportSource, ReportView, Section};
use malbox_plugin_sdk::{Report, ReportBuilder, SCHEMA_VERSION};
use serde_json::{Map, Value, json};

use crate::config::{OutputFormat, Tool};

/// A compiled jq filter.
pub(crate) type JqFilter = jaq_core::Filter<Native<Val>>;

/// What one tool produced.
#[derive(Debug)]
pub(crate) enum ToolOutcome {
    /// A report (`format = "report"`, or JSON through a filter).
    Report(Box<Report>),
    /// Unfiltered JSON.
    Json(Value),
    /// Plain text.
    Text(Vec<u8>),
}

/// Compile the jq program `code`.
pub(crate) fn compile_filter(code: &str) -> Result<JqFilter, String> {
    let loader = Loader::new(jaq_std::defs().chain(jaq_json::defs()));
    let arena = Arena::default();
    let modules = loader
        .load(&arena, File { code, path: () })
        .map_err(|errs| format!("invalid jq filter: {errs:?}"))?;
    Compiler::default()
        .with_funs(jaq_std::funs().chain(jaq_json::funs()))
        .compile(modules)
        .map_err(|errs| format!("invalid jq filter: {errs:?}"))
}

/// Run `filter` on `input`; it must produce exactly one value.
pub(crate) fn run_filter(filter: &JqFilter, input: Value) -> Result<Value, String> {
    let inputs = RcIter::new(core::iter::empty());
    // A second value is already an error; never collect more than that.
    let mut outputs = filter
        .run((Ctx::new([], &inputs), Val::from(input)))
        .take(2);
    let value = outputs
        .next()
        .ok_or("filter produced no value")?
        .map_err(|e| format!("filter failed: {e}"))?;
    if outputs.next().is_some() {
        return Err("filter produced more than one value".into());
    }
    Ok(Value::from(value))
}

/// The report in `value`, its identity always set to `name` at `version`
/// and `schema_version` defaulted to the current one.
pub(crate) fn into_report(mut value: Value, name: &str, version: &str) -> Result<Report, String> {
    let object = value
        .as_object_mut()
        .ok_or("tool output is not a valid report: not a JSON object")?;
    object.insert("plugin".into(), json!({ "id": name, "version": version }));
    object
        .entry("schema_version")
        .or_insert_with(|| json!(SCHEMA_VERSION));
    serde_json::from_value(value).map_err(|e| format!("tool output is not a valid report: {e}"))
}

/// Interpret `bytes` as `tool`'s output format.
pub(crate) fn map_output(
    tool: &Tool,
    bytes: Vec<u8>,
    version: &str,
) -> Result<ToolOutcome, String> {
    let parse = |bytes: &[u8]| -> Result<Value, String> {
        serde_json::from_slice(bytes).map_err(|e| format!("output is not JSON: {e}"))
    };
    match (tool.file.output.format, &tool.filter) {
        (OutputFormat::Text, _) => Ok(ToolOutcome::Text(bytes)),
        (OutputFormat::Json, None) => Ok(ToolOutcome::Json(parse(&bytes)?)),
        (OutputFormat::Json, Some(filter)) => {
            let value = run_filter(filter, parse(&bytes)?)?;
            Ok(ToolOutcome::Report(Box::new(into_report(
                value, &tool.name, version,
            )?)))
        }
        (OutputFormat::Report, _) => Ok(ToolOutcome::Report(Box::new(into_report(
            parse(&bytes)?,
            &tool.name,
            version,
        )?))),
    }
}

/// One tool's result, as [`combine`] reports it.
pub(crate) struct ToolResult {
    pub(crate) name: String,
    /// Tool version: the tag of its image reference.
    pub(crate) version: Option<String>,
    pub(crate) outcome: Result<ToolOutcome, String>,
}

/// The tag of an image reference (`registry/name:tag[@digest]`), if any.
pub(crate) fn image_tag(image: &str) -> Option<&str> {
    let last = image.rsplit('/').next()?;
    let name = last.split('@').next()?;
    name.split_once(':')
        .map(|(_, tag)| tag)
        .filter(|t| !t.is_empty())
}

/// `child`, a nested section of tool `tool`'s report, with its id (and its
/// children's) namespaced by the tool so ids stay unique in the combined report.
fn tool_child(tool: &str, child: Section) -> Section {
    Section {
        id: format!("{tool}-{}", child.id),
        children: child
            .children
            .into_iter()
            .map(|c| tool_child(tool, c))
            .collect(),
        ..child
    }
}

/// One report of this plugin from every tool's result, in the given
/// (tool-name) order. Each tool becomes a [`ReportSource`] with its own
/// summary and verdict, and owns the sections it produced; section and view
/// ids are namespaced by the tool.
pub(crate) fn combine(version: &str, results: Vec<ToolResult>) -> Report {
    let mut report = ReportBuilder::new(crate::PLUGIN_NAME, version).build();
    let mut summaries = Vec::new();
    let mut raw = Map::new();
    for ToolResult {
        name: tool,
        version,
        outcome,
    } in results
    {
        let mut source = ReportSource::new(&tool);
        source.version = version;
        let section = |id: String, title: String, blocks: Vec<Block>, collapsed: bool| Section {
            id,
            title,
            blocks,
            source: Some(tool.clone()),
            collapsed,
            view: None,
            topic: None,
            children: Vec::new(),
        };
        match outcome {
            Ok(ToolOutcome::Report(r)) => {
                report.sections.extend(r.sections.into_iter().map(|s| {
                    let s = tool_child(&tool, s);
                    Section {
                        view: s.view.map(|v| format!("{tool}-{v}")),
                        source: Some(tool.clone()),
                        ..s
                    }
                }));
                report.views.extend(r.views.into_iter().map(|v| ReportView {
                    id: format!("{tool}-{}", v.id),
                    ..v
                }));
                report.ttps.extend(r.ttps);
                report.indicators.extend(r.indicators);
                report.artifacts.extend(r.artifacts);
                if let Some(verdict) = &r.verdict {
                    // Worst classification wins; the score breaks ties, and
                    // the earlier tool wins a full tie.
                    let rank =
                        |v: &malbox_plugin_sdk::Verdict| (v.classification.severity(), v.score);
                    let better = report
                        .verdict
                        .as_ref()
                        .is_none_or(|current| rank(verdict) > rank(current));
                    if better {
                        report.verdict = Some(verdict.clone());
                    }
                }
                source.verdict = r.verdict;
                if let Some(summary) = r.summary {
                    summaries.push(format!("{tool}: {summary}"));
                    source.summary = Some(summary);
                }
                if let Some(value) = r.raw {
                    raw.insert(tool.clone(), value);
                }
            }
            Ok(ToolOutcome::Json(data)) => report.sections.push(section(
                tool.clone(),
                tool.clone(),
                vec![Block::Json {
                    data,
                    collapsed: true,
                }],
                false,
            )),
            Ok(ToolOutcome::Text(bytes)) => report.sections.push(section(
                tool.clone(),
                tool.clone(),
                vec![Block::Code {
                    language: "text".into(),
                    text: String::from_utf8_lossy(&bytes).into_owned(),
                }],
                false,
            )),
            // A note, not a finding: a failed run says nothing about the sample.
            Err(e) => {
                summaries.push(format!("{tool}: failed"));
                source = source.failed();
                report.sections.push(Section {
                    topic: Some("diagnostics".into()),
                    ..section(
                        tool.clone(),
                        tool.clone(),
                        vec![
                            Block::Callout {
                                level: CalloutLevel::Note,
                                text: format!(
                                    "{tool} failed; its results are missing from this report."
                                ),
                            },
                            Block::Code {
                                language: "text".into(),
                                text: e,
                            },
                        ],
                        false,
                    )
                });
            }
        }
        report.sources.push(source);
    }
    let mut seen = std::collections::HashSet::new();
    report.ttps.retain(|t| seen.insert(t.id.clone()));
    if !summaries.is_empty() {
        report.summary = Some(summaries.join("; "));
    }
    if !raw.is_empty() {
        report.raw = Some(Value::Object(raw));
    }
    report
}
