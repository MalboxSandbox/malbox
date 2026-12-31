//! Task, sample and plugin reports as text.

use crate::api::reports::{PluginReport, ReportBody, ReportIndicator, ReportTtp};
use crate::api::tasks::{SampleInfo, TaskInfo};
use crate::commands::task::{outcome, task_verdict, took};
use crate::output::format::{Brand, INDENT, status, verdict};
use crate::output::page::Page;
use crate::output::table::{Detail, Table};
use crate::output::text::{bytes, short_hash};
use serde::Deserialize;
use serde_json::Value;

/// Indicators listed before the rest is only counted.
const MAX_INDICATORS: usize = 20;
/// Table rows printed per section before the rest is only counted.
const MAX_ROWS: usize = 40;

/// `GET /v1/tasks/{id}/report`.
#[derive(Deserialize)]
pub(crate) struct TaskReport {
    task: TaskInfo,
    #[serde(flatten)]
    body: ReportBody,
}

/// `GET /v1/samples/{sha256}/report`.
#[derive(Deserialize)]
pub(crate) struct SampleReport {
    sample: SampleInfo,
    #[serde(flatten)]
    body: ReportBody,
}

/// A task's report, whose plugin entries cover only `subject`.
pub(crate) fn task_page(report: &TaskReport, subject: &str) -> Page {
    let mut page = Page::new();
    let task = &report.task;
    page.line(format!(
        "{INDENT}{}   {}",
        console::style(&task.target).bold(),
        task_verdict(task)
    ));
    let mut facts = Vec::new();
    if let Some(sample) = &task.sample {
        facts.extend(sample_facts(sample));
    }
    facts.push(format!("task {}", task.id));
    let verb = if task.finished() {
        "took"
    } else {
        "running for"
    };
    facts.extend(took(task).map(|took| format!("{verb} {took}")));
    page.line(format!(
        "{INDENT}{}",
        Brand::dim().apply_to(facts.join("   "))
    ));
    if !task.finished() {
        page.line(format!("{INDENT}{}", status(&task.status)));
        page.note("The analysis is still running; this report will grow.");
    } else if task.status != "completed" {
        page.line(format!("{INDENT}{}", status(&task.status)));
    }
    let reasons = outcome::main_reasons(task);
    if !reasons.is_empty() {
        page.warn("The analysis is incomplete:");
        for reason in reasons {
            page.note(format!("  {reason}"));
        }
    }
    add_body(&mut page, &report.body, &format!("Plugins on {subject}"));
    if report.body.plugins.iter().any(|p| p.report.is_some()) {
        page.blank();
        page.hint(format!("malbox task report {} --plugin <NAME>", task.id));
        if task.artifact_count > 1 {
            page.hint(format!(
                "malbox task tree {0}, then malbox task report {0} --artifact <ID>",
                task.id
            ));
        }
    }
    page
}

/// A sample's report, built from every task you can see.
pub(crate) fn sample_page(report: &SampleReport) -> Page {
    let mut page = Page::new();
    let a = &report.body.aggregate;
    page.line(format!(
        "{INDENT}{}   {}",
        console::style(&report.sample.sha256).bold(),
        verdict(a.verdict.as_deref(), a.score)
    ));
    let facts = sample_facts(&report.sample)[1..].join("   ");
    page.line(format!("{INDENT}{}", Brand::dim().apply_to(facts)));
    add_body(&mut page, &report.body, "Plugins");
    page
}

fn sample_facts(sample: &SampleInfo) -> [String; 3] {
    [
        short_hash(&sample.sha256),
        sample.file_type.clone(),
        bytes(sample.file_size),
    ]
}

fn add_body(page: &mut Page, body: &ReportBody, title: &str) {
    if body.plugins.is_empty() {
        page.note("No plugin has reported yet.");
        return;
    }
    page.section(title);
    let mut table = Table::new(&["PLUGIN", "VERDICT", "SUMMARY"]);
    table.pin(1);
    for plugin in &body.plugins {
        let (classification, score) = plugin.verdict();
        table.row([
            plugin.plugin_name.clone(),
            if plugin.failed {
                outcome::failed_plugin(plugin)
            } else {
                verdict(classification, score)
            },
            plugin.summary().to_owned(),
        ]);
    }
    page.table(&table);
    add_ttps(page, &body.aggregate.ttps);
    add_indicators(page, &body.aggregate.indicators);
    for plugin in &body.plugins {
        let sections = sections(plugin);
        if !sections.is_empty() {
            page.line(format!(
                "\n{INDENT}{}",
                Brand::accent().bold().apply_to(&plugin.plugin_name)
            ));
            add_sections(page, sections, 0);
        }
    }
}

/// One plugin's report with every section.
pub(crate) fn plugin_page(plugin: &PluginReport) -> Page {
    let mut page = Page::new();
    let (classification, score) = plugin.verdict();
    page.line(format!(
        "{INDENT}{}   {}",
        console::style(&plugin.plugin_name).bold(),
        if plugin.failed {
            outcome::failed_plugin(plugin)
        } else {
            verdict(classification, score)
        }
    ));
    if !plugin.summary().is_empty() {
        page.line(format!("{INDENT}{}", plugin.summary()));
    }
    if plugin.report.is_none() {
        page.note("The plugin has not reported.");
    }
    add_sections(&mut page, sections(plugin), 0);
    page
}

fn sections(plugin: &PluginReport) -> &[Value] {
    array(plugin.report.as_ref().and_then(|r| r.get("sections")))
}

fn add_ttps(page: &mut Page, ttps: &[ReportTtp]) {
    if ttps.is_empty() {
        return;
    }
    page.section("Techniques");
    let mut table = Table::new(&["ID", "NAME", "EVIDENCE"]);
    table.pin(0);
    for t in ttps {
        table.row([
            t.id.clone(),
            t.name.clone(),
            t.evidence.clone().unwrap_or_default(),
        ]);
    }
    page.table(&table);
}

fn add_indicators(page: &mut Page, indicators: &[ReportIndicator]) {
    if indicators.is_empty() {
        return;
    }
    page.section(&format!("Indicators ({})", indicators.len()));
    let mut table = Table::new(&["KIND", "VALUE", "CONTEXT"]);
    for i in indicators.iter().take(MAX_INDICATORS) {
        table.row([
            i.kind.clone(),
            i.value.clone(),
            i.context.clone().unwrap_or_default(),
        ]);
    }
    page.table(&table);
    add_rest(page, indicators.len(), MAX_INDICATORS);
}

fn add_rest(page: &mut Page, total: usize, shown: usize) {
    if total > shown {
        page.note(format!("{} more; --json lists all", total - shown));
    }
}

/// Adds report sections. Reports are read loosely: a plugin built for a
/// newer schema may send blocks this CLI does not know.
fn add_sections(page: &mut Page, sections: &[Value], depth: usize) {
    for section in sections {
        let title = text(section, "title");
        if depth == 0 {
            page.section(title);
        } else {
            page.line(format!("\n{INDENT}{}", console::style(title).bold()));
        }
        for block in array(section.get("blocks")) {
            add_block(page, block);
        }
        add_sections(page, array(section.get("children")), depth + 1);
    }
}

fn add_block(page: &mut Page, block: &Value) {
    match text(block, "type") {
        "markdown" | "code" => add_text(page, text(block, "text")),
        "heading" => page.line(format!(
            "\n{INDENT}{}",
            console::style(text(block, "text")).bold()
        )),
        "callout" => {
            let mark = match text(block, "level") {
                "error" => Brand::error().apply_to("\u{2717}"),
                "warn" => Brand::warning().apply_to("!"),
                "success" => Brand::success().apply_to("\u{2713}"),
                _ => Brand::accent().apply_to("i"),
            };
            page.line(format!("{INDENT}{mark} {}", text(block, "text")));
        }
        "divider" => page.blank(),
        "kv" => {
            let mut detail = Detail::new();
            for pair in array(block.get("pairs")) {
                detail.field(text(pair, "key"), text(pair, "value"));
            }
            page.detail(&detail);
        }
        "table" => add_table(page, block),
        "json" => add_text(page, &format!("{:#}", block["data"])),
        "iocs" => {
            for i in array(block.get("items")) {
                page.line(format!("{INDENT}{}  {}", text(i, "kind"), text(i, "value")));
            }
        }
        "ttps" => {
            for t in array(block.get("items")) {
                page.line(format!("{INDENT}{}  {}", text(t, "id"), text(t, "name")));
            }
        }
        "tree" => add_nodes(page, array(block.get("nodes")), 1),
        "timeline" => {
            for event in array(block.get("events")) {
                let at = Brand::dim().apply_to(text(event, "ts"));
                page.line(format!("{INDENT}{at}  {}", text(event, "label")));
            }
        }
        "image" | "download" => page.line(format!("{INDENT}File: {}", text(block, "artifact"))),
        other => {
            let note = format!("({other} not shown; see --json)");
            page.line(format!("{INDENT}{}", Brand::dim().apply_to(note)));
        }
    }
}

fn add_table(page: &mut Page, block: &Value) {
    // Report tables have any number of columns, so rows are printed as one
    // `label value` list each when there are too many to line up.
    let columns: Vec<(&str, &str)> = array(block.get("columns"))
        .iter()
        .map(|c| (text(c, "key"), text(c, "label")))
        .collect();
    let rows = array(block.get("rows"));
    for row in rows.iter().take(MAX_ROWS) {
        let cells: Vec<String> = columns
            .iter()
            .filter_map(|(key, label)| {
                let value = match row.get(key)? {
                    Value::Null => return None,
                    Value::String(s) if s.is_empty() => return None,
                    Value::String(s) => s.replace('\n', " "),
                    other => other.to_string(),
                };
                Some(format!("{} {value}", Brand::dim().apply_to(label)))
            })
            .collect();
        page.line(format!("{INDENT}{}", cells.join("  ")));
    }
    add_rest(page, rows.len(), MAX_ROWS);
}

fn add_nodes(page: &mut Page, nodes: &[Value], depth: usize) {
    for node in nodes {
        page.line(format!("{}{}", INDENT.repeat(depth), text(node, "label")));
        add_nodes(page, array(node.get("children")), depth + 1);
    }
}

fn add_text(page: &mut Page, text: &str) {
    for line in text.lines() {
        page.line(format!("{INDENT}{line}"));
    }
}

fn text<'v>(value: &'v Value, key: &str) -> &'v str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn array(value: Option<&Value>) -> &[Value] {
    value.and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::text::view;
    use serde_json::json;

    #[test]
    fn an_incomplete_task_report_says_why() {
        let report = json!({
            "task": {
                "id": 7, "status": "completed", "target": "a.exe", "platform": "", "timeout": 1,
                "priority": 1, "visibility": "private", "created_on": "", "artifact_count": 1,
                "error_count": 1, "partial": true,
                "gaps": [{"kind": "job_failed", "code": "tool_failed", "plugin": "capa",
                          "message": "exit \u{1b}[31m1", "count": 1}],
            },
            "aggregate": {"verdict": null, "score": null, "indicators": [], "ttps": []},
            "plugins": [
                {"plugin_name": "capa", "report": null, "failed": true,
                 "error_code": "tool_failed", "skip_reason": null, "canceled_by": null},
                {"plugin_name": "win10", "report": null, "failed": true,
                 "error_code": null, "skip_reason": "detonation_budget", "canceled_by": null},
            ],
        });
        let page = task_page(&view(&report).unwrap(), "the submitted file");
        let text = page.into_lines().join("\n");
        let text = console::strip_ansi_codes(&text);
        for want in [
            "! The analysis is incomplete:\n    capa failed (a tool failed): exit ?[31m1",
            "capa    \u{2717} failed (a tool failed)",
            "win10   \u{2013} skipped (detonation limit reached)",
        ] {
            assert!(text.contains(want), "{want:?} not in:\n{text}");
        }
    }
}
