//! Why work ended the way it did, and what it left missing, in plain words.
//!
//! The daemon's codes are looked up here; one a newer daemon added is shown
//! with its underscores removed.

use crate::api::reports::PluginReport;
use crate::api::tasks::{ArtifactInfo, DetonationEndInfo, GapInfo, JobInfo, TaskInfo};
use crate::output::format::{Tone, status};
use crate::output::text::plural;
use std::borrow::Cow;

/// Reasons listed below a report before the rest is only counted.
const MAX_REASONS: usize = 5;

fn known(words: &'static str) -> Cow<'static, str> {
    Cow::Borrowed(words)
}

fn unknown(code: &str) -> Cow<'static, str> {
    Cow::Owned(code.replace('_', " "))
}

/// Why a job failed.
fn error_label(code: &str) -> Cow<'static, str> {
    known(match code {
        "configuration" => "configuration problem",
        "invalid_input" => "damaged input",
        "tool_failed" => "a tool failed",
        "tool_timeout" => "a tool took too long",
        "resource_limit" => "out of resources",
        "unavailable" => "service unavailable",
        "timeout" => "time limit reached",
        "plugin_missing" => "plugin not installed",
        "plugin_incompatible" => "incompatible plugin",
        "protocol_violation" => "plugin broke a rule of the daemon",
        "invalid_report" => "unreadable report",
        "params_changed" => "parameters changed",
        "no_machine" => "no machine fits",
        "machine_unavailable" => "machine out of service",
        "no_profile" => "no detonation profile fits",
        "snapshot_invalid" => "unusable snapshot",
        "launch_failed" => "sample did not start",
        "interrupted" => "daemon stopped",
        "internal" => "daemon error",
        other => return unknown(other),
    })
}

/// Why a job was closed without running.
fn skip_label(reason: &str) -> Cow<'static, str> {
    known(match reason {
        "dropped_by_plugin" => "stopped by an earlier plugin",
        "members_detonated" => "its files are detonated instead",
        "detonation_budget" => "detonation limit reached",
        "not_enough_time" => "too little task time left",
        "task_incomplete" => "the task did not complete",
        "no_indicators" => "no indicators for it",
        other => return unknown(other),
    })
}

/// What canceled an artifact or a job.
fn cancel_label(cause: &str) -> Cow<'static, str> {
    match cause {
        "user" => known("by a user"),
        other => unknown(other),
    }
}

/// Why an artifact was not analysed or not stored.
fn drop_label(reason: &str) -> Cow<'static, str> {
    known(match reason {
        "max_depth" => "nested too deep",
        "max_artifacts" => "too many files",
        "max_total_bytes" => "storage limit reached",
        other => return unknown(other),
    })
}

/// Why a failed, skipped or canceled job ended.
pub(super) fn job_reason(job: &JobInfo) -> Option<Cow<'static, str>> {
    match job.state.as_str() {
        "failed" => job.error_code.as_deref().map(error_label),
        "skipped" => job.skip_reason.as_deref().map(skip_label),
        "canceled" => job.canceled_by.as_deref().map(cancel_label),
        _ => None,
    }
}

/// How a plugin without a report ended, for display.
pub(crate) fn failed_plugin(plugin: &PluginReport) -> String {
    let (state, why) = if let Some(reason) = &plugin.skip_reason {
        ("skipped", skip_label(reason))
    } else if let Some(cause) = &plugin.canceled_by {
        ("canceled", cancel_label(cause))
    } else if let Some(code) = &plugin.error_code {
        ("failed", error_label(code))
    } else {
        return status("failed");
    };
    Tone::of(state).label(format_args!("{state} ({why})"))
}

/// What canceled or dropped an artifact.
pub(super) fn artifact_reason(a: &ArtifactInfo) -> Option<Cow<'static, str>> {
    match a.state.as_str() {
        "canceled" => a.canceled_by.as_deref().map(cancel_label),
        "dropped" => a.drop_reason.as_deref().map(drop_label),
        _ => None,
    }
}

/// How a detonation's observation ended:
/// `ended after 300 s: time limit, sample still running`.
pub(super) fn detonation_end(end: &DetonationEndInfo) -> String {
    let observed = if end.observed_secs < end.window_secs {
        format!("{} of {} s", end.observed_secs, end.window_secs)
    } else {
        format!("{} s", end.observed_secs)
    };
    let reason = match end.reason.as_str() {
        "timeout" => known("time limit"),
        "rule" => known("a rule of the package ended it"),
        "runner_ended" => known("the plugin ended it"),
        "launch_failed" => known("sample did not start"),
        "reboot_failed" => known("the guest did not come back from a reboot"),
        "failed" => known("the session failed"),
        other => unknown(other),
    };
    let sample = match (end.sample_running, end.reason.as_str()) {
        (Some(true), _) => ", sample still running",
        (None, _) | (_, "sample_exited" | "launch_failed") => "",
        (Some(false), _) => ", sample had exited",
    };
    format!("ended after {observed}: {reason}{sample}")
}

/// `gap` on one line: what is missing, from which plugin and tool, how much,
/// and the setting to raise.
pub(super) fn gap_line(gap: &GapInfo) -> String {
    let code = gap.code.as_str();
    let message = gap.message.replace('\n', " ");
    let who = match (gap.plugin.as_deref(), gap.source.as_deref()) {
        (Some(plugin), Some(source)) if source != plugin => Some(format!("{plugin} ({source})")),
        (plugin, source) => plugin.or(source).map(str::to_owned),
    };
    // Only a detonation's jobs name no plugin; a canceled artifact names no
    // job either.
    let ended = |how: &str, why: Cow<'_, str>| match &who {
        Some(who) => format!("{who} {how} ({why}): {message}"),
        None if gap.kind == "canceled" => message.clone(),
        None => format!("detonation {how} ({why}): {message}"),
    };
    let what = match gap.kind.as_str() {
        "job_failed" => ended("failed", error_label(code)),
        "job_skipped" => ended("skipped", skip_label(code)),
        "canceled" => ended("canceled", cancel_label(code)),
        _ => who
            .as_ref()
            .map_or_else(|| message.clone(), |who| format!("{who}: {message}")),
    };
    let mut extra = Vec::new();
    // Most messages carry their count already. A failed or skipped job's is
    // one job's own error, in which the same number means something else.
    let told = |count: u64| {
        !matches!(gap.kind.as_str(), "job_failed" | "job_skipped")
            && message
                .split(|c: char| !c.is_ascii_digit())
                .any(|number| number.parse() == Ok(count))
    };
    if let Some(count) = gap.count.filter(|&count| count > 1 && !told(count)) {
        extra.push(match gap.kind.as_str() {
            "job_failed" | "job_skipped" | "canceled" => {
                plural(usize::try_from(count).unwrap_or(usize::MAX), "job")
            }
            _ => format!("{count} affected"),
        });
    }
    extra.extend(gap.setting.as_ref().map(|s| format!("raise {s}")));
    if extra.is_empty() {
        what
    } else {
        format!("{what} ({})", extra.join(", "))
    }
}

/// What the task's results are missing, one line each; empty when the
/// analysis is complete.
pub(crate) fn missing(task: &TaskInfo) -> Vec<String> {
    if task.gaps.is_empty() && task.partial {
        // A daemon that does not say why.
        return vec!["some of the analysis did not run".into()];
    }
    task.gaps.iter().map(gap_line).collect()
}

/// [`missing`] short enough to go below other output.
pub(crate) fn main_reasons(task: &TaskInfo) -> Vec<String> {
    let mut reasons = missing(task);
    // One line more costs as much as saying that there is one.
    if reasons.len() > MAX_REASONS + 1 {
        let more = reasons.len() - MAX_REASONS;
        reasons.truncate(MAX_REASONS);
        reasons.push(format!("{more} more; see malbox task show {}", task.id));
    }
    reasons
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn line(gap: serde_json::Value) -> String {
        gap_line(&serde_json::from_value(gap).unwrap())
    }

    #[test]
    fn gaps_say_what_is_missing_where_and_what_to_raise() {
        for (gap, want) in [
            (
                json!({"kind": "gap", "code": "size_limit", "message": "3 uploads\nwere cut short",
                       "plugin": "sysmon", "count": 3, "setting": "max_upload_bytes"}),
                "sysmon: 3 uploads were cut short (raise max_upload_bytes)",
            ),
            (
                json!({"kind": "gap", "code": "tool_failed", "message": "exit status 13",
                       "plugin": "detections", "source": "capa", "count": 3}),
                "detections (capa): exit status 13 (3 affected)",
            ),
            (
                json!({"kind": "job_failed", "code": "tool_timeout", "message": "floss was stopped",
                       "plugin": "strings", "count": 2}),
                "strings failed (a tool took too long): floss was stopped (2 jobs)",
            ),
            (
                json!({"kind": "job_failed", "code": "tool_failed", "message": "exit status 2",
                       "plugin": "strings", "count": 2}),
                "strings failed (a tool failed): exit status 2 (2 jobs)",
            ),
            (
                json!({"kind": "job_skipped", "code": "detonation_budget",
                       "message": "detonation budget reached", "count": 1,
                       "setting": "max_detonations"}),
                "detonation skipped (detonation limit reached): detonation budget reached \
                 (raise max_detonations)",
            ),
            (
                json!({"kind": "artifact_dropped", "code": "max_depth", "count": 2,
                       "message": "2 files not analysed: nested too deep", "setting": "max_depth"}),
                "2 files not analysed: nested too deep (raise max_depth)",
            ),
            (
                json!({"kind": "canceled", "code": "user", "count": 1,
                       "message": "1 file not fully analysed: canceled by the user"}),
                "1 file not fully analysed: canceled by the user",
            ),
            (
                json!({"kind": "new_kind", "code": "new_code", "message": "m", "plugin": "p"}),
                "p: m",
            ),
        ] {
            assert_eq!(line(gap), want);
        }
    }

    #[test]
    fn detonations_say_how_the_observation_ended() {
        for (reason, observed, running, want) in [
            (
                "timeout",
                300,
                Some(true),
                "ended after 300 s: time limit, sample still running",
            ),
            ("timeout", 300, None, "ended after 300 s: time limit"),
            (
                "sample_exited",
                42,
                Some(false),
                "ended after 42 of 300 s: sample exited",
            ),
            (
                "rule",
                42,
                Some(false),
                "ended after 42 of 300 s: a rule of the package ended it, sample had exited",
            ),
            ("new_reason", 300, None, "ended after 300 s: new reason"),
        ] {
            let end = DetonationEndInfo {
                reason: reason.into(),
                observed_secs: observed,
                window_secs: 300,
                sample_running: running,
            };
            assert_eq!(detonation_end(&end), want);
        }
    }

    #[test]
    fn long_lists_of_reasons_end_in_a_count() {
        let task = |partial: bool, gaps: usize| -> TaskInfo {
            let gaps: Vec<_> = (0..gaps)
                .map(|n| json!({"kind": "gap", "code": "events_lost", "message": format!("m{n}")}))
                .collect();
            serde_json::from_value(json!({
                "id": 7, "status": "completed", "target": "a.exe", "platform": "", "timeout": 1,
                "priority": 1, "visibility": "private", "created_on": "", "artifact_count": 1,
                "error_count": 0, "partial": partial, "gaps": gaps,
            }))
            .unwrap()
        };
        assert_eq!(main_reasons(&task(false, 0)), Vec::<String>::new());
        assert_eq!(
            main_reasons(&task(true, 0)),
            ["some of the analysis did not run"]
        );
        assert_eq!(main_reasons(&task(true, 6)).len(), 6);
        let long = main_reasons(&task(true, 8));
        assert_eq!(long.len(), 6);
        assert_eq!(long[4..], ["m4", "3 more; see malbox task show 7"]);
        assert_eq!(missing(&task(true, 8)).len(), 8);
    }
}
