//! What happened during a detonation session, reported as the
//! `malbox.detonation` plugin report.

use malbox_database::outcome::{DetonationEnd, StopReason};
use malbox_plugin_core::report::{KvPair, ReportBuilder, TimelineEvent};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Most plugin events listed individually; one closing entry stands for the rest.
const MAX_PLUGIN_EVENTS: usize = 500;

struct Entry {
    at: OffsetDateTime,
    kind: &'static str,
    detail: String,
    error: bool,
}

/// The lifecycle facts shown above the timeline.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct LifecycleSummary {
    pub(crate) package: Option<String>,
    pub(crate) process_creator: Option<String>,
    pub(crate) runner: Option<String>,
    /// Network route, with its exit when known.
    pub(crate) network: Option<String>,
    pub(crate) argv: Vec<String>,
    pub(crate) cwd: Option<String>,
    pub(crate) pid: Option<u32>,
}

/// Why the observation ended, for the user.
fn ended(reason: StopReason) -> &'static str {
    match reason {
        StopReason::Timeout => "the observation window ran out",
        StopReason::SampleExited => "every process of the sample had exited",
        StopReason::Rule => "a rule of the detonation package ended it",
        StopReason::RunnerEnded => "the plugin running the detonation ended it",
        StopReason::LaunchFailed => "the sample could not be started",
        StopReason::RebootFailed => "the guest did not come back from a reboot",
        StopReason::Canceled => "the job was canceled",
        StopReason::Failed => "the session failed",
    }
}

/// Wall-clock log of one session.
#[derive(Default)]
pub(crate) struct Timeline {
    entries: Vec<Entry>,
    plugin_events: usize,
}

impl Timeline {
    /// Record that `kind` happened.
    pub(crate) fn push(&mut self, kind: &'static str, detail: String) {
        self.entries.push(Entry {
            at: OffsetDateTime::now_utc(),
            kind,
            detail,
            error: false,
        });
    }

    /// Record that `kind` happened at `at`, in its place among the entries.
    pub(crate) fn push_at(&mut self, at: OffsetDateTime, kind: &'static str, detail: String) {
        let index = self.entries.partition_point(|entry| entry.at <= at);
        self.entries.insert(
            index,
            Entry {
                at,
                kind,
                detail,
                error: false,
            },
        );
    }

    /// Record a failure.
    pub(crate) fn error(&mut self, kind: &'static str, detail: String) {
        self.entries.push(Entry {
            at: OffsetDateTime::now_utc(),
            kind,
            detail,
            error: true,
        });
    }

    /// Record an event a plugin published, up to [`MAX_PLUGIN_EVENTS`].
    pub(crate) fn plugin_event(&mut self, source: &str, kind: &str) {
        self.plugin_events += 1;
        match self.plugin_events.cmp(&(MAX_PLUGIN_EVENTS + 1)) {
            std::cmp::Ordering::Less => self.push("event", format!("{kind} from {source}")),
            std::cmp::Ordering::Equal => {
                self.push("event", "further plugin events not listed".to_string());
            }
            std::cmp::Ordering::Greater => {}
        }
    }

    /// `(kind, detail)` of every entry, in order.
    #[cfg(test)]
    pub(crate) fn entries(&self) -> Vec<(&'static str, &str)> {
        self.entries
            .iter()
            .map(|e| (e.kind, e.detail.as_str()))
            .collect()
    }

    /// The session as a JSON plugin report: one `Detonation lifecycle`
    /// section with the lifecycle facts and the timeline.
    pub(crate) fn report(&self, summary: &LifecycleSummary, end: &DetonationEnd) -> Vec<u8> {
        let text = |value: &Option<String>| value.clone().unwrap_or_else(|| "-".to_string());
        let pair = |key: &str, value: String, mono: bool| KvPair {
            key: key.to_string(),
            value,
            mono,
        };
        let pairs = vec![
            pair("Detonation package", text(&summary.package), false),
            pair("Process created by", text(&summary.process_creator), false),
            pair("Run by", text(&summary.runner), false),
            pair("Network route", text(&summary.network), false),
            pair("Command", summary.argv.join(" "), true),
            pair("Working directory", text(&summary.cwd), true),
            pair(
                "PID",
                summary
                    .pid
                    .map_or_else(|| "-".to_string(), |p| p.to_string()),
                true,
            ),
            pair("Ended", ended(end.reason).to_string(), false),
            pair(
                "Observed",
                format!(
                    "{} s of {} s{}",
                    end.observed_secs,
                    end.window_secs,
                    if end.sample_running == Some(true) {
                        ", sample still running"
                    } else {
                        ""
                    }
                ),
                false,
            ),
        ];
        let events: Vec<TimelineEvent> = self
            .entries
            .iter()
            .map(|e| TimelineEvent {
                ts: e.at.format(&Rfc3339).unwrap_or_default(),
                label: if e.detail.is_empty() {
                    e.kind.to_string()
                } else {
                    format!("{}: {}", e.kind, e.detail)
                },
                severity: e.error.then(|| "error".to_string()),
                meta: serde_json::Value::Null,
            })
            .collect();
        let report = ReportBuilder::new(
            crate::runner::DETONATION_REPORT_PLUGIN,
            env!("CARGO_PKG_VERSION"),
        )
        .display_name("Detonation lifecycle")
        .section("lifecycle", "Detonation lifecycle", |s| {
            s.kv(pairs).timeline(events)
        })
        .build();
        // A report holds only strings, numbers and maps with string keys.
        serde_json::to_vec(&report).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_plugin_core::report::{Report, SCHEMA_VERSION};

    #[test]
    fn report_is_a_current_schema_plugin_report() {
        let mut timeline = Timeline::default();
        timeline.push("launch", "pid 7".into());
        timeline.error("resume", "no such process".into());
        let data = timeline.report(
            &LifecycleSummary {
                package: Some("exe".into()),
                argv: vec!["a.exe".into(), "/x".into()],
                pid: Some(7),
                ..LifecycleSummary::default()
            },
            &DetonationEnd {
                reason: StopReason::Timeout,
                observed_secs: 118,
                window_secs: 120,
                sample_running: Some(true),
            },
        );
        let report: Report = serde_json::from_slice(&data).expect("valid report");
        assert_eq!(report.schema_version, SCHEMA_VERSION);
        assert_eq!(report.schema_version, 3);
        assert_eq!(report.plugin.id, "malbox.detonation");
        assert_eq!(report.sections.len(), 1);
        let text = String::from_utf8(data).expect("utf-8");
        assert!(text.contains("launch: pid 7"), "{text}");
        assert!(text.contains("\"severity\":\"error\""), "{text}");
        assert!(text.contains("a.exe /x"), "{text}");
        assert!(text.contains("the observation window ran out"), "{text}");
        assert!(
            text.contains("118 s of 120 s, sample still running"),
            "{text}"
        );
    }

    #[test]
    fn plugin_events_are_capped() {
        let mut timeline = Timeline::default();
        for _ in 0..MAX_PLUGIN_EVENTS + 10 {
            timeline.plugin_event("mon", "window.opened");
        }
        let entries = timeline.entries();
        assert_eq!(entries.len(), MAX_PLUGIN_EVENTS + 1);
        assert_eq!(
            entries.last().map(|e| e.1),
            Some("further plugin events not listed")
        );
    }
}
