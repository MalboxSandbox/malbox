//! What an analysis is missing: data that was cut off, lost or never
//! collected although the job itself completed.

use serde::{Deserialize, Serialize};

enum_with_all! {
    /// What kind of data is missing, and why.
    ///
    /// A code this build does not know reads as [`GapCode::Unknown`], so a
    /// report written by a newer plugin stays readable; `ALL` leaves it out.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    #[non_exhaustive]
    pub enum GapCode {
        /// Work stopped at its time limit; what came after is missing.
        TimeLimit,
        /// Only the first events were evaluated: an event limit was reached.
        EventLimit,
        /// Events were lost before they could be recorded.
        EventsLost,
        /// Files were left out: a limit on their number was reached.
        FileLimit,
        /// Data was cut short or left out: a size limit was reached.
        SizeLimit,
        /// A bundled tool failed; its results are missing.
        ToolFailed,
        /// A tool ended its analysis before the input did, e.g. an emulator
        /// that met something it does not support.
        StoppedEarly,
        /// The monitor failed or was stopped while the sample ran.
        MonitorFailed,
        /// The monitor went quiet while the sample was still running.
        MonitorSilent,
        /// A guest or host plugin of a detonation failed; its results are
        /// missing. Declared by the daemon.
        PluginFailed,
        /// The network capture failed or is incomplete. Declared by the daemon.
        CaptureFailed,
        /// Logs were cut short or not stored: the job's log limit was
        /// reached. Declared by the daemon.
        LogLimit,
    } else
    /// A code newer than this build; the gap's message says what is missing.
    /// Not for declaring gaps.
    #[serde(other)]
    Unknown
}

impl GapCode {
    /// The code as stored and sent on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TimeLimit => "time_limit",
            Self::EventLimit => "event_limit",
            Self::EventsLost => "events_lost",
            Self::FileLimit => "file_limit",
            Self::SizeLimit => "size_limit",
            Self::ToolFailed => "tool_failed",
            Self::StoppedEarly => "stopped_early",
            Self::MonitorFailed => "monitor_failed",
            Self::MonitorSilent => "monitor_silent",
            Self::PluginFailed => "plugin_failed",
            Self::CaptureFailed => "capture_failed",
            Self::LogLimit => "log_limit",
            Self::Unknown => "unknown",
        }
    }
}

/// One thing missing from an otherwise completed analysis.
///
/// Any gap marks the task as incomplete, so declare one only when results a
/// user would expect are missing, and only where the data was lost: a plugin
/// that reads another plugin's incomplete output does not repeat its gap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    /// What kind of data is missing.
    pub code: GapCode,
    /// What is missing, for the user: `"3 uploads were truncated"`.
    pub message: String,
    /// How many items (events, files, runs) are affected, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    /// The setting or plugin parameter that raises the limit, when one does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setting: Option<String>,
    /// Id of the [`ReportSource`](super::ReportSource) it concerns, for a
    /// plugin that bundles several analyzers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Id of the [`Section`](super::Section) the data is missing from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
}

impl Gap {
    /// A gap of kind `code`, described by `message`.
    pub fn new(code: GapCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            count: None,
            setting: None,
            source: None,
            section: None,
        }
    }

    /// Set how many items are affected.
    #[must_use]
    pub fn count(mut self, count: u64) -> Self {
        self.count = Some(count);
        self
    }

    /// Name the setting or plugin parameter that raises the limit.
    #[must_use]
    pub fn setting(mut self, setting: impl Into<String>) -> Self {
        self.setting = Some(setting.into());
        self
    }

    /// Name the report source the gap concerns.
    #[must_use]
    pub fn source(mut self, source: impl Into<String>) -> Self {
        self.source = Some(source.into());
        self
    }

    /// Name the report section the data is missing from.
    #[must_use]
    pub fn section(mut self, section: impl Into<String>) -> Self {
        self.section = Some(section.into());
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_names_match_serde() {
        for code in GapCode::ALL {
            assert_eq!(
                serde_json::to_value(code).expect("serializes"),
                code.as_str()
            );
        }
    }

    #[test]
    fn a_gap_with_a_newer_code_keeps_its_message() {
        let gap: Gap = serde_json::from_str(r#"{"code":"disk_melted","message":"3 files lost"}"#)
            .expect("a newer code does not fail the report");
        assert_eq!(gap, Gap::new(GapCode::Unknown, "3 files lost"));
        assert_eq!(
            serde_json::to_value(GapCode::Unknown).expect("serializes"),
            GapCode::Unknown.as_str()
        );
        assert!(!GapCode::ALL.contains(&GapCode::Unknown));
    }
}
