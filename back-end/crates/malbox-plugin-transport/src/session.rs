//! Detonation session protocol between a host plugin and the daemon.
//!
//! A host plugin that takes part in a detonation sends [`SessionRequest`]s
//! over the reverse IPC channel
//! (`malbox/plugin/{key}/session`) and gets one [`SessionResponse`] per
//! request. Both are JSON-encoded.
//!
//! A final-stage job uses the same channel, outside any detonation, to read
//! the task's reports ([`SessionRequest::ReportIndex`],
//! [`SessionRequest::Report`]).

use malbox_guest::launch::LaunchSpec;
use serde::{Deserialize, Serialize};

/// A request a host plugin sends to the detonation session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SessionRequest {
    /// The plugin has finished its setup and the detonation may proceed.
    Ready,
    /// Ask for the resolved detonation package and spec.
    Plan,
    /// Ask how much of the observation window is left.
    Remaining,
    /// End the observation window.
    Stop,
    /// Reboot the guest.
    Reboot,
    /// Capture the guest screen.
    Screenshot,
    /// Run the resolved detonation package: launch its spec and apply its
    /// rules. Answered with [`SessionResponse::Process`].
    RunPackage,
    /// Launch a process in the guest.
    Launch {
        /// Spec to launch; `None` launches the resolved package spec after
        /// running the package's prepare steps.
        spec: Option<LaunchSpec>,
    },
    /// Run a command in the guest and wait for it.
    Exec {
        /// Command line; `argv[0]` is the program.
        argv: Vec<String>,
        /// How long the command may run, in milliseconds.
        timeout_ms: u64,
    },
    /// Copy a host file into the guest's sample directory.
    PushFile {
        /// Path of the file on the host.
        host_path: String,
        /// File name in the guest.
        guest_name: String,
    },
    /// Wait for the next session event.
    Wait {
        /// Event kinds to wait for; empty means any.
        kinds: Vec<String>,
        /// How long to wait, in milliseconds.
        timeout_ms: u64,
    },
    /// Acknowledge the event with sequence number `seq`.
    Ack {
        /// Sequence number of the acknowledged event.
        seq: u64,
    },
    /// Answer a `launch.request` event: the process was created.
    Launched {
        /// Sequence number of the `launch.request` event.
        request: u64,
        /// Process id in the guest.
        pid: u32,
        /// Whether the process was created suspended.
        suspended: bool,
    },
    /// Answer a `launch.request` event: the launch failed.
    LaunchFailed {
        /// Sequence number of the `launch.request` event.
        request: u64,
        /// Why the launch failed.
        message: String,
    },
    /// Publish an event to the session, with the plugin as its source.
    Emit {
        /// Event kind.
        kind: String,
        /// Event payload.
        data: serde_json::Value,
    },
    /// Add a note to the detonation timeline.
    Note {
        /// Note text.
        text: String,
    },
    /// Kill a process tree in the guest.
    Kill {
        /// Process id of the tree's root.
        pid: u32,
    },
    /// Send GUI input to the guest.
    Input {
        /// Input action.
        action: serde_json::Value,
    },
    /// List the task's visible reports, without content; final-stage jobs
    /// only. Answered with [`SessionResponse::ReportIndex`].
    ReportIndex,
    /// Fetch one full report by its index id; final-stage jobs only.
    /// Answered with [`SessionResponse::Report`].
    Report {
        /// Id from a [`malbox_plugin_core::report::ReportEntry`].
        id: i32,
    },
}

/// The detonation session's answer to one [`SessionRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SessionResponse {
    /// The request was carried out.
    Ok,
    /// Answer to [`SessionRequest::Plan`].
    Plan {
        /// Name of the resolved detonation package.
        package: String,
        /// The resolved launch spec.
        spec: LaunchSpec,
    },
    /// Answer to [`SessionRequest::Launch`] and [`SessionRequest::RunPackage`].
    Process {
        /// Process id in the guest.
        pid: u32,
        /// Program the process was started from.
        image: String,
        /// Whether the process is still suspended.
        suspended: bool,
    },
    /// Answer to [`SessionRequest::Exec`].
    Exec {
        /// Exit code, when the command exited and reported one.
        exit_code: Option<i32>,
        /// Standard output, lossy UTF-8.
        stdout: String,
        /// Standard error, lossy UTF-8.
        stderr: String,
        /// Whether either stream was cut short.
        truncated: bool,
    },
    /// Answer to [`SessionRequest::Wait`].
    Event {
        /// The event, or `None` when the wait timed out.
        event: Option<SessionEvent>,
    },
    /// Answer to [`SessionRequest::Remaining`].
    Remaining {
        /// Milliseconds left in the observation window.
        millis: u64,
    },
    /// Answer to [`SessionRequest::ReportIndex`]; final-stage jobs only.
    ReportIndex {
        /// Every visible report of the task, ordered by artifact then plugin.
        entries: Vec<malbox_plugin_core::report::ReportEntry>,
    },
    /// Answer to [`SessionRequest::Report`]; final-stage jobs only.
    Report {
        /// The stored report, as JSON text, passed through undecoded.
        report: String,
    },
    /// The request was refused or failed.
    Err {
        /// One of `unsupported`, `forbidden`, `stopped`, `timeout`,
        /// `failed`, `invalid`.
        code: String,
        /// Human-readable detail.
        message: String,
    },
}

/// An event published to a detonation session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SessionEvent {
    /// Position of the event in the session's event sequence.
    pub seq: u64,
    /// Event kind, e.g. `sample.created`.
    pub kind: String,
    /// Name of the plugin that published it; `malbox` for the session itself.
    pub source: String,
    /// Event payload.
    pub data: serde_json::Value,
}

impl SessionEvent {
    /// An event at position `seq`, of `kind`, published by `source`.
    pub fn new(
        seq: u64,
        kind: impl Into<String>,
        source: impl Into<String>,
        data: serde_json::Value,
    ) -> Self {
        Self {
            seq,
            kind: kind.into(),
            source: source.into(),
            data,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_tagged_by_snake_case_op() {
        let json = serde_json::to_value(SessionRequest::PushFile {
            host_path: "/h".into(),
            guest_name: "g".into(),
        })
        .expect("encode");
        assert_eq!(
            json,
            serde_json::json!({"op": "push_file", "host_path": "/h", "guest_name": "g"})
        );
        let ready: SessionRequest = serde_json::from_str(r#"{"op":"ready"}"#).expect("decode");
        assert_eq!(ready, SessionRequest::Ready);
    }

    #[test]
    fn responses_are_tagged_by_snake_case_status() {
        let json = serde_json::to_value(SessionResponse::Err {
            code: "stopped".into(),
            message: "m".into(),
        })
        .expect("encode");
        assert_eq!(
            json,
            serde_json::json!({"status": "err", "code": "stopped", "message": "m"})
        );
        let timed_out: SessionResponse =
            serde_json::from_str(r#"{"status":"event","event":null}"#).expect("decode");
        assert_eq!(timed_out, SessionResponse::Event { event: None });
    }
}
