//! Why analysis work ended the way it did, as fixed codes: job failures,
//! skips and cancels, dropped artifacts and ended detonations.

use malbox_plugin_core::failure::FailureCode;
use malbox_plugin_core::report::Gap;
use serde::{Deserialize, Serialize};

/// Declares an enum mirroring a Postgres enum, with its wire names.
macro_rules! outcome_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident as $pg:literal {
            $($(#[$variant_meta:meta])* $variant:ident => $wire:literal,)+
        }
    ) => {
        $(#[$meta])*
        #[derive(
            sqlx::Type, Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize,
            Deserialize, utoipa::ToSchema,
        )]
        #[sqlx(type_name = $pg, rename_all = "snake_case")]
        #[serde(rename_all = "snake_case")]
        #[expect(
            clippy::exhaustive_enums,
            reason = "mirrors a Postgres enum; matched exhaustively by malbox-scheduler"
        )]
        pub enum $name {
            $($(#[$variant_meta])* $variant,)+
        }

        impl $name {
            /// Every variant, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// Wire name, matching the Postgres enum label.
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire,)+
                }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

outcome_enum! {
    /// Why a job failed.
    pub enum ErrorCode as "job_error_code" {
        /// The plugin failed without saying which kind of failure it is.
        PluginError => "plugin_error",
        /// A setting, secret or asset the plugin needs is missing or invalid.
        Configuration => "configuration",
        /// The input is damaged or malformed.
        InvalidInput => "invalid_input",
        /// The input is of a kind the plugin does not handle.
        UnsupportedInput => "unsupported_input",
        /// A tool the plugin runs failed.
        ToolFailed => "tool_failed",
        /// A tool the plugin runs did not finish in the time it was given.
        ToolTimeout => "tool_timeout",
        /// The plugin ran out of memory, disk or another resource.
        ResourceLimit => "resource_limit",
        /// A service the plugin depends on did not answer.
        Unavailable => "unavailable",
        /// The job exceeded its time limit and was stopped.
        Timeout => "timeout",
        /// The plugin's process exited or disconnected during the job.
        PluginCrashed => "plugin_crashed",
        /// No instance of the plugin became free or healthy in time.
        PluginNotReady => "plugin_not_ready",
        /// The plugin is not installed or cannot be loaded.
        PluginMissing => "plugin_missing",
        /// The plugin was built for a plugin API this daemon does not support.
        PluginIncompatible => "plugin_incompatible",
        /// The plugin broke a rule of the daemon, e.g. an output limit.
        ProtocolViolation => "protocol_violation",
        /// The plugin's report could not be read.
        InvalidReport => "invalid_report",
        /// The plugin's parameters changed after the task was submitted.
        ParamsChanged => "params_changed",
        /// No configured machine can run the detonation.
        NoMachine => "no_machine",
        /// Every machine that can run the detonation is out of service.
        MachineUnavailable => "machine_unavailable",
        /// No detonation profile matches the artifact.
        NoProfile => "no_profile",
        /// The machine's snapshot lacks what the detonation needs.
        SnapshotInvalid => "snapshot_invalid",
        /// The machine became unusable during the detonation.
        MachineLost => "machine_lost",
        /// The sample could not be started.
        LaunchFailed => "launch_failed",
        /// The daemon stopped while the job was running.
        Interrupted => "interrupted",
        /// The daemon failed to run the job or to store its results.
        Internal => "internal",
    }
}

impl ErrorCode {
    /// Whether running the job again may succeed.
    #[must_use]
    pub fn is_retryable(self) -> bool {
        match self {
            Self::Unavailable
            | Self::Timeout
            | Self::PluginCrashed
            | Self::PluginNotReady
            | Self::MachineLost
            | Self::Interrupted
            | Self::Internal => true,
            Self::PluginError
            | Self::Configuration
            | Self::InvalidInput
            | Self::UnsupportedInput
            | Self::ToolFailed
            | Self::ToolTimeout
            | Self::ResourceLimit
            | Self::PluginMissing
            | Self::PluginIncompatible
            | Self::ProtocolViolation
            | Self::InvalidReport
            | Self::ParamsChanged
            | Self::NoMachine
            | Self::MachineUnavailable
            | Self::NoProfile
            | Self::SnapshotInvalid
            | Self::LaunchFailed => false,
        }
    }
}

impl From<FailureCode> for ErrorCode {
    fn from(code: FailureCode) -> Self {
        match code {
            FailureCode::Configuration => Self::Configuration,
            FailureCode::InvalidInput => Self::InvalidInput,
            FailureCode::UnsupportedInput => Self::UnsupportedInput,
            FailureCode::ToolFailed => Self::ToolFailed,
            FailureCode::ToolTimeout => Self::ToolTimeout,
            FailureCode::ResourceLimit => Self::ResourceLimit,
            FailureCode::Unavailable => Self::Unavailable,
            // `PluginError`; the test below catches a code missing above.
            _ => Self::PluginError,
        }
    }
}

outcome_enum! {
    /// Why a job was closed without running.
    pub enum SkipReason as "job_skip_reason" {
        /// A plugin of an earlier stage asked to stop analysing the artifact.
        DroppedByPlugin => "dropped_by_plugin",
        /// The archive's members are detonated instead of the archive.
        MembersDetonated => "members_detonated",
        /// The task used up its detonations (`max_detonations`).
        DetonationBudget => "detonation_budget",
        /// Too little time was left before the task deadline.
        NotEnoughTime => "not_enough_time",
        /// The task did not complete, so its connectors did not run.
        TaskIncomplete => "task_incomplete",
        /// The artifact has no indicator the connector handles.
        NoIndicators => "no_indicators",
    }
}

impl SkipReason {
    /// Whether a limit closed the job, leaving its results missing, rather
    /// than there being nothing for it to do.
    #[must_use]
    pub fn is_limit(self) -> bool {
        self.setting().is_some()
    }

    /// The setting that raises the limit, for a skip by a limit.
    #[must_use]
    pub fn setting(self) -> Option<&'static str> {
        match self {
            Self::DetonationBudget => Some("max_detonations"),
            Self::NotEnoughTime => Some("task_deadline_secs"),
            Self::DroppedByPlugin
            | Self::MembersDetonated
            | Self::TaskIncomplete
            | Self::NoIndicators => None,
        }
    }
}

outcome_enum! {
    /// What canceled an artifact or a job.
    pub enum CancelCause as "cancel_cause" {
        /// The user canceled it.
        User => "user",
        /// The user canceled the task.
        TaskCanceled => "task_canceled",
        /// Every parent of the artifact was canceled.
        ParentCanceled => "parent_canceled",
        /// The task deadline passed.
        TaskDeadline => "task_deadline",
        /// The artifact's time budget ran out.
        ArtifactDeadline => "artifact_deadline",
    }
}

impl CancelCause {
    /// The setting that raises the time limit, for a cancel by a limit.
    #[must_use]
    pub fn setting(self) -> Option<&'static str> {
        match self {
            Self::TaskDeadline => Some("task_deadline_secs"),
            Self::ArtifactDeadline => Some("max_artifact_time_secs"),
            Self::User | Self::TaskCanceled | Self::ParentCanceled => None,
        }
    }
}

outcome_enum! {
    /// Why an artifact was kept without being analysed, or not stored.
    pub enum DropReason as "artifact_drop_reason" {
        /// It exceeds `max_file_size`.
        TooLarge => "too_large",
        /// It is nested deeper than `max_depth`.
        MaxDepth => "max_depth",
        /// The task already analyses `max_artifacts` artifacts.
        MaxArtifacts => "max_artifacts",
        /// The task already stores `max_total_bytes`.
        MaxTotalBytes => "max_total_bytes",
        /// An artifact rule of the submission discarded it.
        Discarded => "discarded",
    }
}

impl DropReason {
    /// The setting that raises the limit; `None` when the submitter chose
    /// to drop the artifact.
    #[must_use]
    pub fn setting(self) -> Option<&'static str> {
        match self {
            Self::TooLarge => Some("max_file_size"),
            Self::MaxDepth => Some("max_depth"),
            Self::MaxArtifacts => Some("max_artifacts"),
            Self::MaxTotalBytes => Some("max_total_bytes"),
            Self::Discarded => None,
        }
    }
}

/// A [`Gap`] of a job's run and the plugin it comes from: a detonation runs
/// several.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobGap {
    /// Plugin whose results are incomplete.
    pub plugin: String,
    /// What is missing.
    #[serde(flatten)]
    pub gap: Gap,
}

/// Why a detonation stopped observing the sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(
    clippy::exhaustive_enums,
    reason = "stored and shown by the daemon; matched exhaustively by malbox-scheduler"
)]
pub enum StopReason {
    /// The observation window ran out.
    Timeout,
    /// Every process of the sample had exited.
    SampleExited,
    /// A rule of the detonation package ended it.
    Rule,
    /// The plugin running the detonation ended it.
    RunnerEnded,
    /// The sample could not be started.
    LaunchFailed,
    /// The guest did not come back from a reboot.
    RebootFailed,
    /// The job was canceled.
    Canceled,
    /// The session failed.
    Failed,
}

impl StopReason {
    /// Wire name, as serialized.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::SampleExited => "sample_exited",
            Self::Rule => "rule",
            Self::RunnerEnded => "runner_ended",
            Self::LaunchFailed => "launch_failed",
            Self::RebootFailed => "reboot_failed",
            Self::Canceled => "canceled",
            Self::Failed => "failed",
        }
    }
}

/// How a detonation's observation ended (`jobs.detonation_end`). A fact
/// about the run, not a gap: many samples never exit on their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DetonationEnd {
    /// Why it ended.
    pub reason: StopReason,
    /// Seconds the sample was observed; 0 when it never started.
    pub observed_secs: u64,
    /// Length of the observation window, in seconds.
    pub window_secs: u64,
    /// Whether a process of the sample was still running at the end; `None`
    /// when that is not known, e.g. when only programs were that the sample
    /// may have had the system start.
    pub sample_running: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(value: impl Serialize) -> String {
        match serde_json::to_value(value) {
            Ok(serde_json::Value::String(s)) => s,
            other => panic!("expected a string, got {other:?}"),
        }
    }

    #[test]
    fn wire_names_match_serde() {
        for c in ErrorCode::ALL {
            assert_eq!(wire(c), c.as_str());
        }
        for c in SkipReason::ALL {
            assert_eq!(wire(c), c.as_str());
        }
        for c in CancelCause::ALL {
            assert_eq!(wire(c), c.as_str());
        }
        for c in DropReason::ALL {
            assert_eq!(wire(c), c.as_str());
        }
    }

    #[test]
    fn plugin_codes_keep_their_name() {
        for &code in FailureCode::ALL {
            assert_eq!(ErrorCode::from(code).as_str(), code.as_str());
        }
    }
}
