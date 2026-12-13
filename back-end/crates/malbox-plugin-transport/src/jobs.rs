//! Jobs a plugin implements on top of receiving events, and how a plugin
//! reports them to the daemon.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// A job a plugin implements on top of receiving events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PluginJob {
    /// Analyze one artifact per task.
    AnalyzeArtifact,
    /// Run a whole detonation.
    RunDetonation,
    /// Create the sample process in the guest.
    CreateProcess,
}

impl PluginJob {
    /// The job's `snake_case` name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AnalyzeArtifact => "analyze_artifact",
            Self::RunDetonation => "run_detonation",
            Self::CreateProcess => "create_process",
        }
    }
}

impl std::fmt::Display for PluginJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for PluginJob {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "analyze_artifact" => Ok(Self::AnalyzeArtifact),
            "run_detonation" => Ok(Self::RunDetonation),
            "create_process" => Ok(Self::CreateProcess),
            _ => Err(format!("unknown plugin job '{s}'")),
        }
    }
}

/// What `<plugin> --describe` prints and what a guest's READY message carries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PluginJobs {
    /// The jobs the plugin implements.
    #[serde(default)]
    pub jobs: BTreeSet<PluginJob>,
}

impl PluginJobs {
    /// A description listing `jobs`.
    pub fn new(jobs: BTreeSet<PluginJob>) -> Self {
        Self { jobs }
    }
}

/// Argument that makes a host plugin print its [`PluginJobs`] as one JSON
/// line and exit 0.
pub const DESCRIBE_FLAG: &str = "--describe";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jobs_serialize_as_snake_case_names() {
        let jobs = PluginJobs::new(BTreeSet::from([
            PluginJob::AnalyzeArtifact,
            PluginJob::RunDetonation,
        ]));
        assert_eq!(
            serde_json::to_string(&jobs).expect("encode"),
            r#"{"jobs":["analyze_artifact","run_detonation"]}"#
        );
        let empty: PluginJobs = serde_json::from_str("{}").expect("decode");
        assert!(empty.jobs.is_empty());
    }

    #[test]
    fn names_round_trip() {
        for job in [
            PluginJob::AnalyzeArtifact,
            PluginJob::RunDetonation,
            PluginJob::CreateProcess,
        ] {
            assert_eq!(job.as_str().parse::<PluginJob>(), Ok(job));
        }
        assert_eq!(
            "monitor".parse::<PluginJob>(),
            Err("unknown plugin job 'monitor'".to_owned())
        );
    }
}
