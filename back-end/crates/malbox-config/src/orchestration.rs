use std::collections::HashSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::machines::Arch;
use crate::types::Platform;

/// Profile name of the job emitted for `detonate = always` when nothing
/// matches; the detonation executor fails it as unserviceable.
pub const UNMATCHED_PROFILE: &str = "unmatched";

/// Profile name of a detonation built from the submission's explicit
/// platform / snapshot / machine.
pub const SUBMISSION_PROFILE: &str = "submission";

/// Limits and policies for the analysis orchestrator.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OrchestrationConfig {
    /// Maximum artifact derivation depth below the submitted sample.
    pub max_depth: u32,
    /// Analysed artifacts per task.
    pub max_artifacts: u32,
    /// Artifacts (any kind) one job may emit.
    pub max_artifacts_per_job: u32,
    /// Detonations (VM runs) allowed per task.
    pub max_detonations: u32,
    /// Total bytes of artifacts stored per task.
    pub max_total_bytes: u64,
    /// Bytes of logs stored per job run, plugin-pushed logs and guest log
    /// streams together. A log that does not fit is truncated, later ones
    /// are dropped.
    pub max_job_log_bytes: u64,
    /// Larger artifacts are kept but not analysed.
    pub max_file_size: u64,
    /// Archive siblings staged next to a detonated member, at most.
    pub detonation_companion_max_files: u32,
    /// Total bytes of archive siblings staged next to a detonated member, at most.
    pub detonation_companion_max_bytes: u64,
    /// Wall-clock budget for a whole task, in seconds.
    pub task_deadline_secs: u64,
    /// Wall-clock budget for analysing one artifact, in seconds.
    pub max_artifact_time_secs: u64,
    /// Interval between checks for stalled jobs, in seconds.
    pub stall_check_secs: u64,
    /// Attempts per job before it is marked failed.
    pub max_attempts: u32,
    /// Multiplied by the attempt number.
    pub retry_backoff_secs: u64,
    /// Monitored-key re-runs per job.
    pub max_reruns: u32,
    /// Concurrently running host jobs, daemon-wide.
    pub host_concurrency: u32,
    /// Concurrently running jobs within a single task.
    pub max_running_jobs_per_task: u32,
    /// VMs that may boot at the same time, daemon-wide.
    pub max_concurrent_vm_boots: u32,
    /// How long to collect static results before deciding on detonation, in seconds.
    pub detonation_decision_window_secs: u64,
    /// Lifetime of cached analysis results, in seconds.
    pub cache_ttl_secs: u64,
    /// Lifetime of cached empty analysis results, in seconds.
    pub empty_result_cache_ttl_secs: u64,
    /// Seconds every process of the sample must have been gone before a
    /// detonation ends ahead of its time limit; 0 always observes for the
    /// whole time.
    pub sample_exit_grace_secs: u64,
    /// Days an indicator no task, lookup or relation refers to is kept; 0
    /// keeps them forever.
    pub indicator_retention_days: u32,
    /// Rules mapping artifact types to detonation environments.
    pub detonation_profiles: Vec<DetonationProfileConfig>,
    /// Who creates the sample process when no plugin listed for the
    /// detonation does: `malbox.agent` (the guest agent) or `malbox.exec`.
    pub create_process: String,
    /// Directory of operator detonation packages, `<dir>/<platform>/<name>.toml`.
    pub packages_dir: PathBuf,
}

impl Default for OrchestrationConfig {
    fn default() -> Self {
        Self {
            max_depth: 6,
            max_artifacts: 500,
            max_artifacts_per_job: 1000,
            max_detonations: 3,
            max_total_bytes: 2_147_483_648,
            max_job_log_bytes: 64 << 20,
            max_file_size: 104_857_600,
            detonation_companion_max_files: 64,
            detonation_companion_max_bytes: 268_435_456,
            task_deadline_secs: 7200,
            max_artifact_time_secs: 1800,
            stall_check_secs: 600,
            max_attempts: 3,
            retry_backoff_secs: 10,
            max_reruns: 2,
            host_concurrency: 4,
            max_running_jobs_per_task: 8,
            max_concurrent_vm_boots: 2,
            detonation_decision_window_secs: 60,
            cache_ttl_secs: 604_800,
            empty_result_cache_ttl_secs: 86_400,
            sample_exit_grace_secs: 30,
            indicator_retention_days: 180,
            detonation_profiles: Vec::new(),
            create_process: "malbox.agent".to_string(),
            packages_dir: default_packages_dir(),
        }
    }
}

/// Rule selecting the environment an artifact type is detonated in.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetonationProfileConfig {
    /// Unique profile name; `unmatched` and `submission` are reserved.
    pub name: String,
    /// Regex over `artifact_type`, anchored as `^(?:expr)$`.
    pub accepts: String,
    /// Guest platform the detonation runs on.
    pub platform: Platform,
    /// Snapshot name; `None` = the machine's active snapshot.
    #[serde(default)]
    pub snapshot: Option<String>,
    #[serde(default)]
    /// Required machine architecture; `None` accepts any.
    pub arch: Option<Arch>,
    /// All must be present on the machine.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Empty = every guest plugin in the chosen snapshot.
    #[serde(default)]
    pub guest_plugins: Vec<String>,
    #[serde(default = "default_profile_timeout")]
    /// Detonation time limit in seconds; defaults to 300.
    pub timeout_secs: u64,
    /// Plugins taking part in this profile's detonations: host plugins,
    /// helper guest plugins, or `malbox.agent` / `malbox.exec` to choose who
    /// creates the sample process.
    #[serde(default)]
    pub plugins: Vec<String>,
    /// Network route of this profile's detonations; `None` uses
    /// `[network] default_route`.
    #[serde(default)]
    pub route: Option<String>,
}

fn default_packages_dir() -> PathBuf {
    directories::ProjectDirs::from("org", "malbox", "malbox").map_or_else(
        || PathBuf::from("/etc/malbox/packages"),
        |dirs| dirs.config_dir().join("packages"),
    )
}

fn default_profile_timeout() -> u64 {
    300
}

fn invalid(field: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::InvalidValue {
        field: field.into(),
        message: message.into(),
    }
}

/// Checks orchestration limits and detonation profiles for consistency.
///
/// # Errors
///
/// Returns [`ConfigError::InvalidValue`] when `create_process` names no built-in process creator, a concurrency/attempt limit is zero, a
/// profile uses a reserved or duplicate name, has a zero timeout, or an invalid regex.
pub fn validate_orchestration(cfg: &OrchestrationConfig) -> Result<(), ConfigError> {
    for (field, value) in [
        ("orchestration.max_attempts", cfg.max_attempts),
        ("orchestration.host_concurrency", cfg.host_concurrency),
        (
            "orchestration.max_concurrent_vm_boots",
            cfg.max_concurrent_vm_boots,
        ),
        (
            "orchestration.max_running_jobs_per_task",
            cfg.max_running_jobs_per_task,
        ),
    ] {
        if value < 1 {
            return Err(invalid(field, "must be at least 1"));
        }
    }
    if !matches!(cfg.create_process.as_str(), "malbox.agent" | "malbox.exec") {
        return Err(invalid(
            "orchestration.create_process",
            "must be malbox.agent or malbox.exec",
        ));
    }
    let mut seen = HashSet::new();
    for p in &cfg.detonation_profiles {
        if p.name == UNMATCHED_PROFILE || p.name == SUBMISSION_PROFILE {
            return Err(invalid(
                format!("orchestration.detonation_profiles.{}.name", p.name),
                "name is reserved",
            ));
        }
        if !seen.insert(p.name.as_str()) {
            return Err(invalid(
                "orchestration.detonation_profiles",
                format!("duplicate profile name '{}'", p.name),
            ));
        }
        if p.timeout_secs == 0 {
            return Err(invalid(
                format!("orchestration.detonation_profiles.{}.timeout_secs", p.name),
                "must be at least 1",
            ));
        }
        regex::Regex::new(&format!("^(?:{})$", p.accepts)).map_err(|e| {
            invalid(
                format!("orchestration.detonation_profiles.{}.accepts", p.name),
                e.to_string(),
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str, accepts: &str) -> DetonationProfileConfig {
        DetonationProfileConfig {
            name: name.into(),
            accepts: accepts.into(),
            platform: Platform::Windows,
            snapshot: None,
            arch: None,
            tags: vec![],
            guest_plugins: vec![],
            timeout_secs: 300,
            plugins: vec![],
            route: None,
        }
    }

    #[test]
    fn default_is_valid() {
        validate_orchestration(&OrchestrationConfig::default()).unwrap();
    }

    #[test]
    fn rejects_duplicate_profiles() {
        let cfg = OrchestrationConfig {
            detonation_profiles: vec![profile("a", ".*"), profile("a", ".*")],
            ..Default::default()
        };
        assert!(validate_orchestration(&cfg).is_err());
    }

    #[test]
    fn rejects_bad_regex() {
        let cfg = OrchestrationConfig {
            detonation_profiles: vec![profile("a", "(")],
            ..Default::default()
        };
        assert!(validate_orchestration(&cfg).is_err());
    }

    #[test]
    fn rejects_reserved_profile_names() {
        for name in [UNMATCHED_PROFILE, SUBMISSION_PROFILE] {
            let cfg = OrchestrationConfig {
                detonation_profiles: vec![profile(name, ".*")],
                ..Default::default()
            };
            assert!(validate_orchestration(&cfg).is_err());
        }
    }

    #[test]
    fn rejects_zero_profile_timeout() {
        let mut p = profile("a", ".*");
        p.timeout_secs = 0;
        let cfg = OrchestrationConfig {
            detonation_profiles: vec![p],
            ..Default::default()
        };
        assert!(validate_orchestration(&cfg).is_err());
    }

    #[test]
    fn rejects_zero_values() {
        let zeroed: [fn(&mut OrchestrationConfig); 4] = [
            |c| c.max_attempts = 0,
            |c| c.host_concurrency = 0,
            |c| c.max_concurrent_vm_boots = 0,
            |c| c.max_running_jobs_per_task = 0,
        ];
        for f in zeroed {
            let mut cfg = OrchestrationConfig::default();
            f(&mut cfg);
            assert!(validate_orchestration(&cfg).is_err());
        }
    }

    #[test]
    fn partial_section_uses_defaults() {
        let cfg: OrchestrationConfig = toml::from_str(
            r#"
max_depth = 3
[[detonation_profiles]]
name = "win"
accepts = "executable/windows/.*"
platform = "windows"
"#,
        )
        .unwrap();
        assert_eq!(cfg.max_depth, 3);
        assert_eq!(cfg.max_artifacts, 500);
        assert_eq!(cfg.detonation_profiles[0].timeout_secs, 300);
        validate_orchestration(&cfg).unwrap();
    }

    #[test]
    fn rejects_unknown_create_process() {
        assert_eq!(
            OrchestrationConfig::default().create_process,
            "malbox.agent"
        );
        for creator in ["auto", "", "clicker"] {
            let cfg = OrchestrationConfig {
                create_process: creator.into(),
                ..Default::default()
            };
            assert!(validate_orchestration(&cfg).is_err(), "{creator:?}");
        }
        let cfg = OrchestrationConfig {
            create_process: "malbox.exec".into(),
            ..Default::default()
        };
        validate_orchestration(&cfg).unwrap();
    }

    #[test]
    fn profile_plugins_parse() {
        let cfg: OrchestrationConfig = toml::from_str(
            r#"
create_process = "malbox.exec"
packages_dir = "/srv/packages"
[[detonation_profiles]]
name = "win"
accepts = ".*"
platform = "windows"
plugins = ["clicker", "net"]
"#,
        )
        .unwrap();
        assert_eq!(cfg.packages_dir, PathBuf::from("/srv/packages"));
        assert_eq!(cfg.create_process, "malbox.exec");
        assert_eq!(cfg.detonation_profiles[0].plugins, ["clicker", "net"]);

        let old = toml::from_str::<OrchestrationConfig>(
            r#"
[[detonation_profiles]]
name = "win"
accepts = ".*"
platform = "windows"
monitors = []
"#,
        )
        .expect_err("monitors is gone")
        .to_string();
        assert!(old.contains("unknown field"), "{old}");
    }

    #[test]
    fn rejects_unknown_key() {
        assert!(toml::from_str::<OrchestrationConfig>("bogus = 1").is_err());
    }
}
