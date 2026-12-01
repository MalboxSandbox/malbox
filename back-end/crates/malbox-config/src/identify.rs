use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Custom file identification rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentifyConfig {
    #[serde(default = "default_rules_dir")]
    /// Directory of YARA rule files (`*.yar`, `*.yara`) whose `type`
    /// metadata names the artifact type for files the built-in
    /// identification leaves as `unknown` or `text/plain`. A missing
    /// directory means no custom rules.
    pub rules_dir: PathBuf,

    #[serde(default = "default_watch")]
    /// Watch `rules_dir` and recompile the rules when a rule file is added,
    /// changed or removed while the daemon runs (the directory is created if
    /// missing); when off, rules are loaded only at startup.
    pub watch: bool,
}

fn default_rules_dir() -> PathBuf {
    directories::ProjectDirs::from("org", "malbox", "malbox").map_or_else(
        || PathBuf::from("/etc/malbox/identify"),
        |dirs| dirs.config_dir().join("identify"),
    )
}

fn default_watch() -> bool {
    true
}

impl Default for IdentifyConfig {
    fn default() -> Self {
        Self {
            rules_dir: default_rules_dir(),
            watch: default_watch(),
        }
    }
}
