use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// File identification sources.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentifyConfig {
    #[serde(default = "default_dir")]
    /// Directory of user identification sources: `identify.toml` (mapping
    /// rows, label maps, types, disabled stock rules), `rules/*.yar|*.yara`
    /// (YARA rules) and `magic/*.magic` (libmagic rules). Missing files mean
    /// only the stock sources apply.
    pub dir: PathBuf,

    #[serde(default = "default_watch")]
    /// Watch `dir` and reload the sources when one is added, changed or
    /// removed while the daemon runs (the directory is created if missing);
    /// when off, sources change only through the API or a restart.
    pub watch: bool,
}

fn default_dir() -> PathBuf {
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
            dir: default_dir(),
            watch: default_watch(),
        }
    }
}
