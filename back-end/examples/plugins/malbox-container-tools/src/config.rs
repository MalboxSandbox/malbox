//! `tools.toml` settings and the per-tool files beside it.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use malbox_plugin_core::data::DatasetConfig;
use regex::Regex;
use serde::Deserialize;
use tracing::{error, warn};

use crate::output::{self, JqFilter};
use crate::placeholder::{Placeholder, placeholders};

/// Plugin-wide settings file inside the tools directory.
pub(crate) const SETTINGS_FILE: &str = "tools.toml";

/// How long a tool's container lives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Lifetime {
    /// A fresh container per task.
    #[default]
    Task,
    /// One container per plugin instance, reused across tasks.
    ///
    /// Tasks share the container: the whole `/in` and `/out` mounts are
    /// visible to every run in it, so a process one task leaves behind can
    /// read the samples of later and concurrent tasks. Use `task` when tasks
    /// must stay isolated from each other.
    Persistent,
}

/// `tools.toml`: defaults for every tool.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    /// Engine socket; defaults to the rootless Podman socket.
    #[serde(default)]
    pub(crate) socket: Option<String>,
    /// OCI runtime, e.g. `"runsc"`.
    #[serde(default)]
    pub(crate) runtime: Option<String>,
    /// Memory limit per container in MiB.
    #[serde(default = "default_memory_mb")]
    pub(crate) memory_mb: u32,
    /// CPU limit per container.
    #[serde(default = "default_cpus")]
    pub(crate) cpus: u32,
    /// Process limit per container.
    #[serde(default = "default_pids")]
    pub(crate) pids: u32,
    /// `/tmp` size per container in MiB.
    #[serde(default = "default_tmp_mb")]
    pub(crate) tmp_mb: u32,
    /// Disk cap of one run's `/out`, in MiB.
    #[serde(default = "default_max_out_mb")]
    pub(crate) max_out_mb: u64,
    /// Default container lifetime.
    #[serde(default)]
    pub(crate) lifetime: Lifetime,
}

fn default_memory_mb() -> u32 {
    1024
}

fn default_cpus() -> u32 {
    2
}

fn default_pids() -> u32 {
    128
}

fn default_tmp_mb() -> u32 {
    512
}

fn default_max_out_mb() -> u64 {
    1024
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            socket: None,
            runtime: None,
            memory_mb: default_memory_mb(),
            cpus: default_cpus(),
            pids: default_pids(),
            tmp_mb: default_tmp_mb(),
            max_out_mb: default_max_out_mb(),
            lifetime: Lifetime::default(),
        }
    }
}

/// `<dir>/tools.toml`, or the defaults when it does not exist.
pub(crate) fn load_settings(dir: &Path) -> Result<Settings, String> {
    let path = dir.join(SETTINGS_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => toml::from_str(&text).map_err(|e| format!("invalid {}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(e) => Err(format!("invalid {}: {e}", path.display())),
    }
}

/// Where a tool's result is read from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum OutputSource {
    /// The tool's stdout.
    #[default]
    Stdout,
    /// A file the tool writes below `{out}`.
    File,
}

/// How a tool's result bytes are interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum OutputFormat {
    /// A malbox report.
    Report,
    /// Any JSON document; a report after `filter`.
    Json,
    /// Plain text.
    Text,
}

/// `output`: source and format of a tool's result.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OutputConfig {
    #[serde(default)]
    pub(crate) from: OutputSource,
    /// Result file for `from = "file"`, starting with `{out}/`.
    #[serde(default)]
    pub(crate) path: Option<String>,
    pub(crate) format: OutputFormat,
    /// jq program turning JSON output into a report, relative to the tools
    /// directory.
    #[serde(default)]
    pub(crate) filter: Option<PathBuf>,
}

/// `ready`: readiness probe of a tool server.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadyConfig {
    /// Command that exits 0 once the server is ready.
    pub(crate) command: Vec<String>,
    /// How long the server may take to become ready.
    #[serde(default = "default_ready_timeout")]
    pub(crate) timeout_secs: u64,
}

fn default_ready_timeout() -> u64 {
    60
}

/// One `<name>.toml` tool file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ToolFile {
    /// Registry image reference (`localhost/…` images must exist).
    pub(crate) image: String,
    /// Artifact types the tool runs on, anchored like routing.
    pub(crate) accepts: String,
    /// Artifact types the tool skips.
    #[serde(default)]
    pub(crate) rejects: Option<String>,
    /// Command run per task.
    pub(crate) command: Vec<String>,
    /// Exit codes that count as success.
    #[serde(default = "default_success")]
    pub(crate) success_exit_codes: Vec<i32>,
    pub(crate) output: OutputConfig,
    /// Directory below `{out}` whose files become extracted artifacts.
    #[serde(default)]
    pub(crate) artifacts: Option<String>,
    /// Wall-clock limit of one run.
    #[serde(default = "default_timeout")]
    pub(crate) timeout_secs: u64,
    /// Container lifetime; defaults to the settings'.
    #[serde(default)]
    pub(crate) lifetime: Option<Lifetime>,
    #[serde(default)]
    pub(crate) memory_mb: Option<u32>,
    #[serde(default)]
    pub(crate) cpus: Option<u32>,
    #[serde(default)]
    pub(crate) pids: Option<u32>,
    #[serde(default)]
    pub(crate) tmp_mb: Option<u32>,
    /// Cap on stdout (and on a result file).
    #[serde(default = "default_max_stdout")]
    pub(crate) max_stdout_bytes: u64,
    /// Long-running server started in a persistent container.
    #[serde(default)]
    pub(crate) server: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) ready: Option<ReadyConfig>,
    /// Datasets mounted read-only at `/data/<name>`.
    #[serde(default)]
    pub(crate) data: BTreeMap<String, DatasetConfig>,
}

fn default_success() -> Vec<i32> {
    vec![0]
}

fn default_timeout() -> u64 {
    300
}

fn default_max_stdout() -> u64 {
    64 * 1024 * 1024
}

/// A validated tool.
pub(crate) struct Tool {
    pub(crate) name: String,
    pub(crate) file: ToolFile,
    accepts: Regex,
    rejects: Option<Regex>,
    /// Compiled `output.filter`.
    pub(crate) filter: Option<JqFilter>,
    /// Effective container lifetime.
    pub(crate) lifetime: Lifetime,
}

impl Tool {
    /// Whether the tool runs on artifacts of `artifact_type`.
    pub(crate) fn matches(&self, artifact_type: &str) -> bool {
        self.accepts.is_match(artifact_type)
            && !self
                .rejects
                .as_ref()
                .is_some_and(|r| r.is_match(artifact_type))
    }
}

/// Every valid tool file in `dir`, in name order. Invalid files are logged
/// and skipped.
pub(crate) fn load_tools(dir: &Path, settings: &Settings) -> Vec<Tool> {
    let mut files: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.extension().is_some_and(|ext| ext == "toml")
                    && p.file_name().is_some_and(|n| n != SETTINGS_FILE)
            })
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            error!(dir = %dir.display(), error = %e, "cannot read the tools directory");
            Vec::new()
        }
    };
    files.sort();
    let tools: Vec<Tool> = files
        .iter()
        .filter_map(|path| {
            let name = path
                .file_stem()
                .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
            match load_tool(&name, path, settings, dir) {
                Ok(tool) => Some(tool),
                Err(reason) => {
                    error!(tool = %name, file = %path.display(), %reason, "invalid tool file; skipped");
                    None
                }
            }
        })
        .collect();
    if tools.is_empty() {
        warn!("no tools configured in {}", dir.display());
    }
    tools
}

fn load_tool(name: &str, path: &Path, settings: &Settings, dir: &Path) -> Result<Tool, String> {
    if !valid_name(name) {
        return Err("tool file name must match [A-Za-z0-9_-]+.toml".into());
    }
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let file: ToolFile = toml::from_str(&text).map_err(|e| e.to_string())?;
    validate(name, file, settings, dir)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Check `file` and compile its patterns and filter (read from `dir`).
pub(crate) fn validate(
    name: &str,
    file: ToolFile,
    settings: &Settings,
    dir: &Path,
) -> Result<Tool, String> {
    if file.command.is_empty() {
        return Err("command must not be empty".into());
    }
    check_placeholders(&file)?;
    if file.success_exit_codes.is_empty() {
        return Err("success_exit_codes must not be empty".into());
    }
    let output = &file.output;
    match output.from {
        OutputSource::File
            if !output
                .path
                .as_deref()
                .is_some_and(|p| p.starts_with("{out}/")) =>
        {
            return Err("output.from = \"file\" needs a path starting with \"{out}/\"".into());
        }
        OutputSource::Stdout if output.path.is_some() => {
            return Err("output.path is only valid with from = \"file\"".into());
        }
        _ => {}
    }
    if let Some(filter) = &output.filter {
        if output.format != OutputFormat::Json {
            return Err("output.filter is only valid with format = \"json\"".into());
        }
        if !is_relative_inside(filter) {
            return Err("output.filter must be a relative path inside the tools directory".into());
        }
    }
    if let Some(artifacts) = &file.artifacts
        && artifacts != "{out}"
        && !artifacts.starts_with("{out}/")
    {
        return Err("artifacts must be \"{out}\" or start with \"{out}/\"".into());
    }
    if file.server.is_some() != file.ready.is_some() {
        return Err("server and ready must be set together".into());
    }
    let lifetime = file.lifetime.unwrap_or(settings.lifetime);
    if file.server.is_some() && lifetime != Lifetime::Persistent {
        return Err("server needs lifetime = \"persistent\"".into());
    }
    let accepts =
        anchored(&file.accepts).map_err(|e| format!("accepts is not a valid regex: {e}"))?;
    let rejects = file
        .rejects
        .as_deref()
        .map(anchored)
        .transpose()
        .map_err(|e| format!("rejects is not a valid regex: {e}"))?;
    let limits = [
        ("timeout_secs", Some(file.timeout_secs)),
        ("memory_mb", file.memory_mb.map(u64::from)),
        ("cpus", file.cpus.map(u64::from)),
        ("pids", file.pids.map(u64::from)),
        ("tmp_mb", file.tmp_mb.map(u64::from)),
    ];
    if let Some((field, _)) = limits.iter().find(|(_, v)| *v == Some(0)) {
        return Err(format!("{field} must be at least 1"));
    }
    check_datasets(&file.data)?;
    let filter = match &output.filter {
        Some(rel) => {
            let code = std::fs::read_to_string(dir.join(rel))
                .map_err(|e| format!("output.filter: {e}"))?;
            Some(output::compile_filter(&code).map_err(|e| format!("output.filter: {e}"))?)
        }
        None => None,
    };
    Ok(Tool {
        name: name.to_owned(),
        file,
        accepts,
        rejects,
        filter,
        lifetime,
    })
}

/// Every placeholder names an available value: datasets must be declared,
/// and servers and readiness probes only see datasets.
fn check_placeholders(file: &ToolFile) -> Result<(), String> {
    let args = file
        .command
        .iter()
        .map(|a| ("command", a))
        .chain(file.output.path.iter().map(|a| ("output.path", a)))
        .chain(file.artifacts.iter().map(|a| ("artifacts", a)))
        .chain(file.server.iter().flatten().map(|a| ("server", a)))
        .chain(
            file.ready
                .iter()
                .flat_map(|r| r.command.iter())
                .map(|a| ("ready.command", a)),
        );
    for (field, arg) in args {
        let found = placeholders(arg).map_err(|reason| format!("{field}: {reason}"))?;
        for p in found {
            match p {
                Placeholder::Sample | Placeholder::Out
                    if field == "server" || field == "ready.command" =>
                {
                    return Err(format!(
                        "{field}: only {{data.*}} placeholders are available"
                    ));
                }
                Placeholder::Data(name) if !file.data.contains_key(&name) => {
                    return Err(format!(
                        "{field}: {{data.{name}}} names no [data.{name}] dataset"
                    ));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn check_datasets(data: &BTreeMap<String, DatasetConfig>) -> Result<(), String> {
    for (n, ds) in data {
        if !valid_name(n) {
            return Err(format!("dataset '{n}': name must match [A-Za-z0-9_-]+"));
        }
        if ds.sha256.len() != 64
            || !ds
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!(
                "dataset '{n}': sha256 must be 64 lowercase hex characters"
            ));
        }
        if !ds.url.starts_with("https://") {
            return Err(format!("dataset '{n}': url must start with https://"));
        }
    }
    Ok(())
}

fn anchored(expr: &str) -> Result<Regex, regex::Error> {
    Regex::new(&format!("^(?:{expr})$"))
}

/// A relative path that stays inside its base: no root, prefix or `..`.
fn is_relative_inside(path: &Path) -> bool {
    path.components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        && path.components().next().is_some()
}
