//! Detonation packages as data: the TOML schema, its validation, and the set
//! of stock and operator packages a detonation chooses from.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, LazyLock};

use globset::GlobBuilder;
use malbox_database::repositories::machinery::MachinePlatform;
use malbox_plugin_core::manifest::{DetonatorCapability, ParameterConfig, ParameterScope};
use regex::Regex;
use serde::Deserialize;

use super::stock;
use super::template::{self, Vars};
use crate::params::kind_name;
use crate::routing::anchored;
use crate::session::bus::{PROCESS_EXIT, SAMPLE_CREATED, SESSION_SOURCE};

/// Name of the package used when no other accepts an artifact type.
const FALLBACK_PACKAGE: &str = "open";
/// Default time limit of an `exec` action, in seconds.
const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 60;
/// Variables every package template may use besides its parameters.
const BUILTIN_VARS: [&str; 2] = ["sample", "sample_name"];

/// One step a package runs in the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// Run a command in the foreground and wait for it.
    Exec {
        /// Program and arguments (templates until resolved).
        argv: Vec<String>,
        /// The command is killed after this many seconds.
        timeout_secs: u64,
    },
    /// Wait this many seconds.
    SleepSecs(u64),
    /// Add a line to the launch timeline.
    Note(String),
    /// End the observation window (rules only).
    Stop,
    /// Reboot the guest (rules only).
    Reboot,
}

/// Reaction of a package to a session event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Event kind the rule reacts to.
    pub event: String,
    /// Required event source: a plugin name, or `malbox` for session events.
    pub source: Option<String>,
    /// Event field to case-insensitive glob; every entry must match.
    pub where_: BTreeMap<String, String>,
    /// Whether the rule is disabled after its first match.
    pub once: bool,
    /// Actions run in order when the rule matches.
    pub actions: Vec<Action>,
}

/// How a package starts the sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchTemplate {
    /// Program and arguments, as templates.
    pub argv: Vec<String>,
    /// Working directory template; `None` is the guest sample directory.
    pub cwd: Option<String>,
    /// Environment variable templates added to the guest environment.
    pub env: BTreeMap<String, String>,
    /// Whether submission `args` are appended to `argv`.
    pub append_args: bool,
}

/// A capability a package needs from its process creator, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityNeed {
    /// The capability.
    pub capability: DetonatorCapability,
    /// Where the need comes from.
    pub because: NeedReason,
}

/// Why a package needs a launch capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NeedReason {
    /// The package lists it in `requires`.
    Requires,
    /// Rule number `index` reacts to `event`, which only a process creator with
    /// the capability makes happen. Rules apply only when the package runs
    /// the detonation.
    Rule {
        /// Position of the rule in the file.
        index: usize,
        /// The session event the rule reacts to.
        event: &'static str,
    },
}

impl std::fmt::Display for NeedReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Requires => f.write_str("listed in requires"),
            Self::Rule { index, event } => write!(f, "rule {index} reacts to {event}"),
        }
    }
}

/// The capabilities `requires` lists, then those the rules depend on: a rule on
/// the session's `process.exit` needs `exit`, one on `sample.created` needs
/// `pid`. Each capability appears once, with its first reason.
fn capability_needs(requires: &[DetonatorCapability], rules: &[Rule]) -> Vec<CapabilityNeed> {
    let mut needs: Vec<CapabilityNeed> = Vec::new();
    let mut add = |need: CapabilityNeed| {
        if !needs.iter().any(|n| n.capability == need.capability) {
            needs.push(need);
        }
    };
    for capability in requires {
        add(CapabilityNeed {
            capability: *capability,
            because: NeedReason::Requires,
        });
    }
    for (index, rule) in rules.iter().enumerate() {
        if rule.source.as_deref().is_some_and(|s| s != SESSION_SOURCE) {
            continue;
        }
        let (capability, event) = match rule.event.as_str() {
            PROCESS_EXIT => (DetonatorCapability::Exit, PROCESS_EXIT),
            SAMPLE_CREATED => (DetonatorCapability::Pid, SAMPLE_CREATED),
            _ => continue,
        };
        add(CapabilityNeed {
            capability,
            because: NeedReason::Rule { index, event },
        });
    }
    needs
}

/// A detonation package: which artifact types it starts by default and how.
#[derive(Debug, Clone)]
pub struct Package {
    /// Package name (the file stem).
    pub name: String,
    /// Guest platform the package is for.
    pub platform: MachinePlatform,
    /// Artifact types the package is the default for; `None` is never
    /// chosen by default.
    pub accepts: Option<Regex>,
    /// Higher wins among packages accepting the same type.
    pub priority: i32,
    /// Plugins taking part in this package's detonations, on top of the
    /// profile's or submission's.
    pub plugins: Vec<String>,
    /// Declared parameters, by name.
    pub parameters: BTreeMap<String, ParameterConfig>,
    /// Steps run in order before the launch.
    pub prepare: Vec<Action>,
    /// The launch itself.
    pub launch: LaunchTemplate,
    /// Event rules evaluated while the sample runs.
    pub rules: Vec<Rule>,
    /// Capabilities the process creator must provide.
    pub needs: Vec<CapabilityNeed>,
    /// Whether the package is embedded in the binary (not an operator file).
    pub stock: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageFile {
    #[serde(default)]
    accepts: Option<String>,
    #[serde(default)]
    priority: i32,
    #[serde(default)]
    plugins: Vec<String>,
    #[serde(default)]
    requires: Vec<DetonatorCapability>,
    #[serde(default)]
    parameters: BTreeMap<String, ParameterConfig>,
    #[serde(default)]
    prepare: Vec<toml::Value>,
    launch: LaunchFile,
    #[serde(default)]
    on: Vec<RuleFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchFile {
    argv: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default = "yes")]
    append_args: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    event: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default, rename = "where")]
    where_: BTreeMap<String, String>,
    #[serde(default = "yes")]
    once: bool,
    #[serde(rename = "do")]
    actions: Vec<toml::Value>,
}

fn yes() -> bool {
    true
}

/// Parse one action: `"stop"`, `"reboot"`, or a table with exactly one of
/// `exec` (plus optional `timeout_secs`), `sleep_secs`, `note`.
fn parse_action(value: &toml::Value) -> Result<Action, String> {
    let table = match value {
        toml::Value::String(word) => {
            return match word.as_str() {
                "stop" => Ok(Action::Stop),
                "reboot" => Ok(Action::Reboot),
                other => Err(format!("unknown action {other:?}")),
            };
        }
        toml::Value::Table(table) => table,
        _ => return Err("an action is \"stop\", \"reboot\" or a table".into()),
    };
    if let Some(key) = table
        .keys()
        .find(|k| !matches!(k.as_str(), "exec" | "timeout_secs" | "sleep_secs" | "note"))
    {
        return Err(format!("unknown action key {key}"));
    }
    let seconds = |key: &str| match table.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_integer()
            .and_then(|n| u64::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| format!("{key} must be a non-negative integer")),
    };
    let timeout = seconds("timeout_secs")?;
    match (table.get("exec"), seconds("sleep_secs")?, table.get("note")) {
        (Some(argv), None, None) => {
            let argv: Vec<String> = argv
                .as_array()
                .and_then(|items| {
                    items
                        .iter()
                        .map(|i| i.as_str().map(str::to_string))
                        .collect()
                })
                .filter(|argv: &Vec<String>| !argv.is_empty())
                .ok_or("exec must be a non-empty array of strings")?;
            Ok(Action::Exec {
                argv,
                timeout_secs: timeout.unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS),
            })
        }
        (None, Some(secs), None) if timeout.is_none() => Ok(Action::SleepSecs(secs)),
        (None, None, Some(text)) if timeout.is_none() => text
            .as_str()
            .map(|t| Action::Note(t.to_string()))
            .ok_or_else(|| "note must be a string".to_string()),
        _ => Err(
            "an action needs exactly one of exec, sleep_secs, note (timeout_secs only with exec)"
                .into(),
        ),
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// Check every template of an action against `vars`.
fn check_action(action: &Action, vars: &Vars) -> Result<(), String> {
    if let Action::Exec { argv, .. } = action {
        template::render_argv(argv, vars)?;
    }
    Ok(())
}

/// Parse and validate the `[[on]]` rules; action templates are checked
/// against `event_vars`.
fn parse_rules(files: Vec<RuleFile>, event_vars: &Vars) -> Result<Vec<Rule>, String> {
    let mut rules = Vec::with_capacity(files.len());
    for (i, rule) in files.into_iter().enumerate() {
        if rule.event.is_empty() {
            return Err(format!("rule {i}: event is empty"));
        }
        for (field, pattern) in &rule.where_ {
            GlobBuilder::new(pattern)
                .case_insensitive(true)
                .build()
                .map_err(|e| format!("rule {i}: where.{field}: {e}"))?;
        }
        let mut actions = Vec::with_capacity(rule.actions.len());
        for value in &rule.actions {
            let action = parse_action(value).map_err(|e| format!("rule {i}: {e}"))?;
            check_action(&action, event_vars).map_err(|e| format!("rule {i}: {e}"))?;
            actions.push(action);
        }
        rules.push(Rule {
            event: rule.event,
            source: rule.source,
            where_: rule.where_,
            once: rule.once,
            actions,
        });
    }
    Ok(rules)
}

impl Package {
    /// Parse and validate one package file.
    fn parse(
        name: &str,
        platform: MachinePlatform,
        text: &str,
        origin: Origin,
    ) -> Result<Self, String> {
        if !valid_name(name) {
            return Err(format!(
                "package name {name:?} must match [a-z0-9_-]+ (it is the file name without .toml)"
            ));
        }
        let file: PackageFile = toml::from_str(text).map_err(|e| e.to_string())?;
        let accepts = file
            .accepts
            .as_deref()
            .map(anchored)
            .transpose()
            .map_err(|e| format!("invalid accepts: {e}"))?;
        if file.launch.argv.is_empty() {
            return Err("launch.argv is empty".into());
        }

        // Defaults stand in for the values: they have the declared kinds.
        let mut vars = Vars::default();
        for name in BUILTIN_VARS {
            vars.set(name, "");
        }
        for (key, parameter) in &file.parameters {
            if BUILTIN_VARS.contains(&key.as_str()) || key.starts_with("event.") {
                return Err(format!("parameter name {key} is reserved"));
            }
            if parameter.scope == ParameterScope::Admin {
                return Err(format!(
                    "parameter {key}: admin scope is only valid for plugins"
                ));
            }
            if !parameter.kind.matches(&parameter.default) {
                return Err(format!(
                    "parameter {key}: default is not a {}",
                    kind_name(parameter.kind)
                ));
            }
            let default = serde_json::to_value(&parameter.default)
                .map_err(|e| format!("parameter {key}: {e}"))?;
            vars.set_json(key, &default);
        }

        template::render_argv(&file.launch.argv, &vars).map_err(|e| format!("launch.argv: {e}"))?;
        if let Some(cwd) = &file.launch.cwd {
            let rendered = template::render(cwd, &vars).map_err(|e| format!("launch.cwd: {e}"))?;
            super::cwd_depth(&rendered).map_err(|e| format!("launch.{e}"))?;
        }
        for (key, value) in &file.launch.env {
            template::render(value, &vars).map_err(|e| format!("launch.env.{key}: {e}"))?;
        }

        let mut prepare = Vec::with_capacity(file.prepare.len());
        for (i, value) in file.prepare.iter().enumerate() {
            let action = parse_action(value).map_err(|e| format!("prepare step {i}: {e}"))?;
            match action {
                Action::Stop => {
                    return Err(format!("prepare step {i}: stop is only valid in a rule"));
                }
                Action::Reboot => {
                    return Err(format!("prepare step {i}: reboot is only valid in a rule"));
                }
                _ => {}
            }
            check_action(&action, &vars).map_err(|e| format!("prepare step {i}: {e}"))?;
            prepare.push(action);
        }

        let rules = parse_rules(file.on, &vars.with_any_event())?;

        Ok(Self {
            name: name.to_string(),
            platform,
            accepts,
            priority: file.priority,
            plugins: file.plugins,
            parameters: file.parameters,
            prepare,
            launch: LaunchTemplate {
                argv: file.launch.argv,
                cwd: file.launch.cwd,
                env: file.launch.env,
                append_args: file.launch.append_args,
            },
            needs: capability_needs(&file.requires, &rules),
            rules,
            stock: matches!(origin, Origin::Stock),
        })
    }
}

/// Where a package file comes from.
#[derive(Clone, Copy)]
enum Origin {
    Stock,
    Operator,
}

/// The stock set, parsed once.
static STOCK: LazyLock<Arc<PackageSet>> = LazyLock::new(|| Arc::new(PackageSet::stock()));

/// Every detonation package the daemon knows, per guest platform.
#[derive(Debug, Clone)]
pub struct PackageSet {
    windows: BTreeMap<String, Package>,
    linux: BTreeMap<String, Package>,
}

impl Default for PackageSet {
    fn default() -> Self {
        Self::stock()
    }
}

impl PackageSet {
    /// The packages embedded in the binary.
    ///
    /// # Panics
    ///
    /// Panics when an embedded package file is invalid, which the crate's
    /// tests rule out.
    #[must_use]
    pub fn stock() -> Self {
        let parse = |platform: MachinePlatform, files: &[(&str, &str)]| {
            files
                .iter()
                .map(|(name, text)| {
                    let package = Package::parse(name, platform.clone(), text, Origin::Stock)
                        .unwrap_or_else(|e| {
                            panic!("stock package {}/{name} is invalid: {e}", platform.as_str())
                        });
                    ((*name).to_string(), package)
                })
                .collect()
        };
        Self {
            windows: parse(MachinePlatform::Windows, stock::WINDOWS),
            linux: parse(MachinePlatform::Linux, stock::LINUX),
        }
    }

    /// The stock set behind a shared pointer, parsed on first use.
    pub(crate) fn shared_stock() -> Arc<Self> {
        Arc::clone(&STOCK)
    }

    /// The stock packages plus `<dir>/{windows,linux}/<name>.toml`; an
    /// operator file replaces the stock package of the same name. A missing
    /// `dir` (or platform directory) contributes nothing.
    ///
    /// # Errors
    ///
    /// `"<path>: <reason>"` for the first unreadable or invalid file.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let mut set = Self::stock();
        for platform in [MachinePlatform::Windows, MachinePlatform::Linux] {
            let platform_dir = dir.join(platform.as_str());
            let entries = match std::fs::read_dir(&platform_dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("{}: {e}", platform_dir.display())),
            };
            let mut files = Vec::new();
            for entry in entries {
                let path = entry
                    .map_err(|e| format!("{}: {e}", platform_dir.display()))?
                    .path();
                if path.extension().is_some_and(|ext| ext == "toml") && path.is_file() {
                    files.push(path);
                }
            }
            files.sort();
            for path in files {
                let located = |reason: String| format!("{}: {reason}", path.display());
                let name = path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .ok_or_else(|| located("file name is not valid UTF-8".into()))?;
                let text = std::fs::read_to_string(&path).map_err(|e| located(e.to_string()))?;
                let package = Package::parse(name, platform.clone(), &text, Origin::Operator)
                    .map_err(located)?;
                set.platform_mut(&platform)
                    .insert(name.to_string(), package);
            }
        }
        Ok(set)
    }

    fn platform(&self, platform: &MachinePlatform) -> &BTreeMap<String, Package> {
        match platform {
            MachinePlatform::Windows => &self.windows,
            MachinePlatform::Linux => &self.linux,
        }
    }

    fn platform_mut(&mut self, platform: &MachinePlatform) -> &mut BTreeMap<String, Package> {
        match platform {
            MachinePlatform::Windows => &mut self.windows,
            MachinePlatform::Linux => &mut self.linux,
        }
    }

    /// Package `name` for `platform`.
    pub fn get(&self, platform: &MachinePlatform, name: &str) -> Option<&Package> {
        self.platform(platform).get(name)
    }

    /// Packages called `name`, one per platform that has it.
    pub fn named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Package> {
        [&self.windows, &self.linux]
            .into_iter()
            .filter_map(move |packages| packages.get(name))
    }

    /// Every package name, across platforms.
    pub fn names(&self) -> BTreeSet<&str> {
        self.windows
            .keys()
            .chain(self.linux.keys())
            .map(String::as_str)
            .collect()
    }

    /// Every package: the Windows ones, then the Linux ones, each by name.
    pub fn all(&self) -> impl Iterator<Item = &Package> {
        self.windows.values().chain(self.linux.values())
    }

    /// The package launching `artifact_type` on `platform` when the
    /// submission names none: among those whose `accepts` matches, the
    /// highest `priority`, then an operator package before a stock one, then
    /// the first by name; `open` when none matches.
    ///
    /// # Panics
    ///
    /// Panics when the platform has no `open` package; the stock set always
    /// provides one.
    pub fn default_for(&self, platform: &MachinePlatform, artifact_type: &str) -> &Package {
        let packages = self.platform(platform);
        packages
            .values()
            .filter(|p| {
                p.accepts
                    .as_ref()
                    .is_some_and(|a| a.is_match(artifact_type))
            })
            // The map iterates by name; `min_by_key` keeps the first minimum.
            .min_by_key(|p| (std::cmp::Reverse(p.priority), p.stock))
            .or_else(|| packages.get(FALLBACK_PACKAGE))
            .unwrap_or_else(|| {
                panic!(
                    "no {FALLBACK_PACKAGE} package for {}; the stock set provides one",
                    platform.as_str()
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Package, String> {
        Package::parse("p", MachinePlatform::Linux, text, Origin::Operator)
    }

    fn write(dir: &Path, relative: &str, text: &str) {
        let path = dir.join(relative);
        std::fs::create_dir_all(path.parent().expect("package files sit in a platform dir"))
            .expect("mkdir");
        std::fs::write(path, text).expect("write package");
    }

    #[test]
    fn stock_set_parses_with_a_fallback_on_both_platforms() {
        let set = PackageSet::stock();
        for platform in [MachinePlatform::Windows, MachinePlatform::Linux] {
            assert!(set.get(&platform, "open").is_some(), "{platform:?}");
            assert_eq!(set.default_for(&platform, "no/such/type").name, "open");
        }
        assert_eq!(
            set.names(),
            BTreeSet::from([
                "batch",
                "dll",
                "elf",
                "exe",
                "hta",
                "msi",
                "open",
                "powershell",
                "python",
                "shell",
                "wscript"
            ])
        );
        assert_eq!(set.named("open").count(), 2);
        assert_eq!(set.named("dll").count(), 1);
    }

    #[test]
    fn missing_directory_is_the_stock_set() {
        let dir = tempfile::tempdir().expect("tempdir");
        let set = PackageSet::load(&dir.path().join("absent")).expect("load");
        assert_eq!(set.names(), PackageSet::stock().names());
    }

    #[test]
    fn operator_file_replaces_stock_and_priority_wins() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            dir.path(),
            "linux/shell.toml",
            "accepts = \"code/shell\"\n[launch]\nargv = [\"bash\", \"{sample}\"]\n",
        );
        write(
            dir.path(),
            "linux/trace.toml",
            "accepts = \"code/shell\"\npriority = 5\n[launch]\nargv = [\"strace\", \"{sample}\"]\n",
        );
        write(dir.path(), "linux/notes.txt", "not a package");
        let set = PackageSet::load(dir.path()).expect("load");
        let shell = set.get(&MachinePlatform::Linux, "shell").expect("shell");
        assert!(!shell.stock, "operator file replaced the stock package");
        assert_eq!(shell.launch.argv[0], "bash");
        assert_eq!(
            set.default_for(&MachinePlatform::Linux, "code/shell").name,
            "trace"
        );
        assert!(set.get(&MachinePlatform::Windows, "trace").is_none());
    }

    #[test]
    fn operator_package_beats_stock_at_equal_priority() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            dir.path(),
            "linux/zsh.toml",
            "accepts = \"code/shell\"\n[launch]\nargv = [\"zsh\", \"{sample}\"]\n",
        );
        let set = PackageSet::load(dir.path()).expect("load");
        assert_eq!(
            set.default_for(&MachinePlatform::Linux, "code/shell").name,
            "zsh"
        );
    }

    #[test]
    fn load_errors_name_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            dir.path(),
            "windows/Bad Name.toml",
            "[launch]\nargv = [\"x\"]\n",
        );
        let e = PackageSet::load(dir.path()).unwrap_err();
        assert!(
            e.contains("Bad Name.toml") && e.contains("[a-z0-9_-]+"),
            "{e}"
        );
    }

    #[test]
    fn invalid_packages_are_rejected() {
        let cases = [
            ("argv = [\"x\"]", "launch"),
            ("[launch]\nargv = []", "launch.argv is empty"),
            (
                "accepts = \"(\"\n[launch]\nargv = [\"x\"]",
                "invalid accepts",
            ),
            ("bogus = 1\n[launch]\nargv = [\"x\"]", "bogus"),
            ("[launch]\nargv = [\"{nope}\"]", "unknown variable {nope}"),
            ("[launch]\nargv = [\"x\"]\ncwd = \"{nope}\"", "launch.cwd"),
            (
                "[parameters.items]\ntype = \"list\"\ndefault = []\n[launch]\nargv = [\"--i={items}\"]",
                "must be a whole argument",
            ),
            (
                "[parameters.n]\ntype = \"int\"\ndefault = \"x\"\n[launch]\nargv = [\"x\"]",
                "default is not a int",
            ),
            (
                "[parameters.sample]\ntype = \"string\"\ndefault = \"x\"\n[launch]\nargv = [\"x\"]",
                "reserved",
            ),
            (
                "[parameters.n]\ntype = \"int\"\ndefault = 1\nscope = \"admin\"\n[launch]\nargv = [\"x\"]",
                "admin scope is only valid for plugins",
            ),
            (
                "prepare = [\"stop\"]\n[launch]\nargv = [\"x\"]",
                "stop is only valid in a rule",
            ),
            (
                "prepare = [\"reboot\"]\n[launch]\nargv = [\"x\"]",
                "reboot is only valid in a rule",
            ),
            (
                "prepare = [{ exec = [\"a\"], sleep_secs = 1 }]\n[launch]\nargv = [\"x\"]",
                "exactly one of",
            ),
            (
                "prepare = [{ exec = [\"{event.pid}\"] }]\n[launch]\nargv = [\"x\"]",
                "unknown variable {event.pid}",
            ),
            (
                "[launch]\nargv = [\"x\"]\n[[on]]\nevent = \"e\"\nwhere = { t = \"[\" }\ndo = [\"stop\"]",
                "where.t",
            ),
            (
                "[launch]\nargv = [\"x\"]\n[[on]]\nevent = \"e\"\ndo = [\"explode\"]",
                "unknown action",
            ),
        ];
        for (text, expected) in cases {
            let e = parse(text).expect_err(text);
            assert!(e.contains(expected), "{text}: {e}");
        }
    }

    #[test]
    fn full_schema_parses() {
        let p = parse(
            r#"
accepts = "x/.*"
priority = 2
plugins = ["clicker", "malbox.exec"]

[parameters.items]
type = "list"
default = ["a"]

[[prepare]]
exec = ["reg.exe", "add", "HKCU\\X"]
timeout_secs = 5

[[prepare]]
sleep_secs = 2

[[prepare]]
note = "ready"

[launch]
argv = ["run", "{items}", "{sample_name}"]
cwd = "work"
env = { KEY = "{sample}" }
append_args = false

[[on]]
event = "process.exit"
source = "malbox"
where = { title = "*Setup*" }
once = false
do = [{ exec = ["kill", "{event.pid}"] }, { sleep_secs = 1 }, "reboot", "stop"]
"#,
        )
        .expect("valid package");
        assert_eq!(p.priority, 2);
        assert_eq!(p.plugins, ["clicker", "malbox.exec"]);
        assert_eq!(
            p.prepare,
            [
                Action::Exec {
                    argv: vec!["reg.exe".into(), "add".into(), "HKCU\\X".into()],
                    timeout_secs: 5
                },
                Action::SleepSecs(2),
                Action::Note("ready".into()),
            ]
        );
        assert!(!p.launch.append_args);
        let rule = &p.rules[0];
        assert_eq!(rule.source.as_deref(), Some("malbox"));
        assert!(!rule.once);
        assert_eq!(
            rule.actions,
            [
                Action::Exec {
                    argv: vec!["kill".into(), "{event.pid}".into()],
                    timeout_secs: 60
                },
                Action::SleepSecs(1),
                Action::Reboot,
                Action::Stop,
            ]
        );
    }

    #[test]
    fn needs_come_from_requires_and_session_event_rules() {
        let p = parse(
            r#"
requires = ["suspend", "exit"]

[launch]
argv = ["{sample}"]

[[on]]
event = "process.exit"
do = ["stop"]

[[on]]
event = "sample.created"
source = "malbox"
do = [{ note = "created" }]

[[on]]
event = "process.exit"
source = "regmon"
do = ["stop"]
"#,
        )
        .expect("valid package");
        let rule = |index, event| NeedReason::Rule { index, event };
        assert_eq!(
            p.needs,
            [
                CapabilityNeed {
                    capability: DetonatorCapability::Suspend,
                    because: NeedReason::Requires
                },
                CapabilityNeed {
                    capability: DetonatorCapability::Exit,
                    because: NeedReason::Requires
                },
                CapabilityNeed {
                    capability: DetonatorCapability::Pid,
                    because: rule(1, SAMPLE_CREATED)
                },
            ],
            "one entry per capability; a plugin's event of the same name needs nothing"
        );
        assert!(
            parse("requires = [\"teleport\"]\n[launch]\nargv = [\"x\"]\n").is_err(),
            "unknown capability"
        );
    }
}
