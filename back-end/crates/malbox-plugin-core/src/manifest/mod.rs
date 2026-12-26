//! `plugin.toml` schema types, parsing and structural validation.
//!
//! Consumed by the plugin registry at scan time, the plugin macros at
//! expansion time and `malbox-codegen` when emitting C++ runtime-config headers.

/// Reading the plugin API from compiled plugin binaries.
#[cfg(feature = "binary")]
pub mod binary;
/// `[capabilities]` of WASM plugins and rate entry parsing.
pub mod capabilities;
/// `[connector]` table of WASM plugins.
pub mod connector;
/// Manifest error type.
pub mod error;
/// Install-time pins of dataset hashes.
pub mod pins;
/// `[runtime]` section schema and default resolution.
pub mod runtime;

pub use capabilities::{Capabilities, DEFAULT_WASM_MEMORY_MB, RateLimit, parse_rate};
pub use connector::ConnectorConfig;
pub use error::ManifestError;
pub use pins::{PINS_FILE, Pins};
pub use runtime::{
    AutoCollectConfig, AutoCollectRuleConfig, AutoCollectSectionConfig, DEFAULT_REQUIRES_PYTHON,
    PYTHON_VENV_DIR, PythonConfig, ResolvedAutoCollectRule, ResolvedAutoCollectSection,
    ResolvedRuntimeConfig, RuntimeConfig, StashConfig,
};

use crate::api::{ApiVersion, CONNECTOR_API_MIN_SUPPORTED, check_compatible};
use crate::data::{DatasetConfig, parse_egress};

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Top-level manifest structure parsed from `plugin.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    /// Core identity and type metadata from the `[plugin]` table.
    pub plugin: PluginInfo,
    #[serde(default)]
    /// Scope restrictions; required when the plugin state is `scoped`.
    pub scope: Option<ScopeConfig>,
    #[serde(default)]
    /// Result keys the plugin may emit, keyed by result name.
    pub results: HashMap<String, ResultConfig>,
    /// Runtime lifecycle, execution and path settings.
    pub runtime: RuntimeConfig,
    /// The `[routing]` table, `None` when the manifest has none; guest plugins
    /// may not declare one. Read the effective rules with [`Self::routing`].
    pub routing: Option<RoutingConfig>,
    /// User-tunable parameters with typed defaults, keyed by parameter name.
    #[serde(default)]
    pub parameters: BTreeMap<String, ParameterConfig>,
    /// Datasets downloaded and pinned at install time, keyed by name.
    #[serde(default)]
    pub data: BTreeMap<String, DatasetConfig>,
    /// What a WASM plugin is granted when it is installed.
    #[serde(default)]
    pub capabilities: Capabilities,
    /// Makes a WASM plugin a connector and names its trigger.
    #[serde(default)]
    pub connector: Option<ConnectorConfig>,
    /// How the plugin takes part in a detonation.
    #[serde(default)]
    pub detonation: DetonationConfig,
    /// How the plugin is built from source: by `malbox daemon plugin package`,
    /// source installs and, for guest plugins, `malbox daemon guest build`.
    #[serde(default)]
    pub build: Option<BuildConfig>,
}

/// Core plugin metadata.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginInfo {
    /// Unique plugin name; alphanumeric, `-` and `_` only.
    pub name: String,
    /// Semver version string of the plugin.
    pub version: String,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: Option<String>,
    /// Plugin authors as free-form strings.
    #[serde(default)]
    pub authors: Vec<String>,
    /// Whether the plugin runs on the host or inside a guest VM.
    #[serde(rename = "type")]
    pub plugin_type: PluginTypeConfig,
    /// Optional explicit binary name (defaults to directory name).
    #[serde(default)]
    pub binary: Option<String>,
    /// Plugin API the plugin targets, as `"MAJOR.MINOR"`.
    ///
    /// Required for interpreted plugins (Python), whose entry point carries no
    /// plugin info record. Compiled plugins may omit it: the SDK embeds the API
    /// in the binary, and a declared value must match that record.
    #[serde(default)]
    pub api: Option<ApiVersion>,
    /// WebAssembly component file inside the plugin directory; its presence
    /// makes the plugin a WASM plugin, which must declare `api`.
    #[serde(default)]
    pub component: Option<String>,
}

impl PluginManifest {
    /// The declared `[plugin] api` when it differs from the API this build
    /// implements; `None` when absent or equal.
    ///
    /// Build-time generators reject such a declaration: a plugin is built
    /// against exactly one API, so any other declared value would make the
    /// daemon reject it later.
    pub fn mismatched_build_api(&self) -> Option<ApiVersion> {
        self.plugin.api.filter(|v| *v != crate::api::PLUGIN_API)
    }

    /// Effective routing rules: the `[routing]` table, else the defaults.
    #[must_use]
    pub fn routing(&self) -> &RoutingConfig {
        static DEFAULT: LazyLock<RoutingConfig> = LazyLock::new(RoutingConfig::default);
        self.routing.as_ref().unwrap_or(&DEFAULT)
    }

    /// Whether the plugin is a WebAssembly component (`[plugin] component`).
    #[must_use]
    pub fn is_wasm(&self) -> bool {
        self.plugin.component.is_some()
    }

    /// Path of the plugin's entry point inside `plugin_dir`.
    ///
    /// A WASM plugin's is its `[plugin] component`. Otherwise uses
    /// `[plugin] binary`, else the directory name, else the plugin name;
    /// tries the bare name first, then with `.exe`. When neither exists the
    /// bare path is returned so errors name the expected file.
    #[must_use]
    pub fn entry_point(&self, plugin_dir: &Path) -> PathBuf {
        if let Some(component) = &self.plugin.component {
            return plugin_dir.join(component);
        }
        let dir_name = plugin_dir.file_name().map(|n| n.to_string_lossy());
        entry_point_in(
            plugin_dir,
            self.plugin.binary.as_deref(),
            dir_name.as_deref().unwrap_or(&self.plugin.name),
        )
    }

    /// Path of the entry point once the plugin is installed, i.e. inside a
    /// directory named after the plugin, whatever `plugin_dir` is called.
    ///
    /// A WASM plugin's is its `[plugin] component`. Otherwise uses
    /// `[plugin] binary`, else the plugin name, with the same `.exe`
    /// fallback as [`entry_point`](Self::entry_point).
    #[must_use]
    pub fn installed_entry_point(&self, plugin_dir: &Path) -> PathBuf {
        if let Some(component) = &self.plugin.component {
            return plugin_dir.join(component);
        }
        entry_point_in(plugin_dir, self.plugin.binary.as_deref(), &self.plugin.name)
    }

    /// Host directory of the guest asset tree declared by `[build] assets`,
    /// inside `plugin_dir`; `None` when the plugin declares none.
    #[must_use]
    pub fn assets_dir(&self, plugin_dir: &Path) -> Option<PathBuf> {
        self.build
            .as_ref()?
            .assets
            .as_ref()
            .map(|assets| plugin_dir.join(assets))
    }

    /// Interpreter of the virtual environment malbox provisions for this
    /// plugin (`[runtime.python]`), inside `plugin_dir`; `None` when the entry
    /// point runs directly.
    #[must_use]
    pub fn python_interpreter(&self, plugin_dir: &Path) -> Option<PathBuf> {
        self.runtime
            .python
            .as_ref()
            .map(|_| runtime::PythonConfig::interpreter(plugin_dir))
    }
}

/// Entry point named `binary`, else `fallback`, inside `dir`: the bare name if
/// it exists, else with `.exe`, else the bare path.
pub(crate) fn entry_point_in(dir: &Path, binary: Option<&str>, fallback: &str) -> PathBuf {
    let name = binary.unwrap_or(fallback);
    let bare = dir.join(name);
    if bare.exists() {
        return bare;
    }
    let with_exe = dir.join(format!("{name}.exe"));
    if with_exe.exists() { with_exe } else { bare }
}

/// Where a plugin executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[expect(
    clippy::exhaustive_enums,
    reason = "matched exhaustively by malbox-scheduler routing"
)]
pub enum PluginTypeConfig {
    /// Runs as a process on the analysis host.
    Host,
    /// Runs inside a guest analysis VM.
    Guest,
}

/// Plugin process lifetime policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[expect(
    clippy::exhaustive_enums,
    reason = "lifecycle state matched exhaustively by malbox-plugin-manager and malbox-plugin-macros"
)]
pub enum PluginStateConfig {
    /// One long-lived process serves all tasks.
    Persistent,
    /// A fresh process is spawned per task.
    Ephemeral,
    /// Process lifetime is bound to the `[scope]` section.
    Scoped,
}

impl PluginStateConfig {
    /// The variant's `PascalCase` name, as SDK bindings spell it.
    pub fn variant_name(self) -> &'static str {
        match self {
            Self::Persistent => "Persistent",
            Self::Ephemeral => "Ephemeral",
            Self::Scoped => "Scoped",
        }
    }
}

/// Concurrency policy for tasks dispatched to a plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[expect(
    clippy::exhaustive_enums,
    reason = "matched exhaustively by malbox-plugin-macros codegen"
)]
pub enum ExecutionContextConfig {
    /// No other plugin runs while this one runs.
    Exclusive,
    /// Tasks for this plugin run one at a time.
    Sequential,
    /// Tasks may run concurrently alongside other parallel plugins.
    Parallel,
    /// No concurrency restrictions at all.
    Unrestricted,
}

impl ExecutionContextConfig {
    /// The variant's `PascalCase` name, as SDK bindings spell it.
    pub fn variant_name(self) -> &'static str {
        match self {
            Self::Exclusive => "Exclusive",
            Self::Sequential => "Sequential",
            Self::Parallel => "Parallel",
            Self::Unrestricted => "Unrestricted",
        }
    }
}

/// Restricts which plugins and task types a scoped plugin is bound to.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeConfig {
    /// Plugin names sharing this plugin's scope.
    #[serde(default)]
    pub plugins: Vec<String>,
    /// Task types this plugin is scoped to.
    #[serde(default)]
    pub task_types: Vec<String>,
}

/// Presentation metadata for one result key a plugin emits.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultConfig {
    /// Human-readable explanation of the result.
    #[serde(default)]
    pub description: Option<String>,
    /// Whether the result is shown to users; `None` uses the front-end default.
    #[serde(default)]
    pub user_visible: Option<bool>,
    /// Label shown in the UI instead of the raw key.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Renderer hint for the front-end.
    #[serde(default)]
    pub render: Option<String>,
}

/// Analysis stage, in release order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Stage {
    /// Early triage that can drop artifacts.
    Filter,
    /// Unpacking and extraction of embedded content.
    Extract,
    /// Static analysis of artifact contents.
    Static,
    /// Detonation in a VM; reserved, not selectable by plugins.
    Dynamic,
    /// Post-processing of earlier results.
    Post,
    /// Final review and scoring.
    Review,
    /// Once per task after every other stage: native host plugins and task
    /// connectors.
    Final,
}

impl Stage {
    /// Every stage in execution order.
    pub const ALL: [Stage; 7] = [
        Stage::Filter,
        Stage::Extract,
        Stage::Static,
        Stage::Dynamic,
        Stage::Post,
        Stage::Review,
        Stage::Final,
    ];

    /// Lowercase name as used in manifests and as the default category.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Filter => "filter",
            Stage::Extract => "extract",
            Stage::Static => "static",
            Stage::Dynamic => "dynamic",
            Stage::Post => "post",
            Stage::Review => "review",
            Stage::Final => "final",
        }
    }
}

fn default_stage() -> Stage {
    Stage::Static
}

fn default_accepts() -> String {
    ".*".into()
}

fn default_true() -> bool {
    true
}

/// Host plugin routing: which artifacts it runs on and when.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingConfig {
    /// Stage the plugin runs in.
    #[serde(default = "default_stage")]
    pub stage: Stage,
    /// Routing category; `None` means the stage name.
    #[serde(default)]
    pub category: Option<String>,
    /// Regex over artifact types the plugin runs on, anchored on both ends.
    #[serde(default = "default_accepts")]
    pub accepts: String,
    /// Regex over artifact types to skip; empty rejects nothing.
    #[serde(default)]
    pub rejects: String,
    /// Plugin names whose outputs this plugin skips.
    #[serde(default)]
    pub sources_exclude: Vec<String>,
    /// Per-task timeout in seconds; `None` means `runtime.analysis_timeout` or 300.
    #[serde(default)]
    pub timeout: Option<u64>,
    /// Whether results may be reused for identical inputs.
    #[serde(default = "default_true")]
    pub cacheable: bool,
    /// Categories forbidden for descendants; `"dynamic"` means detonations.
    #[serde(default)]
    pub recursion_prevention: Vec<String>,
    /// Whether the plugin consumes indicators produced by other plugins.
    #[serde(default)]
    pub uses_indicators: bool,
    /// Result keys whose changes retrigger this plugin.
    #[serde(default)]
    pub monitored_keys: Vec<String>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            stage: default_stage(),
            category: None,
            accepts: default_accepts(),
            rejects: String::new(),
            sources_exclude: Vec::new(),
            timeout: None,
            cacheable: true,
            recursion_prevention: Vec::new(),
            uses_indicators: false,
            monitored_keys: Vec::new(),
        }
    }
}

impl RoutingConfig {
    /// Effective category: the explicit one, else the stage name.
    #[must_use]
    pub fn category(&self) -> &str {
        self.category.as_deref().unwrap_or(self.stage.as_str())
    }
}

/// Declaration of one user-tunable plugin parameter.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParameterConfig {
    /// Value type the parameter accepts.
    #[serde(rename = "type")]
    pub kind: ParameterKind,
    /// Default value; must match `kind`.
    pub default: toml::Value,
    /// Optional human-readable explanation.
    #[serde(default)]
    pub description: Option<String>,
    /// Who may set the value: task submissions or the operator.
    #[serde(default)]
    pub scope: ParameterScope,
}

/// Who may set a plugin parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
#[expect(
    clippy::exhaustive_enums,
    reason = "matched exhaustively by parameter validation and discovery"
)]
pub enum ParameterScope {
    /// Task submissions may override the default.
    #[default]
    Task,
    /// Only the operator may set it, in `malbox.toml`.
    Admin,
}

/// Value type of a plugin parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[expect(
    clippy::exhaustive_enums,
    reason = "matched exhaustively by malbox-scheduler parameter validation"
)]
pub enum ParameterKind {
    /// Boolean value.
    Bool,
    /// Signed integer value.
    Int,
    /// String value.
    String,
    /// List of strings.
    List,
}

impl ParameterKind {
    /// Whether `v` is a value of this kind (a list holds only strings).
    #[must_use]
    pub fn matches(self, v: &toml::Value) -> bool {
        match (self, v) {
            (ParameterKind::Bool, toml::Value::Boolean(_))
            | (ParameterKind::Int, toml::Value::Integer(_))
            | (ParameterKind::String, toml::Value::String(_)) => true,
            (ParameterKind::List, toml::Value::Array(items)) => {
                items.iter().all(|i| matches!(i, toml::Value::String(_)))
            }
            _ => false,
        }
    }
}

/// `[detonation]` table: the plugin's part in a detonation.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DetonationConfig {
    /// Guest only: launch helper files inside the plugin directory, keyed by
    /// guest platform (`windows-x64` or `linux-x64`).
    pub helper: BTreeMap<String, String>,
    /// Guest only: arguments placed in front of the sample's argv.
    pub wrap: Vec<String>,
    /// Process creators only: capabilities guaranteed on top of the ones the
    /// creator kind always has (a helper always reports the process id,
    /// exits and can kill; a guest plugin in the snapshot always reports the
    /// process id).
    pub capabilities: BTreeSet<DetonatorCapability>,
    /// Guest plugins without a helper only: whether a failed or late
    /// `SampleCreated` answer fails the launch (`required`) instead of being
    /// logged (`optional`).
    pub attach: AttachPolicy,
}

/// How a guest plugin's attach to the created sample affects the launch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum AttachPolicy {
    /// An attach failure is recorded; the sample is resumed anyway.
    #[default]
    Optional,
    /// An attach failure kills the sample and fails the launch.
    Required,
}

/// Something a process creator guarantees besides creating the process.
/// Detonation packages need capabilities (a rule on `process.exit` needs
/// `exit`), and a detonation whose process creator lacks one is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum DetonatorCapability {
    /// Creates the process suspended when asked, so plugins learn its id
    /// before it runs.
    Suspend,
    /// Reports the process id.
    Pid,
    /// Reports when the process exits (`process.exit`).
    Exit,
    /// Can kill the process and its children.
    Kill,
}

impl DetonatorCapability {
    /// The name used in `plugin.toml` and detonation packages.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Suspend => "suspend",
            Self::Pid => "pid",
            Self::Exit => "exit",
            Self::Kill => "kill",
        }
    }
}

impl std::fmt::Display for DetonatorCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Guest platforms a `[detonation] helper` may be supplied for.
const HELPER_PLATFORMS: [&str; 2] = ["windows-x64", "linux-x64"];

/// `[build]` table: what a source build of the plugin compiles.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildConfig {
    /// Cargo package to build (`cargo build -p`).
    #[serde(default)]
    pub package: Option<String>,
    /// Built binary name without `.exe` (for a WASM plugin, the built
    /// component's file stem); default `[plugin] binary`, else the plugin
    /// name.
    #[serde(default)]
    pub artifact: Option<String>,
    /// Guest plugins only: guest platforms to build for (`windows-x64`,
    /// `linux-x64`); both when unset.
    #[serde(default)]
    pub platforms: Option<Vec<String>>,
    /// Guest plugins without a helper only: directory, relative to the plugin
    /// directory, copied next to the guest executable as `assets/` at deployment.
    #[serde(default)]
    pub assets: Option<String>,
}

impl BuildConfig {
    /// Guest platforms to build for: `platforms`, else every guest platform.
    #[must_use]
    pub fn guest_platforms(&self) -> Vec<String> {
        self.platforms.clone().unwrap_or_else(all_platforms)
    }
}

fn all_platforms() -> Vec<String> {
    HELPER_PLATFORMS.iter().map(|p| (*p).to_string()).collect()
}

fn check_routing_regex(field: &str, expr: &str) -> Result<(), ManifestError> {
    regex::Regex::new(&format!("^(?:{expr})$"))
        .map(|_| ())
        .map_err(|e| ManifestError::Invalid(format!("routing.{field} is not a valid regex: {e}")))
}

/// Validate structural correctness of a parsed manifest: name/version/scope.
///
/// Called by `parse_manifest` after TOML deserialization succeeds.
///
/// # Errors
///
/// Returns [`ManifestError::Invalid`] for an empty or malformed name, a non-semver
/// version, a scoped plugin without `[scope]`, invalid routing (dynamic stage,
/// routing on a guest, bad regex), a badly named or mistyped parameter, an
/// invalid `[data]` section, or an invalid `[plugin] component` or
/// `[capabilities]`.
pub fn validate_manifest(manifest: &PluginManifest) -> Result<(), ManifestError> {
    if manifest.plugin.name.is_empty() {
        return Err(ManifestError::Invalid(
            "plugin name must not be empty".into(),
        ));
    }

    if !manifest
        .plugin
        .name
        .chars()
        .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ManifestError::Invalid(format!(
            "plugin name '{}' contains invalid characters (allowed: alphanumeric, '-', '_')",
            manifest.plugin.name
        )));
    }

    semver::Version::parse(&manifest.plugin.version).map_err(|e| {
        ManifestError::Invalid(format!(
            "invalid version '{}': {}",
            manifest.plugin.version, e
        ))
    })?;

    if manifest.runtime.state == PluginStateConfig::Scoped && manifest.scope.is_none() {
        return Err(ManifestError::Invalid(
            "plugin with state 'scoped' must have a [scope] section".into(),
        ));
    }

    let routing = manifest.routing();
    if routing.stage == Stage::Dynamic {
        return Err(ManifestError::Invalid(
            "routing.stage = dynamic is reserved for detonation".into(),
        ));
    }
    if routing.stage == Stage::Final {
        if manifest.is_wasm() {
            return Err(ManifestError::Invalid(
                "routing.stage = final is only valid for native host plugins; \
                 WASM plugins use [connector] trigger = \"task\""
                    .into(),
            ));
        }
        let rest = RoutingConfig {
            stage: default_stage(),
            timeout: None,
            ..routing.clone()
        };
        if rest != RoutingConfig::default() {
            return Err(ManifestError::Invalid(
                "[routing] of a final-stage plugin may only set stage and timeout".into(),
            ));
        }
    }
    if manifest.plugin.plugin_type == PluginTypeConfig::Guest && manifest.routing.is_some() {
        return Err(ManifestError::Invalid(
            "[routing] is only valid for host plugins".into(),
        ));
    }
    check_routing_regex("accepts", &routing.accepts)?;
    if !routing.rejects.is_empty() {
        check_routing_regex("rejects", &routing.rejects)?;
    }
    if let Some(python) = &manifest.runtime.python {
        if manifest.plugin.plugin_type == PluginTypeConfig::Guest {
            return Err(ManifestError::Invalid(
                "[runtime.python] is only valid for host plugins".into(),
            ));
        }
        python.validate()?;
    }

    for (name, param) in &manifest.parameters {
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(ManifestError::Invalid(format!(
                "parameter {name}: name must match [A-Za-z0-9_]+"
            )));
        }
        if !param.kind.matches(&param.default) {
            return Err(ManifestError::Invalid(format!(
                "parameter {name}: default does not match type"
            )));
        }
    }

    validate_host_sections(manifest)?;
    validate_wasm(manifest)?;
    validate_detonation(manifest)?;
    validate_connector(manifest)?;
    validate_build(manifest)?;
    Ok(())
}

fn invalid(message: impl Into<String>) -> ManifestError {
    ManifestError::Invalid(message.into())
}

/// `[detonation]` rules.
fn validate_detonation(manifest: &PluginManifest) -> Result<(), ManifestError> {
    let detonation = &manifest.detonation;
    if manifest.plugin.plugin_type != PluginTypeConfig::Guest
        && (!detonation.helper.is_empty() || !detonation.wrap.is_empty())
    {
        return Err(invalid(
            "[detonation] helper and wrap are only valid for guest plugins",
        ));
    }
    if detonation.attach == AttachPolicy::Required
        && (manifest.plugin.plugin_type != PluginTypeConfig::Guest || !detonation.helper.is_empty())
    {
        return Err(invalid(
            "[detonation] attach = \"required\" is only valid for guest plugins without a helper",
        ));
    }
    let helper_only = [DetonatorCapability::Exit, DetonatorCapability::Kill];
    if detonation.helper.is_empty()
        && let Some(capability) = helper_only
            .iter()
            .find(|c| detonation.capabilities.contains(c))
    {
        return Err(invalid(format!(
            "[detonation] capabilities: only detonators with a helper can provide {capability}"
        )));
    }
    if detonation.helper.is_empty() {
        return Ok(());
    }
    for (platform, path) in &detonation.helper {
        if !HELPER_PLATFORMS.contains(&platform.as_str()) {
            return Err(invalid(format!(
                "[detonation] helper: unknown platform '{platform}'"
            )));
        }
        if !runtime::is_relative_inside(Path::new(path)) {
            return Err(invalid(
                "[detonation] helper paths must stay inside the plugin directory",
            ));
        }
    }
    if manifest.plugin.api.is_none() {
        return Err(invalid("[detonation] helper requires [plugin] api"));
    }
    Ok(())
}

/// `[build]` rules.
fn validate_build(manifest: &PluginManifest) -> Result<(), ManifestError> {
    let Some(build) = &manifest.build else {
        return Ok(());
    };
    if let Some(assets) = &build.assets {
        if manifest.plugin.plugin_type != PluginTypeConfig::Guest {
            return Err(invalid("[build] assets is only valid for guest plugins"));
        }
        if !manifest.detonation.helper.is_empty() {
            return Err(invalid(
                "[build] assets is not valid for guest plugins with a helper",
            ));
        }
        if !runtime::is_relative_inside(Path::new(assets)) {
            return Err(invalid(
                "[build] assets must be a relative path inside the plugin directory",
            ));
        }
    }
    let Some(platforms) = build.platforms.as_deref() else {
        return Ok(());
    };
    if manifest.plugin.plugin_type != PluginTypeConfig::Guest {
        return Err(invalid("[build] platforms is only valid for guest plugins"));
    }
    if platforms.is_empty() {
        return Err(invalid("[build] platforms must name at least one platform"));
    }
    if let Some((_, platform)) = platforms
        .iter()
        .enumerate()
        .find(|&(i, p)| platforms[..i].contains(p))
    {
        return Err(invalid(format!(
            "[build] platforms lists '{platform}' twice"
        )));
    }
    if let Some(platform) = platforms
        .iter()
        .find(|p| !HELPER_PLATFORMS.contains(&p.as_str()))
    {
        return Err(invalid(format!(
            "[build] platforms: unknown platform '{platform}'"
        )));
    }
    Ok(())
}

/// `[connector]` rules.
fn validate_connector(manifest: &PluginManifest) -> Result<(), ManifestError> {
    let Some(connector) = &manifest.connector else {
        return Ok(());
    };
    if !manifest.is_wasm() {
        return Err(invalid(
            "[connector] is only valid for WASM plugins ([plugin] component)",
        ));
    }
    let routing = manifest.routing();
    match connector {
        ConnectorConfig::Artifact { .. } => {}
        ConnectorConfig::Indicator { kinds, .. } => {
            if kinds.is_empty() {
                return Err(invalid(
                    "[connector] kinds must list at least one indicator kind",
                ));
            }
            for kind in kinds {
                if kind.parse::<crate::report::IndicatorKind>().is_err() {
                    return Err(invalid(format!(
                        "[connector] kinds: unknown indicator kind '{kind}'"
                    )));
                }
            }
            if !matches!(routing.stage, Stage::Post | Stage::Review) {
                return Err(invalid(
                    "an indicator connector runs after the plugins whose indicators it reads: set [routing] stage to post or review",
                ));
            }
            if routing.uses_indicators {
                return Err(invalid(
                    "[routing] uses_indicators cannot be combined with an indicator connector",
                ));
            }
            // Its answers are stored per indicator and shared by every task
            // and user: nothing of one task may shape them.
            if manifest.capabilities.sample {
                return Err(invalid(
                    "an indicator connector has no sample: remove [capabilities] sample",
                ));
            }
            if let Some((name, _)) = manifest
                .parameters
                .iter()
                .find(|(_, p)| p.scope == ParameterScope::Task)
            {
                return Err(invalid(format!(
                    "an indicator connector's answers are shared by every task: set scope = \"admin\" on parameter '{name}'"
                )));
            }
        }
        ConnectorConfig::Task {} | ConnectorConfig::Fetch { .. } => {
            let without_timeout = RoutingConfig {
                timeout: None,
                ..routing.clone()
            };
            if without_timeout != RoutingConfig::default() {
                return Err(invalid(format!(
                    "[routing] of a {} connector may only set timeout",
                    connector.trigger_name()
                )));
            }
            if matches!(connector, ConnectorConfig::Fetch { .. }) && manifest.capabilities.sample {
                return Err(invalid(
                    "a fetch connector has no sample: remove [capabilities] sample",
                ));
            }
        }
    }
    Ok(())
}

/// `[data]` rules.
fn validate_host_sections(manifest: &PluginManifest) -> Result<(), ManifestError> {
    if manifest.plugin.plugin_type == PluginTypeConfig::Guest && !manifest.data.is_empty() {
        return Err(invalid("[data] is only valid for host plugins"));
    }
    for (n, ds) in &manifest.data {
        if n.is_empty()
            || !n
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(invalid(format!(
                "dataset '{n}': name must match [A-Za-z0-9_-]+"
            )));
        }
        if ds.sha256.len() != 64
            || !ds
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid(format!(
                "dataset '{n}': sha256 must be 64 lowercase hex characters"
            )));
        }
        if !ds.url.starts_with("https://") {
            return Err(invalid(format!(
                "dataset '{n}': url must start with https://"
            )));
        }
    }
    Ok(())
}

/// `[plugin] component` and `[capabilities]` rules.
fn validate_wasm(manifest: &PluginManifest) -> Result<(), ManifestError> {
    let Some(component) = &manifest.plugin.component else {
        if manifest.capabilities != Capabilities::default() {
            return Err(invalid(
                "[capabilities] is only valid for WASM plugins ([plugin] component)",
            ));
        }
        return Ok(());
    };
    if manifest.plugin.plugin_type != PluginTypeConfig::Host {
        return Err(invalid("[plugin] component is only valid for host plugins"));
    }
    if manifest.detonation != DetonationConfig::default() {
        return Err(invalid("[detonation] is not supported for WASM plugins"));
    }
    if manifest.plugin.binary.is_some() {
        return Err(invalid(
            "[plugin] component and binary are mutually exclusive",
        ));
    }
    if manifest.runtime.python.is_some() {
        return Err(invalid("[plugin] component cannot use [runtime.python]"));
    }
    if manifest.plugin.api.is_none() {
        return Err(invalid("[plugin] component requires [plugin] api"));
    }
    if !manifest.data.is_empty() {
        return Err(invalid(
            "[data] is not available to WASM plugins: a component has no filesystem",
        ));
    }
    if !runtime::is_relative_inside(Path::new(component)) {
        return Err(invalid(format!(
            "[plugin] component must be a relative path inside the plugin directory, got {component:?}"
        )));
    }

    let caps = &manifest.capabilities;
    for e in &caps.egress {
        parse_egress(e)
            .map_err(|reason| invalid(format!("invalid egress entry '{e}': {reason}")))?;
    }
    let mut secrets = std::collections::BTreeSet::new();
    for name in &caps.secrets {
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(invalid(format!(
                "secret '{name}': name must match [A-Za-z0-9_]+"
            )));
        }
        if !secrets.insert(name) {
            return Err(invalid(format!("secret '{name}' is listed twice")));
        }
    }
    let mut windows = std::collections::BTreeSet::new();
    for entry in &caps.rate {
        let rate = parse_rate(entry)
            .map_err(|reason| invalid(format!("invalid rate entry '{entry}': {reason}")))?;
        if !windows.insert(rate.window_secs) {
            return Err(invalid(format!(
                "rate entry '{entry}' repeats the window of another entry"
            )));
        }
    }
    if caps.memory_mb.is_some_and(|mb| mb < 16) {
        return Err(invalid("[capabilities] memory_mb must be at least 16"));
    }
    Ok(())
}

/// The `[plugin] api` field and removed top-level tables, read leniently so a
/// manifest written for an unsupported plugin API, or using a table an older
/// API had, reports that instead of an unknown-field error.
#[derive(Deserialize)]
struct ApiProbe {
    plugin: Option<ApiProbeInfo>,
    isolation: Option<serde::de::IgnoredAny>,
    package: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct ApiProbeInfo {
    api: Option<ApiVersion>,
}

fn read_manifest_text(path: &Path) -> Result<String, ManifestError> {
    std::fs::read_to_string(path).map_err(|source| ManifestError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Parse a `plugin.toml` file into a `PluginManifest`.
///
/// A declared `[plugin] api` outside the supported range is reported as
/// [`ManifestError::UnsupportedApi`] even when the rest of the manifest uses
/// keys this build does not know.
///
/// # Errors
///
/// Returns [`ManifestError::Io`] if the file cannot be read,
/// [`ManifestError::UnsupportedApi`] if `[plugin] api` names a plugin API this
/// build does not support, [`ManifestError::Parse`] on invalid TOML or unknown
/// keys, and [`ManifestError::Invalid`] if validation fails.
pub fn parse_manifest(path: &Path) -> Result<PluginManifest, ManifestError> {
    let contents = read_manifest_text(path)?;
    if let Ok(ApiProbe {
        plugin: Some(ApiProbeInfo { api: Some(api) }),
        ..
    }) = toml::from_str(&contents)
    {
        check_compatible(api)?;
    }
    let manifest = parse_manifest_str(&contents)?;
    check_connector_api(&manifest)?;
    Ok(manifest)
}

/// Reject a connector targeting a plugin API older than
/// [`CONNECTOR_API_MIN_SUPPORTED`]. [`parse_manifest`] runs it; callers of
/// [`parse_manifest_unchecked`] that enforce the plugin API must too.
///
/// # Errors
///
/// Returns [`ManifestError::Invalid`] for such a connector.
pub fn check_connector_api(manifest: &PluginManifest) -> Result<(), ManifestError> {
    if manifest.connector.is_some()
        && manifest
            .plugin
            .api
            .is_some_and(|a| a < CONNECTOR_API_MIN_SUPPORTED)
    {
        return Err(ManifestError::Invalid(format!(
            "a connector must target plugin API {CONNECTOR_API_MIN_SUPPORTED} or newer: rebuild it against the current malbox-wasm-sdk and set [plugin] api = \"{CONNECTOR_API_MIN_SUPPORTED}\""
        )));
    }
    Ok(())
}

/// Parse a `plugin.toml` file without judging its declared `[plugin] api`.
///
/// For tools that report or deliberately bypass API compatibility (registry
/// verification, `--ignore-api` installs); everything else uses
/// [`parse_manifest`].
///
/// # Errors
///
/// Returns [`ManifestError::Io`] if the file cannot be read,
/// [`ManifestError::Parse`] on invalid TOML or unknown keys, and
/// [`ManifestError::Invalid`] if validation fails.
pub fn parse_manifest_unchecked(path: &Path) -> Result<PluginManifest, ManifestError> {
    parse_manifest_str(&read_manifest_text(path)?)
}

fn parse_manifest_str(contents: &str) -> Result<PluginManifest, ManifestError> {
    if let Ok(probe) = toml::from_str::<ApiProbe>(contents) {
        if probe.isolation.is_some() {
            return Err(invalid(
                "[isolation] was removed in plugin API 2.2; restricted plugins are replaced by WASM plugins ([plugin] component)",
            ));
        }
        if probe.package.is_some() {
            return Err(invalid(
                "[package] was removed in plugin API 2.2; restricted plugins are replaced by WASM plugins ([plugin] component)",
            ));
        }
    }
    let manifest: PluginManifest = toml::from_str(contents)?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}
