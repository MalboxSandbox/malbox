//! Per-submission analysis parameters, stored in `tasks.params`.

use std::collections::BTreeMap;

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use malbox_config::OrchestrationConfig;
use malbox_plugin_core::manifest::{ParameterKind, ParameterScope};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tracing::{debug, warn};

use crate::capabilities::{self, Controlled};
use crate::package::merge_plugins;
use crate::routing::{AnalyzerSpec, Declarations, RoutingTable};

/// Whether the submitted sample is detonated: `auto` (the default) when a
/// detonation profile matches its type, `always` (a sample no profile matches
/// fails as unserviceable), or `never`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum DetonateMode {
    /// Detonate when a profile matches.
    #[default]
    Auto,
    /// Always try; an unmatched root fails as unserviceable.
    Always,
    /// Never detonate the submitted sample.
    Never,
}

/// Which child artifacts may be detonated: `extracted` (the default) allows
/// children of artifacts that were not themselves detonated, so files a
/// detonated sample dropped are not detonated again; `none` detonates no
/// child; `all` detonates every child a profile matches.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ChildDetonation {
    /// Children of artifacts that were not themselves detonated.
    #[default]
    Extracted,
    /// No child is detonated.
    None,
    /// Every child with a matching profile is detonated.
    All,
}

/// Data handed to plugins before analysis starts.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct InitialData {
    /// Passwords for encrypted content, placed in the task's shared data under
    /// `passwords`. Defaults to none.
    pub passwords: Vec<String>,
}

/// Overrides of how the submitted sample (or the archive members `pick`
/// selects) is detonated. Other child artifacts use their type-based settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DetonationOverrides {
    /// Detonation profile to use instead of the type-based selection. Must name
    /// a configured profile.
    pub profile: Option<String>,
    /// Detonation package (for example `exe`, `dll` or `shell`) on the
    /// machine's platform, instead of the type default. Must name a known package.
    pub package: Option<String>,
    /// Values for parameters the package declares, by name; for example
    /// `{"function": "Run"}` chooses the export the `dll` package calls. With
    /// `package` set, names and types are checked against it.
    pub package_params: BTreeMap<String, Value>,
    /// Arguments appended to the package's command line (at most 64), unless
    /// the package's `append_args` is `false`.
    pub args: Vec<String>,
    /// Working directory of the sample instead of the package's, relative to
    /// the directory containing the sample; must not be absolute or contain `..`.
    pub cwd: Option<String>,
    /// Environment variables added for the sample (at most 64); they win over
    /// the package's.
    pub env: BTreeMap<String, String>,
    /// Plugins taking part in the detonation instead of the profile's: host
    /// plugins, helper guest plugins, or `malbox.agent` / `malbox.exec` to
    /// choose who creates the sample process. The package's plugins are still added.
    pub plugins: Option<Vec<String>>,
    /// Glob patterns (at most 32, case-insensitive), each matched against an
    /// archive member's full path and its base name; only matching members are
    /// detonated, instead of the submitted file. Cannot be combined with
    /// `detonate = never` or `detonate_children = none`.
    pub pick: Vec<String>,
}

/// Analysis options of a submission. Every field is optional; limits can only
/// lower the configured `[orchestration]` caps, never raise them.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
#[serde(deny_unknown_fields, default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors the JSON submission schema, where each flag is an independent switch"
)]
pub struct SubmissionParams {
    /// Whether the submitted sample is detonated. Defaults to `auto`.
    pub detonate: DetonateMode,
    /// Which child artifacts may be detonated. Defaults to `extracted`.
    pub detonate_children: ChildDetonation,
    /// Maximum artifact depth below the root; at most, and by default, the
    /// configured `max_depth`.
    pub max_depth: Option<u32>,
    /// Maximum number of analysed artifacts in the task; at most, and by
    /// default, the configured `max_artifacts`.
    pub max_artifacts: Option<u32>,
    /// Maximum number of detonations in the task; at most, and by default, the
    /// configured `max_detonations`.
    pub max_detonations: Option<u32>,
    /// Maximum total bytes of stored artifacts in the task; at most, and by
    /// default, the configured `max_total_bytes`.
    pub max_total_bytes: Option<u64>,
    /// Per-artifact analysis time limit, in seconds; at most, and by default,
    /// the configured `max_artifact_time_secs`.
    pub max_artifact_time_secs: Option<u64>,
    /// Task deadline, in seconds from submission; at most, and by default, the
    /// configured `task_deadline_secs`.
    pub deadline_secs: Option<u64>,
    /// Passed to plugins, which may run slower, more thorough analysis.
    /// Defaults to `false`.
    pub deep_scan: bool,
    /// Run every job even when a cached result exists. Defaults to `false`.
    pub ignore_cache: bool,
    /// Ignore plugins' `recursion_prevention` lists. Defaults to `false`.
    pub ignore_recursion_prevention: bool,
    /// Skip `filter`-stage plugins and ignore their requests to drop
    /// artifacts. Defaults to `false`.
    pub ignore_filtering: bool,
    /// Analyse artifacts above the configured `max_file_size`. Defaults to `false`.
    pub ignore_size: bool,
    /// Detonate each file without copying its archive siblings into the
    /// guest. Defaults to `false`.
    pub detonate_alone: bool,
    /// Plugin parameter values, keyed by plugin name, then parameter name. Each
    /// parameter must be one the plugin lets tasks set (listed under
    /// `parameters` by `GET /v1/plugins`), with a matching type (`bool`, `int`,
    /// `string` or a list of strings).
    pub plugin_params: BTreeMap<String, BTreeMap<String, Value>>,
    /// Data handed to plugins before analysis starts.
    pub initial_data: InitialData,
    /// Overrides for detonating the submitted sample.
    pub detonation: DetonationOverrides,
}

pub(crate) fn kind_name(kind: ParameterKind) -> &'static str {
    match kind {
        ParameterKind::Bool => "bool",
        ParameterKind::Int => "int",
        ParameterKind::String => "string",
        ParameterKind::List => "list",
    }
}

pub(crate) fn value_matches(kind: ParameterKind, v: &Value) -> bool {
    match kind {
        ParameterKind::Bool => v.is_boolean(),
        ParameterKind::Int => v.is_i64(),
        ParameterKind::String => v.is_string(),
        ParameterKind::List => v
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_string)),
    }
}

impl SubmissionParams {
    /// Parse `tasks.params`. Invalid JSON (impossible for rows written by
    /// `create_task`) falls back to the defaults.
    pub fn from_json(v: &Value) -> Self {
        serde_json::from_value(v.clone()).unwrap_or_else(|e| {
            warn!(error = %e, "invalid stored submission params, using defaults");
            Self::default()
        })
    }

    /// Check overrides against the configured caps and plugin parameters
    /// against the manifests. Returns `(field, message)` pairs.
    ///
    /// # Errors
    ///
    /// Returns every `(field, message)` problem found: overrides above their
    /// caps, unknown packages or profiles, and unknown or mistyped plugin parameters.
    pub fn validate(
        &self,
        settings: &OrchestrationConfig,
        routing: &RoutingTable,
    ) -> Result<(), Vec<(String, String)>> {
        let mut errors = Vec::new();
        let caps: [(&str, Option<u64>, u64); 6] = [
            (
                "params.max_depth",
                self.max_depth.map(u64::from),
                u64::from(settings.max_depth),
            ),
            (
                "params.max_artifacts",
                self.max_artifacts.map(u64::from),
                u64::from(settings.max_artifacts),
            ),
            (
                "params.max_detonations",
                self.max_detonations.map(u64::from),
                u64::from(settings.max_detonations),
            ),
            (
                "params.max_total_bytes",
                self.max_total_bytes,
                settings.max_total_bytes,
            ),
            (
                "params.max_artifact_time_secs",
                self.max_artifact_time_secs,
                settings.max_artifact_time_secs,
            ),
            (
                "params.deadline_secs",
                self.deadline_secs,
                settings.task_deadline_secs,
            ),
        ];
        for (field, value, cap) in caps {
            if value.is_some_and(|v| v > cap) {
                errors.push((field.to_string(), format!("must be at most {cap}")));
            }
        }

        for (plugin, values) in &self.plugin_params {
            let Some(parameters) = routing.plugin_parameters(plugin) else {
                errors.push((
                    format!("params.plugin_params.{plugin}"),
                    "unknown plugin".to_string(),
                ));
                continue;
            };
            for (key, value) in values {
                let field = format!("params.plugin_params.{plugin}.{key}");
                // Admin parameters are indistinguishable from undeclared ones.
                match parameters
                    .get(key)
                    .filter(|p| p.scope == ParameterScope::Task)
                {
                    None => errors.push((field, "unknown parameter".to_string())),
                    Some(p) if !value_matches(p.kind, value) => {
                        errors.push((field, format!("expected {}", kind_name(p.kind))));
                    }
                    Some(_) => {}
                }
            }
        }

        if let Some(profile) = &self.detonation.profile
            && routing.profile(profile).is_none()
        {
            errors.push((
                "params.detonation.profile".to_string(),
                "unknown detonation profile".to_string(),
            ));
        }
        if let Some(package) = &self.detonation.package
            && !routing.packages().names().contains(package.as_str())
        {
            errors.push((
                "params.detonation.package".to_string(),
                "unknown package".to_string(),
            ));
        }
        errors.extend(self.detonation_errors(routing, &settings.create_process));
        errors.extend(self.pick_errors());

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Validation errors of `detonation.pick`, all on `params.detonation.pick`.
    fn pick_errors(&self) -> Vec<(String, String)> {
        let pick = &self.detonation.pick;
        let mut messages = Vec::new();
        if pick.len() > MAX_PICK_PATTERNS {
            messages.push(format!("at most {MAX_PICK_PATTERNS} patterns"));
        }
        for p in pick {
            if let Err(e) = pick_glob(p) {
                messages.push(format!("invalid pattern {p}: {e}"));
            }
        }
        if !pick.is_empty() && self.detonate == DetonateMode::Never {
            messages.push("cannot be combined with detonate = never".to_string());
        }
        if !pick.is_empty() && self.detonate_children == ChildDetonation::None {
            messages.push("cannot be combined with detonate_children = none".to_string());
        }
        messages
            .into_iter()
            .map(|m| ("params.detonation.pick".to_string(), m))
            .collect()
    }

    /// The compiled `detonation.pick` patterns; `None` when no pattern is set.
    /// Invalid patterns (already rejected at submission) are skipped.
    pub(crate) fn pick_set(&self) -> Option<GlobSet> {
        if self.detonation.pick.is_empty() {
            return None;
        }
        let mut builder = GlobSetBuilder::new();
        for p in &self.detonation.pick {
            match pick_glob(p) {
                Ok(glob) => {
                    builder.add(glob);
                }
                Err(e) => warn!(pattern = %p, error = %e, "skipping invalid pick pattern"),
            }
        }
        builder
            .build()
            .inspect_err(|e| warn!(error = %e, "invalid pick set"))
            .ok()
    }
}

/// Most `detonation.pick` patterns a submission may carry.
const MAX_PICK_PATTERNS: usize = 32;

/// Most extra arguments, and most environment variables, a submission may
/// pass to the sample.
const MAX_LAUNCH_ITEMS: usize = 64;

impl SubmissionParams {
    /// Validation errors of the launch overrides in `detonation`;
    /// `default_creator` is `[orchestration] create_process`.
    fn detonation_errors(
        &self,
        routing: &RoutingTable,
        default_creator: &str,
    ) -> Vec<(String, String)> {
        let detonation = &self.detonation;
        let mut errors = Vec::new();
        if let Some(package) = &detonation.package {
            for (key, value) in &detonation.package_params {
                // The platform is only known once a machine is leased: accept
                // a value any platform's package of that name accepts.
                let kinds: Vec<ParameterKind> = routing
                    .packages()
                    .named(package)
                    .filter_map(|p| p.parameters.get(key))
                    .map(|p| p.kind)
                    .collect();
                let message = match kinds.first() {
                    None => "unknown parameter".to_string(),
                    Some(_) if kinds.iter().any(|k| value_matches(*k, value)) => continue,
                    Some(kind) => format!("must be {}", kind_name(*kind)),
                };
                errors.push((format!("params.detonation.package_params.{key}"), message));
            }
        }
        if let Some(cwd) = &detonation.cwd
            && let Err(e) = crate::package::cwd_depth(cwd)
        {
            errors.push(("params.detonation.cwd".to_string(), e));
        }
        for (field, len) in [
            ("params.detonation.args", detonation.args.len()),
            ("params.detonation.env", detonation.env.len()),
        ] {
            if len > MAX_LAUNCH_ITEMS {
                errors.push((field.to_string(), format!("at most {MAX_LAUNCH_ITEMS}")));
            }
        }
        if let Some(plugins) = &detonation.plugins {
            let mut lists: Vec<Vec<String>> = match &detonation.package {
                Some(package) => routing
                    .packages()
                    .named(package)
                    .map(|p| merge_plugins(plugins, &p.plugins))
                    .collect(),
                None => Vec::new(),
            };
            if lists.is_empty() {
                lists.push(plugins.clone());
            }
            if let Some(message) = lists
                .iter()
                .find_map(|list| routing.check_plugins(list).err())
                .map(|e| e.to_string())
            {
                errors.push(("params.detonation.plugins".to_string(), message));
            }
        }
        errors.extend(self.capability_error(routing, default_creator));
        errors
    }

    /// The submission names a package whose every possible detonation gets
    /// a process creator lacking a capability the package needs: on each
    /// platform that has the package, under each profile it may run in (the
    /// named one, else every profile of that platform), the plugins are the
    /// submission's, else the profile's, plus the package's, and the creator
    /// is the one they list, else `default_creator`. A combination with an
    /// unknown creator counts as possible; the plugin check reports it.
    fn capability_error(
        &self,
        routing: &RoutingTable,
        default_creator: &str,
    ) -> Option<(String, String)> {
        let detonation = &self.detonation;
        let package = detonation.package.as_deref()?;
        let mut refusal = None;
        for candidate in routing.packages().named(package) {
            let profiles = routing.profiles().filter(|p| {
                p.platform == candidate.platform
                    && detonation
                        .profile
                        .as_ref()
                        .is_none_or(|name| *name == p.name)
            });
            for profile in profiles {
                let plugins = merge_plugins(
                    detonation.plugins.as_ref().unwrap_or(&profile.plugins),
                    &candidate.plugins,
                );
                let choice = routing.check_plugins(&plugins).ok()?;
                let creator = choice.creator.as_deref().unwrap_or(default_creator);
                let (have, label) = routing.creator_capabilities(creator)?;
                let need = capabilities::unmet(&candidate.needs, &have, Controlled::of(&choice))?;
                refusal.get_or_insert_with(|| capabilities::refusal(&label, package, need));
            }
        }
        let field = if detonation.plugins.is_some() {
            "params.detonation.plugins"
        } else {
            "params.detonation.package"
        };
        refusal.map(|message| (field.to_string(), message))
    }
}

fn pick_glob(pattern: &str) -> Result<Glob, globset::Error> {
    GlobBuilder::new(pattern)
        .case_insensitive(true)
        .literal_separator(false)
        .build()
}

/// Whether a member path is selected by `set`: its full path or its base
/// name matches.
pub(crate) fn pick_matches(set: &GlobSet, path: &str) -> bool {
    set.is_match(path)
        || path
            .rsplit(['/', '\\'])
            .next()
            .is_some_and(|b| set.is_match(b))
}

/// Every parameter plugin `name` declares: the submission's value for a
/// task parameter of the declared type, else the effective default. Stored
/// values the current declarations no longer accept (removed, retyped or
/// now admin-only) are ignored.
pub(crate) fn resolve_params(
    name: &str,
    parameters: &Declarations,
    params: &SubmissionParams,
) -> Map<String, Value> {
    let submitted = params.plugin_params.get(name);
    parameters
        .iter()
        .map(|(k, p)| {
            let v = submitted
                .and_then(|values| values.get(k))
                .filter(|v| {
                    let accepted = p.scope == ParameterScope::Task && value_matches(p.kind, v);
                    if !accepted {
                        debug!(
                            plugin = name,
                            parameter = %k,
                            "stored value no longer accepted; using the default"
                        );
                    }
                    accepted
                })
                .cloned()
                .unwrap_or_else(|| serde_json::to_value(&p.default).unwrap_or(Value::Null));
            (k.clone(), v)
        })
        .collect()
}

/// Manifest defaults overlaid with the submission's values for `spec`.
pub fn resolve_plugin_params(spec: &AnalyzerSpec, params: &SubmissionParams) -> Map<String, Value> {
    resolve_params(&spec.name, &spec.parameters, params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::{DetonationProfile, anchored};
    use malbox_database::repositories::machinery::MachinePlatform;
    use malbox_plugin_core::manifest::{ParameterConfig, Stage};
    use std::collections::BTreeSet;
    use std::time::Duration;

    fn routing() -> RoutingTable {
        let mut parameters = BTreeMap::new();
        parameters.insert(
            "passwords".to_string(),
            ParameterConfig {
                kind: ParameterKind::List,
                default: toml::Value::Array(vec![]),
                description: None,
                scope: ParameterScope::Task,
            },
        );
        RoutingTable::new(
            vec![AnalyzerSpec {
                name: "zip".into(),
                fingerprint: "fp-1".into(),
                stage: Stage::Extract,
                category: "extract".into(),
                accepts: anchored("archive/zip").unwrap(),
                rejects: None,
                sources_exclude: vec![],
                timeout: Duration::from_mins(1),
                cacheable: true,
                recursion_prevention: vec![],
                uses_indicators: false,
                monitored_keys: vec![],
                parameters,
                connector: None,
            }],
            BTreeMap::new(),
            vec![DetonationProfile {
                name: "win".into(),
                accepts: anchored(".*").unwrap(),
                platform: MachinePlatform::Windows,
                arch: None,
                snapshot: None,
                tags: vec![],
                guest_plugins: vec![],
                timeout: Duration::from_mins(1),
                plugins: vec![],
            }],
        )
    }

    #[test]
    fn validate_reports_every_problem() {
        let mut p = SubmissionParams {
            max_depth: Some(100),
            ..Default::default()
        };
        p.plugin_params
            .entry("zip".into())
            .or_default()
            .insert("passwords".into(), Value::from(3));
        p.plugin_params
            .entry("zip".into())
            .or_default()
            .insert("bogus".into(), Value::from(true));
        p.plugin_params.entry("nope".into()).or_default();
        p.detonation.profile = Some("missing".into());
        p.detonation.package = Some("pdf".into());
        p.detonation.plugins = Some(vec!["nope".into()]);
        p.detonation.args = vec![String::new(); 65];
        p.detonation.cwd = Some("C:\\Users".into());
        let errors = p
            .validate(&OrchestrationConfig::default(), &routing())
            .unwrap_err();
        let fields: BTreeSet<_> = errors.iter().map(|(f, _)| f.as_str()).collect();
        assert!(fields.contains("params.max_depth"));
        assert!(fields.contains("params.plugin_params.zip.passwords"));
        assert!(fields.contains("params.plugin_params.zip.bogus"));
        assert!(fields.contains("params.plugin_params.nope"));
        assert!(fields.contains("params.detonation.profile"));
        assert!(fields.contains("params.detonation.package"));
        assert!(fields.contains("params.detonation.plugins"));
        assert!(errors.contains(&(
            "params.detonation.args".to_string(),
            "at most 64".to_string()
        )));
        assert!(errors.contains(&(
            "params.detonation.cwd".to_string(),
            "cwd must be a relative path inside the sample directory".to_string()
        )));
        assert!(errors.contains(&(
            "params.plugin_params.zip.passwords".to_string(),
            "expected list".to_string()
        )));
    }

    #[test]
    fn a_named_package_is_refused_with_a_creator_lacking_what_it_needs() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("windows")).expect("mkdir");
        std::fs::write(
            dir.path().join("windows/watch.toml"),
            "[launch]\nargv = [\"{sample}\"]\n\n[[on]]\nevent = \"process.exit\"\ndo = [\"stop\"]\n",
        )
        .expect("write package");
        let packages = crate::package::PackageSet::load(dir.path()).expect("valid package");
        let table = routing().with_packages(std::sync::Arc::new(packages));
        let settings = OrchestrationConfig {
            create_process: "malbox.exec".into(),
            ..OrchestrationConfig::default()
        };
        let mut p = SubmissionParams::default();
        p.detonation.package = Some("watch".into());
        assert_eq!(
            p.validate(&settings, &table).unwrap_err(),
            [(
                "params.detonation.package".to_string(),
                "process creator malbox.exec does not provide exit, \
                 which detonation package watch needs (rule 0 reacts to process.exit)"
                    .to_string()
            )]
        );
        p.detonation.plugins = Some(vec!["malbox.exec".into()]);
        let errors = p.validate(&settings, &table).unwrap_err();
        assert_eq!(errors[0].0, "params.detonation.plugins");
        p.detonation.plugins = Some(vec!["malbox.agent".into()]);
        p.validate(&settings, &table)
            .expect("the guest agent reports exits");
        p.detonation.plugins = None;
        p.validate(&OrchestrationConfig::default(), &table)
            .expect("the default creator is the guest agent");
    }

    #[test]
    fn resolved_params_overlay_defaults() {
        let table = routing();
        let spec = table.analyzer("zip").unwrap();
        let mut p = SubmissionParams::default();
        assert_eq!(
            resolve_plugin_params(spec, &p).get("passwords"),
            Some(&Value::Array(vec![]))
        );
        p.plugin_params
            .entry("zip".into())
            .or_default()
            .insert("passwords".into(), serde_json::json!(["a"]));
        assert_eq!(
            resolve_plugin_params(spec, &p).get("passwords"),
            Some(&serde_json::json!(["a"]))
        );
    }

    #[test]
    fn unknown_fields_rejected() {
        assert!(
            serde_json::from_value::<SubmissionParams>(serde_json::json!({"bogus": 1})).is_err()
        );
        let p: SubmissionParams =
            serde_json::from_value(serde_json::json!({"detonate": "never"})).unwrap();
        assert_eq!(p.detonate, DetonateMode::Never);
    }

    #[test]
    fn package_params_checked_against_the_named_package() {
        let mut p = SubmissionParams::default();
        p.detonation.package = Some("dll".into());
        p.detonation
            .package_params
            .insert("function".into(), Value::from("Run"));
        p.validate(&OrchestrationConfig::default(), &routing())
            .expect("the dll package declares a string parameter `function`");
        p.detonation
            .package_params
            .insert("function".into(), Value::from(3));
        p.detonation
            .package_params
            .insert("bogus".into(), Value::from(1));
        assert_eq!(
            p.validate(&OrchestrationConfig::default(), &routing())
                .unwrap_err(),
            vec![
                (
                    "params.detonation.package_params.bogus".to_string(),
                    "unknown parameter".to_string()
                ),
                (
                    "params.detonation.package_params.function".to_string(),
                    "must be string".to_string()
                ),
            ]
        );
    }

    #[test]
    fn builtin_creators_are_accepted() {
        for creator in ["malbox.agent", "malbox.exec"] {
            let mut p = SubmissionParams::default();
            p.detonation.plugins = Some(vec![creator.into()]);
            p.validate(&OrchestrationConfig::default(), &routing())
                .expect("built-in process creator");
        }
    }

    #[test]
    fn participants_are_runners_creators_and_parameter_owners() {
        use crate::routing::ParticipantSpec;
        use malbox_plugin_core::jobs::PluginJob;

        let participant = |name: &str, job| {
            ParticipantSpec::new(
                name,
                BTreeSet::from([job]),
                BTreeMap::from([(
                    "clicks".to_string(),
                    ParameterConfig {
                        kind: ParameterKind::Int,
                        default: toml::Value::Integer(3),
                        description: None,
                        scope: ParameterScope::Task,
                    },
                )]),
                BTreeSet::new(),
            )
        };
        let table = routing().with_participants(vec![
            participant("clicker", PluginJob::RunDetonation),
            participant("clicker2", PluginJob::RunDetonation),
            participant("desktop", PluginJob::CreateProcess),
        ]);
        let mut p = SubmissionParams::default();
        p.detonation.plugins = Some(vec!["clicker".into(), "desktop".into()]);
        p.plugin_params
            .entry("clicker".into())
            .or_default()
            .insert("clicks".into(), Value::from(5));
        p.validate(&OrchestrationConfig::default(), &table)
            .expect("registered runner, creator and parameter");
        let spec = table.participant("clicker").expect("participant");
        assert_eq!(
            resolve_params(&spec.name, &spec.parameters, &p).get("clicks"),
            Some(&Value::from(5))
        );

        p.detonation.plugins = Some(vec!["clicker".into(), "clicker2".into()]);
        p.plugin_params
            .entry("clicker".into())
            .or_default()
            .insert("clicks".into(), Value::from("many"));
        assert_eq!(
            p.validate(&OrchestrationConfig::default(), &table)
                .unwrap_err(),
            vec![
                (
                    "params.plugin_params.clicker.clicks".to_string(),
                    "expected int".to_string()
                ),
                (
                    "params.detonation.plugins".to_string(),
                    "several plugins run the detonation: clicker, clicker2".to_string()
                ),
            ]
        );
        p.plugin_params.clear();
        p.detonation.plugins = Some(vec!["nope".into()]);
        assert_eq!(
            p.validate(&OrchestrationConfig::default(), &table)
                .unwrap_err(),
            vec![(
                "params.detonation.plugins".to_string(),
                "unknown plugin 'nope'".to_string()
            )]
        );
    }

    fn decl(kind: ParameterKind, default: toml::Value) -> ParameterConfig {
        ParameterConfig {
            kind,
            default,
            description: None,
            scope: ParameterScope::Task,
        }
    }

    fn admin(kind: ParameterKind, default: toml::Value) -> ParameterConfig {
        ParameterConfig {
            scope: ParameterScope::Admin,
            ..decl(kind, default)
        }
    }

    /// Host analyzer `zip` (with an operator-set admin `tool`), fetch
    /// connector `fetcher`, and guests `alpha` and `beta` declaring `enabled`
    /// with opposite defaults.
    fn mixed_routing() -> RoutingTable {
        let zip = routing().analyzer("zip").unwrap().clone();
        let mut zip_parameters = zip.parameters.clone();
        zip_parameters.insert("deep".into(), decl(ParameterKind::Bool, false.into()));
        zip_parameters.insert(
            "tool".into(),
            admin(ParameterKind::String, "/opt/7z".into()),
        );
        let fetcher = AnalyzerSpec {
            name: "fetcher".into(),
            parameters: BTreeMap::from([("k".into(), decl(ParameterKind::Int, 1.into()))]),
            connector: Some(malbox_plugin_core::manifest::ConnectorConfig::Fetch { priority: 0 }),
            ..zip.clone()
        };
        let alpha = BTreeMap::from([
            ("enabled".into(), decl(ParameterKind::Bool, true.into())),
            ("limit".into(), decl(ParameterKind::Int, 10.into())),
            ("label".into(), decl(ParameterKind::String, "x".into())),
            (
                "items".into(),
                decl(ParameterKind::List, toml::Value::from(vec!["a", "b"])),
            ),
            ("secret".into(), admin(ParameterKind::String, "op".into())),
        ]);
        let beta = BTreeMap::from([("enabled".into(), decl(ParameterKind::Bool, false.into()))]);
        RoutingTable::new(
            vec![
                AnalyzerSpec {
                    parameters: zip_parameters,
                    ..zip
                },
                fetcher,
            ],
            BTreeMap::from([("alpha".into(), alpha), ("beta".into(), beta)]),
            Vec::new(),
        )
    }

    fn submission(v: &Value) -> SubmissionParams {
        serde_json::from_value(serde_json::json!({ "plugin_params": v })).unwrap()
    }

    fn resolved(table: &RoutingTable, name: &str, p: &SubmissionParams) -> Value {
        Value::Object(resolve_params(
            name,
            table.plugin_parameters(name).expect("declarations"),
            p,
        ))
    }

    #[test]
    fn mixed_submission_resolves_per_recipient() {
        let table = mixed_routing();
        let p = submission(&serde_json::json!({
            "alpha": {"enabled": false, "limit": -7, "label": "true", "items": []},
            "zip": {"deep": true},
        }));
        p.validate(&OrchestrationConfig::default(), &table)
            .expect("declared task parameters");
        assert_eq!(
            resolved(&table, "alpha", &p),
            serde_json::json!({
                "enabled": false, "items": [], "label": "true", "limit": -7, "secret": "op"
            })
        );
        assert_eq!(
            resolved(&table, "beta", &p),
            serde_json::json!({"enabled": false})
        );
        assert_eq!(
            resolved(&table, "zip", &p),
            serde_json::json!({"deep": true, "passwords": [], "tool": "/opt/7z"})
        );
        let fresh = SubmissionParams::default();
        assert_eq!(
            resolved(&table, "alpha", &fresh),
            serde_json::json!({
                "enabled": true, "items": ["a", "b"], "label": "x", "limit": 10, "secret": "op"
            })
        );
        assert_eq!(table.plugin_parameters("fetcher"), None);
    }

    #[test]
    fn hidden_unknown_and_mistyped_plugin_params_are_all_reported() {
        let table = mixed_routing();
        let p = submission(&serde_json::json!({
            "alpha": {"enabled": "false", "bogus": 1, "secret": "mine"},
            "zip": {"tool": "/bin/sh", "deep": 1},
            "fetcher": {"k": 2},
            "nope": {},
        }));
        let errors = p
            .validate(&OrchestrationConfig::default(), &table)
            .unwrap_err();
        let expected: Vec<(String, String)> = [
            ("alpha.bogus", "unknown parameter"),
            ("alpha.enabled", "expected bool"),
            ("alpha.secret", "unknown parameter"),
            ("fetcher", "unknown plugin"),
            ("nope", "unknown plugin"),
            ("zip.deep", "expected bool"),
            ("zip.tool", "unknown parameter"),
        ]
        .iter()
        .map(|(f, m)| (format!("params.plugin_params.{f}"), (*m).to_string()))
        .collect();
        assert_eq!(errors, expected);
    }

    #[test]
    fn stale_stored_values_cannot_override_current_declarations() {
        let table = mixed_routing();
        // Stored before `secret` became admin-only, `limit` became an int
        // and `gone` was removed.
        let p = submission(&serde_json::json!({
            "alpha": {"secret": "mine", "limit": "9", "gone": true, "label": "kept"},
        }));
        assert_eq!(
            resolved(&table, "alpha", &p),
            serde_json::json!({
                "enabled": true, "items": ["a", "b"], "label": "kept", "limit": 10, "secret": "op"
            })
        );
    }

    fn pick_errors(p: &SubmissionParams) -> Vec<(String, String)> {
        p.validate(&OrchestrationConfig::default(), &routing())
            .unwrap_err()
    }

    #[test]
    fn invalid_pick_pattern_rejected() {
        let mut p = SubmissionParams::default();
        p.detonation.pick = vec!["[".into()];
        let errors = pick_errors(&p);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].0, "params.detonation.pick");
    }

    #[test]
    fn pick_with_detonate_never_rejected() {
        let mut p = SubmissionParams {
            detonate: DetonateMode::Never,
            ..Default::default()
        };
        p.detonation.pick = vec!["*.exe".into()];
        assert_eq!(
            pick_errors(&p),
            vec![(
                "params.detonation.pick".to_string(),
                "cannot be combined with detonate = never".to_string()
            )]
        );
    }

    #[test]
    fn pick_with_detonate_children_none_rejected() {
        let mut p = SubmissionParams {
            detonate_children: ChildDetonation::None,
            ..Default::default()
        };
        p.detonation.pick = vec!["*.exe".into()];
        assert_eq!(
            pick_errors(&p),
            vec![(
                "params.detonation.pick".to_string(),
                "cannot be combined with detonate_children = none".to_string()
            )]
        );
    }

    #[test]
    fn pick_matches_full_path_or_base_name() {
        let mut p = SubmissionParams::default();
        p.detonation.pick = vec!["b.exe".into(), "sub/c.*".into()];
        let set = p.pick_set().unwrap();
        assert!(pick_matches(&set, "sub/B.EXE"));
        assert!(pick_matches(&set, "b.exe"));
        assert!(pick_matches(&set, "sub/c.dll"));
        assert!(!pick_matches(&set, "c.dll"));
        assert!(!pick_matches(&set, "sub/ab.exe"));
    }

    #[test]
    fn too_many_pick_patterns_rejected() {
        let mut p = SubmissionParams::default();
        p.detonation.pick = (0..33).map(|i| format!("{i}.exe")).collect();
        assert_eq!(
            pick_errors(&p),
            vec![(
                "params.detonation.pick".to_string(),
                "at most 32 patterns".to_string()
            )]
        );
    }

    #[test]
    fn pick_set_matches_case_insensitively_across_dirs() {
        let mut p = SubmissionParams::default();
        assert!(p.pick_set().is_none());
        p.detonation.pick = vec!["*.exe".into()];
        let set = p.pick_set().unwrap();
        assert!(set.is_match("dir/SETUP.EXE"));
        assert!(!set.is_match("lib.dll"));
    }
}
