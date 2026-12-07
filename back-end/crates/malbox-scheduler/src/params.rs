//! Per-submission analysis parameters, stored in `tasks.params`.

use std::collections::BTreeMap;

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use malbox_config::OrchestrationConfig;
use malbox_plugin_manifest::ParameterKind;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tracing::warn;

use crate::package::PACKAGES;
use crate::routing::{AnalyzerSpec, RoutingTable};

/// Whether the submitted sample is detonated.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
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

/// Which children may be detonated.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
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
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct InitialData {
    /// Candidate passwords for encrypted archives and documents.
    pub passwords: Vec<String>,
}

/// Per-submission overrides of how the root sample is detonated.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct DetonationOverrides {
    /// Name of the detonation profile to use instead of the matched one.
    pub profile: Option<String>,
    /// Launch package (e.g. `exe`, `dll`, `shell`) instead of the type default.
    pub package: Option<String>,
    /// Export to call when the sample is launched as a DLL.
    pub dll_function: Option<String>,
    /// Glob patterns (case-insensitive), each matched against an archive member's full path and
    /// its base name; only matching members are detonated.
    pub pick: Vec<String>,
}

/// Analysis options chosen at submission time; unset limits fall back to the configured caps.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors the JSON submission schema, where each flag is an independent switch"
)]
pub struct SubmissionParams {
    /// Whether the submitted sample is detonated.
    pub detonate: DetonateMode,
    /// Which extracted children may be detonated.
    pub detonate_children: ChildDetonation,
    /// Maximum artifact depth below the root.
    pub max_depth: Option<u32>,
    /// Maximum number of analysed artifacts in the task.
    pub max_artifacts: Option<u32>,
    /// Maximum number of detonations in the task.
    pub max_detonations: Option<u32>,
    /// Maximum total bytes of stored artifacts in the task.
    pub max_total_bytes: Option<u64>,
    /// Per-artifact analysis time limit, in seconds.
    pub max_artifact_time_secs: Option<u64>,
    /// Whole-task deadline, in seconds.
    pub deadline_secs: Option<u64>,
    /// Ask plugins for slower, more thorough analysis.
    pub deep_scan: bool,
    /// Run every job even when a cached result exists.
    pub ignore_cache: bool,
    /// Disable plugins' recursion-prevention rules.
    pub ignore_recursion_prevention: bool,
    /// Analyse artifacts that filtering would otherwise skip.
    pub ignore_filtering: bool,
    /// Analyse artifacts above the configured size limit.
    pub ignore_size: bool,
    /// Detonate each file without staging its archive siblings next to it.
    pub detonate_alone: bool,
    /// Parameters per plugin name, validated against each manifest.
    pub plugin_params: BTreeMap<String, BTreeMap<String, Value>>,
    /// Data handed to plugins before analysis starts.
    pub initial_data: InitialData,
    /// Overrides for detonating the root sample.
    pub detonation: DetonationOverrides,
}

fn kind_name(kind: ParameterKind) -> &'static str {
    match kind {
        ParameterKind::Bool => "bool",
        ParameterKind::Int => "int",
        ParameterKind::String => "string",
        ParameterKind::List => "list",
    }
}

fn value_matches(kind: ParameterKind, v: &Value) -> bool {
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
            let Some(spec) = routing.analyzer(plugin) else {
                errors.push((
                    format!("params.plugin_params.{plugin}"),
                    "unknown plugin".to_string(),
                ));
                continue;
            };
            for (key, value) in values {
                let field = format!("params.plugin_params.{plugin}.{key}");
                match spec.parameters.get(key) {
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
            && !PACKAGES.contains(&package.as_str())
        {
            errors.push((
                "params.detonation.package".to_string(),
                "unknown package".to_string(),
            ));
        }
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

/// Manifest defaults overlaid with the submission's values for `spec`.
pub fn resolve_plugin_params(spec: &AnalyzerSpec, params: &SubmissionParams) -> Map<String, Value> {
    let mut out: Map<String, Value> = spec
        .parameters
        .iter()
        .map(|(k, p)| {
            let v = serde_json::to_value(&p.default).unwrap_or(Value::Null);
            (k.clone(), v)
        })
        .collect();
    if let Some(overrides) = params.plugin_params.get(&spec.name) {
        for (k, v) in overrides {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::{DetonationProfile, anchored};
    use malbox_database::repositories::machinery::MachinePlatform;
    use malbox_plugin_manifest::{ParameterConfig, Stage};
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
            BTreeSet::new(),
            vec![DetonationProfile {
                name: "win".into(),
                accepts: anchored(".*").unwrap(),
                platform: MachinePlatform::Windows,
                arch: None,
                snapshot: None,
                tags: vec![],
                guest_plugins: vec![],
                timeout: Duration::from_mins(1),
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
        assert!(errors.contains(&(
            "params.plugin_params.zip.passwords".to_string(),
            "expected list".to_string()
        )));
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
