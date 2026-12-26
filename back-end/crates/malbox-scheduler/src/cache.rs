//! Host-job result cache keys.

use std::collections::BTreeMap;

use malbox_plugin_core::manifest::ConnectorConfig;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::params::{SubmissionParams, resolve_plugin_params};
use crate::routing::AnalyzerSpec;

/// Submission switches that change what a host job produces and so belong in its cache key.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ScanFlags {
    /// Whether the submission requested a deep scan.
    pub(crate) deep_scan: bool,
    /// Whether the submission disabled artifact filtering.
    pub(crate) ignore_filtering: bool,
}

/// Lowercase hex SHA-256 over everything that influences a host job's output:
/// the artifact, the plugin and its fingerprint, the parameters and the scan
/// switches.
pub(crate) fn cache_key(
    artifact_sha256: &str,
    plugin: &str,
    fingerprint: &str,
    params: &Map<String, Value>,
    flags: ScanFlags,
) -> String {
    let ScanFlags {
        deep_scan,
        ignore_filtering,
    } = flags;
    let sorted: BTreeMap<&String, &Value> = params.iter().collect();
    let params = serde_json::to_string(&sorted).unwrap_or_default();
    let input = format!(
        "v2|{artifact_sha256}|{plugin}|{fingerprint}|{params}|deep_scan={deep_scan}|ignore_filtering={ignore_filtering}"
    );
    hex::encode(Sha256::digest(input.as_bytes()))
}

/// Result-cache key of host plugin `spec` analysing the artifact
/// `artifact_sha256` for a task submitted with `params`.
pub(crate) fn host_job_key(
    artifact_sha256: &str,
    spec: &AnalyzerSpec,
    params: &SubmissionParams,
) -> String {
    cache_key(
        artifact_sha256,
        &spec.name,
        &spec.fingerprint,
        &resolve_plugin_params(spec, params),
        ScanFlags {
            deep_scan: params.deep_scan,
            ignore_filtering: params.ignore_filtering,
        },
    )
}

/// Whether a host job's result may be stored in and replayed from the result cache.
pub(crate) fn is_cacheable(spec: &AnalyzerSpec, params: &SubmissionParams) -> bool {
    spec.cacheable
        && !spec.uses_indicators
        && spec.monitored_keys.is_empty()
        && !params.ignore_cache
        // Final-stage plugins, indicator and task connectors read other
        // plugins' output.
        && !spec.once_per_task()
        && matches!(
            spec.connector,
            None | Some(ConnectorConfig::Artifact { .. })
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn map(v: &Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    const PLAIN: ScanFlags = ScanFlags {
        deep_scan: false,
        ignore_filtering: false,
    };
    const DEEP: ScanFlags = ScanFlags {
        deep_scan: true,
        ignore_filtering: false,
    };

    #[test]
    fn key_is_stable() {
        let p = map(&json!({"a": 1}));
        let k1 = cache_key("abc", "zip", "fp-1", &p, PLAIN);
        let k2 = cache_key("abc", "zip", "fp-1", &p, PLAIN);
        assert_eq!(k1, k2);
        assert_eq!(k1.len(), 64);
        assert!(
            k1.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_ne!(k1, cache_key("abc", "zip", "fp-2", &p, PLAIN));
        assert_ne!(k1, cache_key("abc", "zip", "fp-1", &p, DEEP));
    }

    /// Host analyzer `zip` whose admin parameter `tool` is set to `tool`.
    fn zip(tool: &str) -> AnalyzerSpec {
        use malbox_plugin_core::manifest::{ParameterConfig, ParameterKind, ParameterScope, Stage};

        AnalyzerSpec {
            name: "zip".into(),
            version: "1.0.0".into(),
            fingerprint: "fp".into(),
            stage: Stage::Extract,
            category: "extract".into(),
            accepts: crate::routing::anchored("archive/zip").unwrap(),
            rejects: None,
            sources_exclude: vec![],
            timeout: std::time::Duration::from_mins(1),
            cacheable: true,
            recursion_prevention: vec![],
            uses_indicators: false,
            monitored_keys: vec![],
            parameters: BTreeMap::from([(
                "tool".to_string(),
                ParameterConfig {
                    kind: ParameterKind::String,
                    default: tool.into(),
                    description: None,
                    scope: ParameterScope::Admin,
                },
            )]),
            connector: None,
        }
    }

    #[test]
    fn host_job_key_follows_the_effective_admin_value_but_not_other_plugins() {
        let plain = SubmissionParams::default();
        let other: SubmissionParams = serde_json::from_value(json!({
            "plugin_params": {"alpha": {"enabled": false}, "zip": {"tool": "/bin/sh"}}
        }))
        .unwrap();
        let planned = host_job_key("s", &zip("/opt/7z"), &plain);
        assert_eq!(planned, host_job_key("s", &zip("/opt/7z"), &other));
        // A job planned before the operator changed `tool` and run after it
        // must not be stored under the key it was planned with.
        assert_ne!(planned, host_job_key("s", &zip("/usr/bin/7z"), &plain));
    }

    #[test]
    fn final_stage_plugins_are_not_cacheable() {
        let params = SubmissionParams::default();
        let mut spec = zip("/opt/7z");
        assert!(is_cacheable(&spec, &params));
        spec.stage = malbox_plugin_core::manifest::Stage::Final;
        assert!(!is_cacheable(&spec, &params));
    }

    #[test]
    fn key_ignores_param_order() {
        let mut a = Map::new();
        a.insert("x".into(), json!(1));
        a.insert("y".into(), json!([true]));
        let mut b = Map::new();
        b.insert("y".into(), json!([true]));
        b.insert("x".into(), json!(1));
        assert_eq!(
            cache_key("s", "p", "1", &a, PLAIN),
            cache_key("s", "p", "1", &b, PLAIN)
        );
    }
}
