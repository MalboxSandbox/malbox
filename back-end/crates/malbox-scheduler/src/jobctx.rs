//! The per-job config map sent to plugins (`malbox_plugin_core::job_config`).

use std::collections::{HashMap, HashSet};

use malbox_database::PgPool;
use malbox_database::repositories::artifacts::{self, ArtifactEdge, TaskArtifact};
use malbox_database::repositories::jobs::{self, Job};
use malbox_database::repositories::plugin_reports::{self, DbClassification, PluginReport};
use malbox_database::repositories::tasks::Task;
use malbox_plugin_core::job_config::{self, AncestryEntry};
use malbox_plugin_core::manifest::{ConnectorConfig, Stage};
use malbox_plugin_core::report::{Classification, Indicator, TaskSummary};
use serde_json::Value;

use crate::OrchestratorCore;
use crate::aggregate::rollup_plugin_reports;
use crate::error::Result;
use crate::params::resolve_plugin_params;
use crate::plan::DetonationRequest;
use crate::routing::AnalyzerSpec;
use crate::submission::task_params;

/// Most indicators handed to one job.
pub(crate) const MAX_INDICATORS: usize = 1000;

/// Earliest incoming edge of `id` that is not a self-loop.
pub(crate) fn earliest_parent_edge(edges: &[ArtifactEdge], id: i64) -> Option<&ArtifactEdge> {
    edges
        .iter()
        .filter(|e| e.child_artifact_id == id && e.parent_artifact_id != id)
        .min_by_key(|e| e.created_on)
}

/// Ancestors of `id` along earliest parent edges, root first, each with the
/// relation of the edge into it (`"root"` for the root).
fn ancestry(edges: &[ArtifactEdge], id: i64) -> Vec<(i64, String)> {
    let mut chain = Vec::new();
    let mut seen = HashSet::from([id]);
    let mut current = id;
    while let Some(edge) = earliest_parent_edge(edges, current) {
        let parent = edge.parent_artifact_id;
        if !seen.insert(parent) {
            break;
        }
        let relation = earliest_parent_edge(edges, parent)
            .map_or_else(|| "root".to_string(), |e| e.relation.clone());
        chain.push((parent, relation));
        current = parent;
    }
    chain.reverse();
    chain
}

/// Display name of an artifact: its earliest incoming edge name, or the
/// task target for the root.
pub(crate) fn artifact_name(
    task: &Task,
    artifact: &TaskArtifact,
    edges: &[ArtifactEdge],
) -> String {
    match earliest_parent_edge(edges, artifact.id) {
        Some(edge) => edge
            .name
            .clone()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| artifact.sha256.clone()),
        None if !task.target.is_empty() => task.target.clone(),
        None => artifact.sha256.clone(),
    }
}

/// A task's artifacts and edges, loaded once and shared by everything one
/// job needs from them.
pub(crate) struct TaskGraph {
    pub(crate) artifacts: Vec<TaskArtifact>,
    pub(crate) edges: Vec<ArtifactEdge>,
}

impl TaskGraph {
    pub(crate) async fn load(db: &PgPool, task_id: i32) -> Result<Self> {
        Ok(Self {
            artifacts: artifacts::fetch_task_artifacts_untraced(db, task_id).await?,
            edges: artifacts::fetch_task_edges(db, task_id).await?,
        })
    }
}

/// [`build_job_config_with`] over a freshly loaded [`TaskGraph`].
pub(crate) async fn build_job_config(
    core: &OrchestratorCore,
    task: &Task,
    job: &Job,
    artifact: &TaskArtifact,
    spec: Option<&AnalyzerSpec>,
) -> Result<HashMap<String, String>> {
    let graph = TaskGraph::load(&core.db, task.id).await?;
    build_job_config_with(core, task, job, artifact, spec, &graph).await
}

#[expect(
    clippy::too_many_lines,
    reason = "one flat map of every job-config key; splitting it hides the full key set"
)]
pub(crate) async fn build_job_config_with(
    core: &OrchestratorCore,
    task: &Task,
    job: &Job,
    artifact: &TaskArtifact,
    spec: Option<&AnalyzerSpec>,
    graph: &TaskGraph,
) -> Result<HashMap<String, String>> {
    let params = task_params(task);
    let all_artifacts = &graph.artifacts;
    let edges = &graph.edges;
    let by_id: HashMap<i64, &TaskArtifact> = all_artifacts.iter().map(|a| (a.id, a)).collect();

    let timeout_secs = match spec {
        Some(spec) => spec.timeout.as_secs(),
        None => job
            .detonation
            .clone()
            .and_then(|v| serde_json::from_value::<DetonationRequest>(v).ok())
            .map_or_else(
                || u64::try_from(task.timeout).unwrap_or(0),
                |r| r.timeout_secs,
            ),
    };

    let analysed =
        i64::try_from(all_artifacts.iter().filter(|a| a.analyze).count()).unwrap_or(i64::MAX);
    let remaining = (i64::from(task.max_artifacts) - analysed).max(0);
    let max_artifacts = remaining.min(i64::from(core.settings.max_artifacts_per_job));
    let max_file_size = if params.ignore_size {
        u64::MAX
    } else {
        core.settings.max_file_size
    };
    let stored: u64 = all_artifacts
        .iter()
        .filter(|a| a.storage_path.is_some())
        .map(|a| u64::try_from(a.size_bytes).unwrap_or(0))
        .sum();
    let remaining_bytes = u64::try_from(task.max_total_bytes)
        .unwrap_or(0)
        .saturating_sub(stored);

    let lineage = ancestry(edges, artifact.id);
    let ancestry_entries: Vec<AncestryEntry<&str>> = lineage
        .iter()
        .filter_map(|(id, relation)| {
            let a = by_id.get(id)?;
            Some(AncestryEntry::new(
                a.sha256.as_str(),
                a.artifact_type.as_str(),
                relation.as_str(),
            ))
        })
        .collect();
    let ancestry_json =
        serde_json::to_string(&ancestry_entries).expect("ancestry entries are plain strings");

    let resolved = spec
        .map(|s| resolve_plugin_params(s, &params))
        .unwrap_or_default();

    let mut config = HashMap::from([
        (
            job_config::ANALYSIS_TIMEOUT.to_string(),
            timeout_secs.to_string(),
        ),
        (job_config::JOB_ID.to_string(), job.id.to_string()),
        (job_config::ARTIFACT_ID.to_string(), artifact.id.to_string()),
        (
            job_config::ARTIFACT_SHA256.to_string(),
            artifact.sha256.clone(),
        ),
        (
            job_config::ARTIFACT_TYPE.to_string(),
            artifact.artifact_type.clone(),
        ),
        (
            job_config::ARTIFACT_NAME.to_string(),
            artifact_name(task, artifact, edges),
        ),
        (
            job_config::ARTIFACT_DEPTH.to_string(),
            artifact.depth.to_string(),
        ),
        (
            job_config::MAX_ARTIFACTS.to_string(),
            max_artifacts.to_string(),
        ),
        (
            job_config::MAX_FILE_SIZE.to_string(),
            max_file_size.to_string(),
        ),
        (
            job_config::REMAINING_BYTES.to_string(),
            remaining_bytes.to_string(),
        ),
        (
            job_config::DEEP_SCAN.to_string(),
            params.deep_scan.to_string(),
        ),
        (job_config::SHARED.to_string(), task.shared_data.to_string()),
        (job_config::ANCESTRY.to_string(), ancestry_json),
        (
            job_config::PARAMS.to_string(),
            Value::Object(resolved).to_string(),
        ),
    ]);

    if let Some(state) = &job.continuation {
        config.insert(job_config::CONTINUATION.to_string(), state.clone());
    }

    if spec.is_some_and(|s| s.uses_indicators) {
        let mut indicators = Vec::new();
        let ids = std::iter::once(artifact.id).chain(lineage.iter().rev().map(|(id, _)| *id));
        for id in ids {
            if indicators.len() >= MAX_INDICATORS {
                break;
            }
            for report in plugin_reports::fetch_plugin_reports_for_artifact(&core.db, id).await? {
                if let Value::Array(items) = report.indicators {
                    indicators.extend(items);
                }
            }
        }
        indicators.truncate(MAX_INDICATORS);
        config.insert(
            job_config::INDICATORS.to_string(),
            Value::Array(indicators).to_string(),
        );
    }

    if let Some(AnalyzerSpec {
        stage,
        connector: Some(ConnectorConfig::Indicator { kinds, .. }),
        ..
    }) = spec
    {
        // Only earlier stages are done when this one starts: reports of its
        // own stage (its own previous answer among them) would make the
        // input depend on timing.
        let stages = job_stages(core, task.id).await?;
        let reports = plugin_reports::fetch_plugin_reports_for_artifact(&core.db, artifact.id)
            .await?
            .into_iter()
            .filter(|r| report_stage(r, &stages).is_none_or(|s| s < *stage));
        let indicators = matching_indicators(reports.map(|r| r.indicators), kinds);
        config.insert(
            job_config::INDICATORS.to_string(),
            serde_json::to_string(&indicators).unwrap_or_else(|_| "[]".to_owned()),
        );
    }

    if spec.is_some_and(|s| s.stage == Stage::Final) {
        config.insert(job_config::REPORTS.to_string(), "true".to_owned());
    }
    if spec.is_some_and(|s| s.connector == Some(ConnectorConfig::Task {})) {
        let summary = task_summary(core, task, artifact).await?;
        config.insert(
            job_config::TASK_SUMMARY.to_string(),
            serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_owned()),
        );
    }

    Ok(config)
}

/// The completed `task`, whose root artifact is `root`, as a task connector
/// receives it. Reports of task connectors are left out: they run together,
/// after everything the summary describes.
async fn task_summary(
    core: &OrchestratorCore,
    task: &Task,
    root: &TaskArtifact,
) -> Result<TaskSummary> {
    let stages = job_stages(core, task.id).await?;
    let reports: Vec<PluginReport> =
        plugin_reports::fetch_plugin_reports_for_task(&core.db, task.id)
            .await?
            .into_iter()
            .filter(|r| report_stage(r, &stages) != Some(Stage::Final))
            .collect();
    // Labels in a borrowed pass: the rollup consumes the reports.
    let mut labels: Vec<String> = Vec::new();
    for label in reports.iter().flat_map(|r| &r.labels) {
        if !labels.contains(label) {
            labels.push(label.clone());
        }
    }
    let rollup = rollup_plugin_reports(reports);
    Ok(TaskSummary {
        task_id: task.id,
        target: task.target.clone(),
        sha256: root.sha256.clone(),
        tags: task.tags.clone().unwrap_or_default(),
        verdict: rollup.verdict.map(sdk_classification),
        score: rollup.score,
        labels,
        indicators: rollup.indicators,
        ttps: rollup.ttps,
    })
}

pub(crate) fn sdk_classification(c: DbClassification) -> Classification {
    match c {
        DbClassification::Clean => Classification::Clean,
        DbClassification::Unknown => Classification::Unknown,
        DbClassification::Suspicious => Classification::Suspicious,
        DbClassification::Malicious => Classification::Malicious,
    }
}

/// The stage of every job of task `task_id`, by job id.
pub(crate) async fn job_stages(
    core: &OrchestratorCore,
    task_id: i32,
) -> Result<HashMap<i64, Stage>> {
    Ok(jobs::fetch_task_jobs(&core.db, task_id)
        .await?
        .into_iter()
        .filter_map(|j| {
            let stage = Stage::ALL.into_iter().find(|s| s.as_str() == j.stage)?;
            Some((j.id, stage))
        })
        .collect())
}

/// The stage of the job that wrote `report`; `None` when it is not a job
/// of this task.
pub(crate) fn report_stage(report: &PluginReport, stages: &HashMap<i64, Stage>) -> Option<Stage> {
    report.job_id.and_then(|id| stages.get(&id).copied())
}

/// The indicators among the JSON arrays `reports` whose `kind` is one of
/// `kinds`, as bare kind and canonical value, without empty values,
/// deduplicated (first wins), at most [`MAX_INDICATORS`].
fn matching_indicators(reports: impl Iterator<Item = Value>, kinds: &[String]) -> Vec<Indicator> {
    let mut seen = HashSet::new();
    let mut matching = Vec::new();
    for item in reports
        .filter_map(|r| match r {
            Value::Array(items) => Some(items),
            _ => None,
        })
        .flatten()
    {
        let Ok(indicator) = serde_json::from_value::<Indicator>(item) else {
            continue;
        };
        if !kinds.iter().any(|k| k == indicator.kind.as_str()) {
            continue;
        }
        let value = indicator.kind.canonical_value(&indicator.value);
        if value.is_empty() || !seen.insert((indicator.kind.clone(), value.clone())) {
            continue;
        }
        matching.push(Indicator::new(indicator.kind, value));
        if matching.len() >= MAX_INDICATORS {
            break;
        }
    }
    matching
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;

    fn edge(parent: i64, child: i64, relation: &str, secs: i64) -> ArtifactEdge {
        ArtifactEdge {
            task_id: 1,
            parent_artifact_id: parent,
            child_artifact_id: child,
            relation: relation.into(),
            source_job_id: None,
            source_plugin: None,
            name: Some(format!("n{child}")),
            created_on: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(secs),
            plugin_analyze: false,
        }
    }

    #[test]
    fn ancestry_follows_earliest_edges_root_first() {
        let edges = vec![
            edge(1, 2, "extracted", 1),
            edge(2, 3, "dropped", 2),
            edge(1, 3, "extracted", 3),
            edge(1, 1, "extracted", 4),
        ];
        assert_eq!(
            ancestry(&edges, 3),
            vec![(1, "root".to_string()), (2, "extracted".to_string())]
        );
        assert_eq!(ancestry(&edges, 1), Vec::new());
        assert_eq!(
            earliest_parent_edge(&edges, 3).unwrap().parent_artifact_id,
            2
        );
    }
}
