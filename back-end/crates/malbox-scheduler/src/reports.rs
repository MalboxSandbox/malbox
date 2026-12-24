//! The reports a final-stage job reads: every report of its task except
//! those of other final-stage jobs.

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::Arc;

use async_trait::async_trait;
use malbox_database::repositories::artifacts::TaskArtifact;
use malbox_database::repositories::plugin_reports::{self, PluginReport};
use malbox_database::repositories::tasks::Task;
use malbox_plugin_core::manifest::Stage;
use malbox_plugin_core::report::{ReportArtifact, ReportEntry, ReportError, ReportReader};
use tokio::sync::OnceCell;
use tracing::warn;

use crate::OrchestratorCore;
use crate::error::SchedulerError;
use crate::jobctx::{TaskGraph, artifact_name, job_stages, report_stage, sdk_classification};

/// A visible report and the stage of the job that wrote it.
type Visible = (PluginReport, Option<Stage>);

/// The reports of one task, as one final-stage job sees them.
pub(crate) struct TaskReports {
    core: Arc<OrchestratorCore>,
    task: Task,
    /// The visible reports, read on first use. They cannot change while the
    /// job runs: every other job of the task has finished, and the reports
    /// other final-stage jobs write are hidden.
    visible: OnceCell<Vec<Visible>>,
}

impl std::fmt::Debug for TaskReports {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskReports")
            .field("task_id", &self.task.id)
            .finish_non_exhaustive()
    }
}

impl TaskReports {
    pub(crate) fn new(core: Arc<OrchestratorCore>, task: Task) -> Self {
        Self {
            core,
            task,
            visible: OnceCell::new(),
        }
    }

    /// Every report of the task not written by a final-stage job, ordered
    /// by artifact then plugin.
    async fn visible(&self) -> Result<&[Visible], ReportError> {
        self.visible
            .get_or_try_init(|| async {
                let stages = job_stages(&self.core, self.task.id).await?;
                Ok::<_, SchedulerError>(
                    plugin_reports::fetch_plugin_reports_for_task(&self.core.db, self.task.id)
                        .await?
                        .into_iter()
                        .filter_map(|r| {
                            let stage = report_stage(&r, &stages);
                            (stage != Some(Stage::Final)).then_some((r, stage))
                        })
                        .collect(),
                )
            })
            .await
            .map(Vec::as_slice)
            .map_err(|e| self.failed(e))
    }

    /// Log a backend failure, which the plugin only sees as text, and turn
    /// it into the plugin's error.
    fn failed(&self, e: impl Display) -> ReportError {
        warn!(task_id = self.task.id, error = %e, "serving reports to a final-stage job failed");
        ReportError::Failed(e.to_string())
    }
}

#[async_trait]
impl ReportReader for TaskReports {
    async fn index(&self) -> Result<Vec<ReportEntry>, ReportError> {
        let visible = self.visible().await?;
        let graph = TaskGraph::load(&self.core.db, self.task.id)
            .await
            .map_err(|e| self.failed(e))?;
        let by_id: HashMap<i64, &TaskArtifact> =
            graph.artifacts.iter().map(|a| (a.id, a)).collect();
        Ok(visible
            .iter()
            .filter_map(|(r, stage)| {
                let a = by_id.get(&r.artifact_id)?;
                let mut artifact = ReportArtifact::default();
                artifact.sha256.clone_from(&a.sha256);
                artifact.kind.clone_from(&a.artifact_type);
                artifact.name = artifact_name(&self.task, a, &graph.edges);
                artifact.depth = u32::try_from(a.depth).unwrap_or(0);
                let mut entry = ReportEntry::default();
                entry.id = r.id;
                entry.plugin.clone_from(&r.plugin_name);
                entry.display_name.clone_from(&r.display_name);
                entry.version.clone_from(&r.plugin_version);
                entry.artifact = artifact;
                entry.stage = stage.map(|s| s.as_str().to_owned());
                entry.classification = r.classification.map(sdk_classification);
                entry.score = r.score.and_then(|s| u8::try_from(s).ok());
                entry.labels.clone_from(&r.labels);
                entry.summary.clone_from(&r.summary);
                Some(entry)
            })
            .collect())
    }

    async fn report(&self, id: i32) -> Result<String, ReportError> {
        let (row, _) = self
            .visible()
            .await?
            .iter()
            .find(|(r, _)| r.id == id)
            .ok_or(ReportError::NotFound(id))?;
        // The stored path, not one derived from this task: a cache replay
        // points at the report of the task that ran first.
        match self.core.blobs.get_report(&row.report_path).await {
            Ok(Some(bytes)) => String::from_utf8(Vec::from(bytes))
                .map_err(|_| self.failed(format_args!("report {id} is not UTF-8"))),
            Ok(None) => Err(self.failed(format_args!("report {id} is missing from storage"))),
            Err(e) => Err(self.failed(e)),
        }
    }
}
