//! What a task's results are missing, on the wire.
//!
//! [`TaskGap`] and [`JobGap`](malbox_database::outcome::JobGap) serialize as
//! they are; the schemas here describe them.

use malbox_database::PgPool;
use malbox_database::outcome::{CancelCause, DropReason, ErrorCode, SkipReason};
use malbox_database::repositories::artifacts::fetch_task_artifacts;
use malbox_database::repositories::jobs::{Job, fetch_task_jobs};
use malbox_plugin_core::report::GapCode;
use malbox_scheduler::gaps::{TaskGap, task_gaps};
use serde::Serialize;
use utoipa::openapi::RefOr;
use utoipa::openapi::schema::{ObjectBuilder, Schema, Type};
use utoipa::{PartialSchema, ToSchema};

use super::{Result, error::Error};

/// What the results of task `task_id` are missing; empty when the analysis
/// is complete.
///
/// # Errors
///
/// Returns [`Error::Internal`] on a database failure.
pub(super) async fn fetch_task_gaps(pool: &PgPool, task_id: i32) -> Result<Vec<TaskGap>> {
    let artifacts = fetch_task_artifacts(pool, task_id)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?;
    let jobs = fetch_task_jobs(pool, task_id)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?;
    Ok(task_gaps(&artifacts, &jobs))
}

/// Why a job did not complete; every field is `null` when it did. A job
/// waiting for a retry keeps the code and message of its last attempt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub(crate) struct JobOutcome {
    /// Why the last attempt failed; `null` when it did not fail.
    pub error_code: Option<ErrorCode>,
    /// Why the job was closed without running; `null` unless it was skipped.
    pub skip_reason: Option<SkipReason>,
    /// What canceled the job; `null` unless it was canceled.
    pub canceled_by: Option<CancelCause>,
    /// The failure in words, or why the job was skipped or canceled. For
    /// display: its text is not fixed, the codes are.
    pub error_message: Option<String>,
}

impl JobOutcome {
    pub(crate) fn of(job: &Job) -> Self {
        Self {
            error_code: job.error_code,
            skip_reason: job.skip_reason,
            canceled_by: job.canceled_by,
            error_message: job.error_message.clone(),
        }
    }
}

/// Schema of [`GapCode`], whose crate does not know OpenAPI.
pub(crate) struct GapCodeSchema;

impl PartialSchema for GapCodeSchema {
    fn schema() -> RefOr<Schema> {
        ObjectBuilder::new()
            .schema_type(Type::String)
            .enum_values(Some(
                GapCode::ALL
                    .iter()
                    .chain([&GapCode::Unknown])
                    .map(|code| code.as_str()),
            ))
            .description(Some(
                "What kind of data a completed job is missing, and why. See \
                 [gap codes](/reference/orchestration/tasks#gap-codes).",
            ))
            .into()
    }
}

impl ToSchema for GapCodeSchema {
    fn name() -> std::borrow::Cow<'static, str> {
        "GapCode".into()
    }
}

/// Something a completed job's results are missing.
#[derive(utoipa::ToSchema)]
#[schema(as = JobGap)]
#[expect(
    dead_code,
    reason = "OpenAPI description of `malbox_database::outcome::JobGap`"
)]
pub(crate) struct JobGapSchema {
    /// Plugin whose results are incomplete; for detonations, one of the
    /// plugins that took part.
    plugin: String,
    /// What kind of data is missing.
    code: GapCodeSchema,
    /// What is missing, in words.
    #[schema(example = "3 uploads were cut short")]
    message: String,
    /// How many items (events, files, runs) are affected. Omitted when not
    /// known.
    count: Option<u64>,
    /// The setting or plugin parameter that raises the limit. Omitted when
    /// none does.
    setting: Option<String>,
    /// Analyzer inside a plugin that bundles several. Omitted when the gap is
    /// not about one of them.
    source: Option<String>,
    /// Report section the data is missing from. Omitted when it is not one.
    section: Option<String>,
}

/// Why something is missing: `kind` names the vocabulary of `code`.
#[derive(utoipa::ToSchema)]
#[schema(as = TaskGapCause)]
#[serde(tag = "kind", content = "code", rename_all = "snake_case")]
#[expect(
    dead_code,
    reason = "OpenAPI description of `malbox_scheduler::gaps::TaskGapCause`"
)]
enum TaskGapCauseSchema {
    /// A completed job is missing data.
    Gap(GapCodeSchema),
    /// A job failed.
    JobFailed(ErrorCode),
    /// A limit closed a job before it ran.
    JobSkipped(SkipReason),
    /// A limit kept an artifact from being analysed or stored.
    ArtifactDropped(DropReason),
    /// An artifact's or a job's analysis was canceled.
    Canceled(CancelCause),
}

/// One thing missing from a task's results.
#[derive(utoipa::ToSchema)]
#[schema(as = TaskGap)]
#[expect(
    dead_code,
    reason = "OpenAPI description of `malbox_scheduler::gaps::TaskGap`"
)]
pub(crate) struct TaskGapSchema {
    #[serde(flatten)]
    cause: TaskGapCauseSchema,
    /// What is missing, in words. For display: its text is not fixed, `kind`
    /// and `code` are.
    #[schema(example = "2 files not analysed: nested too deep")]
    message: String,
    /// How many items are affected: jobs, artifacts, or what the gap counts.
    /// Omitted when not known.
    count: Option<u64>,
    /// The setting or plugin parameter that raises the limit. Omitted when
    /// none does.
    #[schema(example = "max_depth")]
    setting: Option<String>,
    /// Plugin whose results are missing. Omitted for artifacts.
    plugin: Option<String>,
    /// Analyzer inside a plugin that bundles several. Omitted when the gap is
    /// not about one of them.
    source: Option<String>,
    /// Report section the data is missing from. Omitted when it is not one.
    section: Option<String>,
    /// The artifact concerned. Omitted when there are several.
    artifact_id: Option<i64>,
    /// The job concerned. Omitted when there are several or none.
    job_id: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::auth::testdb::TestDb;
    use malbox_database::repositories::jobs::{JobEnd, NewJob, end_job, insert_job};
    use malbox_scheduler::gaps::TaskGapCause;
    use serde_json::{Value, json};

    fn gap(cause: TaskGapCause) -> TaskGap {
        TaskGap {
            cause,
            message: "m".into(),
            count: None,
            setting: None,
            plugin: None,
            source: None,
            section: None,
            artifact_id: None,
            job_id: None,
        }
    }

    #[test]
    fn every_kind_of_gap_names_its_code() {
        for (cause, kind, code) in [
            (TaskGapCause::Gap(GapCode::EventsLost), "gap", "events_lost"),
            (
                TaskGapCause::JobFailed(ErrorCode::ToolTimeout),
                "job_failed",
                "tool_timeout",
            ),
            (
                TaskGapCause::JobSkipped(SkipReason::DetonationBudget),
                "job_skipped",
                "detonation_budget",
            ),
            (
                TaskGapCause::ArtifactDropped(DropReason::MaxDepth),
                "artifact_dropped",
                "max_depth",
            ),
            (
                TaskGapCause::Canceled(CancelCause::ArtifactDeadline),
                "canceled",
                "artifact_deadline",
            ),
        ] {
            assert_eq!(
                serde_json::to_value(gap(cause)).unwrap(),
                json!({ "kind": kind, "code": code, "message": "m" })
            );
        }
        let full = TaskGap {
            count: Some(3),
            setting: Some("max_events".into()),
            plugin: Some("sysmon".into()),
            source: Some("etw".into()),
            section: Some("events".into()),
            artifact_id: Some(4),
            job_id: Some(5),
            ..gap(TaskGapCause::Gap(GapCode::EventLimit))
        };
        assert_eq!(
            serde_json::to_value(full).unwrap(),
            json!({
                "kind": "gap", "code": "event_limit", "message": "m", "count": 3,
                "setting": "max_events", "plugin": "sysmon", "source": "etw",
                "section": "events", "artifact_id": 4, "job_id": 5,
            })
        );
    }

    #[tokio::test]
    async fn a_tasks_gaps_come_from_its_jobs() {
        let Some(db) = TestDb::create().await else {
            return;
        };
        let task_id: i32 = sqlx::query_scalar(
            "insert into tasks (target, max_depth, max_artifacts, max_detonations, \
             max_total_bytes, created_on, deadline, visibility) \
             values ('t', 1, 1, 1, 1, now(), now(), 'instance') returning id",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        let artifact_id: i64 = sqlx::query_scalar(
            "insert into task_artifacts (task_id, sha256, size_bytes, \"analyze\", depth, \
             artifact_type, mime, state, priority) \
             values ($1, repeat('a', 64), 1, false, 0, 'unknown', 'text/plain', 'stored', 1) \
             returning id",
        )
        .bind(task_id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        let job = |analyzer: &'static str| NewJob {
            task_id,
            artifact_id,
            kind: "host",
            analyzer,
            stage: "static",
            priority: 1,
            state: "ready",
            max_attempts: 1,
            ignore_cache: false,
            cache_key: None,
            snapshot_id: None,
            guest_plugins: None,
            detonation: None,
        };
        let complete = insert_job(&db.pool, &job("yara")).await.unwrap().id;
        end_job(&db.pool, complete, JobEnd::Completed, None)
            .await
            .unwrap();
        assert_eq!(fetch_task_gaps(&db.pool, task_id).await.unwrap(), []);

        let failed = insert_job(&db.pool, &job("capa")).await.unwrap().id;
        let end = JobEnd::Failed(ErrorCode::ToolFailed);
        end_job(&db.pool, failed, end, Some("exit status 1"))
            .await
            .unwrap();
        let gaps = fetch_task_gaps(&db.pool, task_id).await.unwrap();
        assert_eq!(
            serde_json::to_value(gaps).unwrap(),
            json!([{
                "kind": "job_failed", "code": "tool_failed", "message": "exit status 1",
                "count": 1, "plugin": "capa", "artifact_id": artifact_id, "job_id": failed,
            }])
        );
        db.drop().await;
    }

    /// The enum values of a component of the served document.
    fn values(doc: &Value, name: &str) -> Vec<Value> {
        doc["components"]["schemas"][name]["enum"]
            .as_array()
            .unwrap_or_else(|| panic!("{name} is an enum"))
            .clone()
    }

    #[test]
    fn the_schema_types_every_code() {
        let doc = serde_json::to_value(crate::http::openapi()).unwrap();
        let names = |all: Vec<&'static str>| all.into_iter().map(Value::from).collect::<Vec<_>>();
        assert_eq!(
            values(&doc, "GapCode"),
            names(
                GapCode::ALL
                    .iter()
                    .chain([&GapCode::Unknown])
                    .map(|c| c.as_str())
                    .collect()
            )
        );
        assert_eq!(
            values(&doc, "ErrorCode"),
            names(ErrorCode::ALL.iter().map(|c| c.as_str()).collect())
        );
        let schemas = &doc["components"]["schemas"];
        let kinds: Vec<&Value> = schemas["TaskGapCause"]["oneOf"]
            .as_array()
            .expect("one schema per kind")
            .iter()
            .map(|kind| &kind["properties"]["kind"]["enum"][0])
            .collect();
        assert_eq!(
            kinds,
            [
                "gap",
                "job_failed",
                "job_skipped",
                "artifact_dropped",
                "canceled"
            ]
        );
        let text = doc.to_string();
        for (name, _) in schemas.as_object().unwrap() {
            assert!(!name.ends_with("Schema"), "{name} leaks a helper's name");
        }
        for name in ["GapCode", "JobGap", "TaskGap", "TaskGapCause", "JobOutcome"] {
            assert!(schemas.get(name).is_some(), "{name} is not described");
            assert!(
                text.contains(&format!("#/components/schemas/{name}\"")),
                "{name} is not used"
            );
        }
    }
}
