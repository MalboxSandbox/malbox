//! Validation of artifact rescans, before anything is changed.

use malbox_database::PgPool;
use malbox_database::repositories::artifacts::{self, TaskArtifact};
use malbox_database::repositories::jobs::{self, Job};

use crate::ControlError;
use crate::actor::is_final;

/// The work an accepted rescan does.
#[derive(Debug)]
pub(crate) enum RescanPlan {
    /// The artifact was only stored: analyse it now.
    Analyze,
    /// Reset these finished jobs and run them again. Empty when the request
    /// names task connectors only, which rerun once the task is quiet.
    Rerun(Vec<Job>),
}

/// Check a rescan of `artifact` with the given `plugins` (every plugin when
/// empty) against the artifact's `jobs`.
///
/// # Errors
///
/// [`ControlError::Conflict`] when the artifact has no stored content, or when
/// it is analysed and neither a finished job nor a task connector matches.
pub(crate) fn plan_rescan<'a>(
    artifact: &TaskArtifact,
    jobs: impl IntoIterator<Item = &'a Job>,
    plugins: &[String],
) -> Result<RescanPlan, ControlError> {
    if artifact.storage_path.is_none() {
        return Err(ControlError::Conflict(
            "artifact has no stored content".into(),
        ));
    }
    if !artifact.analyze {
        return Ok(RescanPlan::Analyze);
    }

    let mut targets = Vec::new();
    let mut names_final = false;
    for job in jobs {
        if is_final(job) {
            names_final |= plugins.contains(&job.analyzer);
        } else if job.is_terminal() && (plugins.is_empty() || plugins.contains(&job.analyzer)) {
            targets.push(job.clone());
        }
    }
    if targets.is_empty() && !names_final {
        return Err(ControlError::Conflict(
            "no finished jobs match the rescan request".into(),
        ));
    }
    Ok(RescanPlan::Rerun(targets))
}

/// Check a rescan against the stored state of a task that has no actor, so a
/// rejected rescan of a finished task does not reopen it.
///
/// # Errors
///
/// [`ControlError::ArtifactNotFound`] when the task has no such artifact,
/// the errors of [`plan_rescan`], and [`ControlError::Internal`] when a query
/// fails.
pub(crate) async fn check_rescan(
    db: &PgPool,
    task_id: i32,
    artifact_id: i64,
    plugins: &[String],
) -> Result<(), ControlError> {
    let artifact = artifacts::fetch_artifact(db, artifact_id)
        .await
        .map_err(|e| ControlError::Internal(e.into()))?
        .filter(|a| a.task_id == task_id)
        .ok_or(ControlError::ArtifactNotFound)?;
    let jobs = if artifact.analyze {
        jobs::fetch_task_jobs(db, task_id)
            .await
            .map_err(|e| ControlError::Internal(e.into()))?
    } else {
        Vec::new()
    };
    let of_artifact = jobs.iter().filter(|j| j.artifact_id == artifact_id);
    plan_rescan(&artifact, of_artifact, plugins).map(drop)
}

#[cfg(test)]
mod tests {
    use malbox_plugin_core::manifest::Stage;
    use sqlx::types::Json;
    use time::OffsetDateTime;

    use super::*;

    fn artifact(storage_path: Option<&str>) -> TaskArtifact {
        TaskArtifact {
            id: 1,
            task_id: 1,
            sha256: format!("{:064}", 1),
            size_bytes: 10,
            storage_path: storage_path.map(str::to_string),
            analyze: true,
            sample_id: None,
            depth: 0,
            artifact_type: "application/octet-stream".into(),
            mime: "application/octet-stream".into(),
            state: "completed".into(),
            drop_reason: None,
            priority: 0,
            deadline: None,
            canceled_by: None,
            promoted_task_id: None,
            dynamic_recursion_bypass: false,
            analyze_requested: false,
            artifact_rule: None,
            created_on: OffsetDateTime::UNIX_EPOCH,
            identification: None,
        }
    }

    fn job(id: i64, analyzer: &str, stage: Stage, job_state: &str) -> Job {
        Job {
            id,
            task_id: 1,
            artifact_id: 1,
            kind: "host".into(),
            analyzer: analyzer.into(),
            stage: stage.as_str().into(),
            priority: 0,
            state: job_state.into(),
            attempts: 1,
            max_attempts: 3,
            reruns: 0,
            ignore_cache: false,
            error_code: None,
            skip_reason: None,
            canceled_by: None,
            error_message: None,
            gaps: Json(Vec::new()),
            detonation_end: None,
            cache_key: None,
            cached_from_job_id: None,
            drop_requested: false,
            machine_id: None,
            snapshot_id: None,
            guest_plugins: None,
            detonation: None,
            not_before: None,
            started_on: None,
            completed_on: None,
            created_on: OffsetDateTime::UNIX_EPOCH,
            continuation: None,
            guest_profile: None,
        }
    }

    fn names(plugins: &[&str]) -> Vec<String> {
        plugins.iter().map(|p| (*p).to_string()).collect()
    }

    fn rerun_ids(plan: RescanPlan) -> Vec<i64> {
        match plan {
            RescanPlan::Rerun(jobs) => jobs.iter().map(|j| j.id).collect(),
            RescanPlan::Analyze => panic!("expected a rerun, got {plan:?}"),
        }
    }

    #[test]
    fn unstored_artifact_conflicts() {
        let art = artifact(None);
        let jobs = [job(1, "pe", Stage::Static, "completed")];
        assert!(matches!(
            plan_rescan(&art, &jobs, &[]),
            Err(ControlError::Conflict(_))
        ));
    }

    #[test]
    fn stored_only_artifact_is_analysed() {
        let art = TaskArtifact {
            analyze: false,
            ..artifact(Some("blob"))
        };
        assert!(matches!(
            plan_rescan(&art, &[], &names(&["pe"])),
            Ok(RescanPlan::Analyze)
        ));
    }

    #[test]
    fn reruns_only_finished_jobs_of_the_named_plugins() {
        let art = artifact(Some("blob"));
        let jobs = [
            job(1, "pe", Stage::Static, "completed"),
            job(2, "strings", Stage::Static, "failed"),
            job(3, "pe2", Stage::Static, "running"),
            job(4, "connector", Stage::Final, "completed"),
        ];
        let all = plan_rescan(&art, &jobs, &[]).expect("finished jobs match");
        assert_eq!(rerun_ids(all), [1, 2], "final and unfinished jobs excluded");
        let named = plan_rescan(&art, &jobs, &names(&["strings"])).expect("strings finished");
        assert_eq!(rerun_ids(named), [2]);
    }

    #[test]
    fn naming_a_task_connector_alone_is_accepted() {
        let art = artifact(Some("blob"));
        let jobs = [job(4, "connector", Stage::Final, "completed")];
        let plan = plan_rescan(&art, &jobs, &names(&["connector"])).expect("connector named");
        assert_eq!(rerun_ids(plan), Vec::<i64>::new());
    }

    #[test]
    fn no_matching_finished_job_conflicts() {
        let art = artifact(Some("blob"));
        let jobs = [
            job(1, "pe", Stage::Static, "running"),
            job(2, "strings", Stage::Static, "completed"),
        ];
        for plugins in [names(&["pe"]), names(&["unknown"])] {
            assert!(
                matches!(
                    plan_rescan(&art, &jobs, &plugins),
                    Err(ControlError::Conflict(_))
                ),
                "plugins {plugins:?}"
            );
        }
        assert!(matches!(
            plan_rescan(&art, &[], &[]),
            Err(ControlError::Conflict(_))
        ));
    }
}
