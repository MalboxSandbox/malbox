//! Job executors: claim ready jobs, run them through a runner, ingest the
//! outputs and report the outcome to the task's actor.

pub(crate) mod detonation;
pub(crate) mod enrichment;
pub(crate) mod host;

use std::sync::Arc;

use malbox_database::PgConnection;
use malbox_database::outcome::{ErrorCode, JobGap, SkipReason, StopReason};
use malbox_database::repositories::artifacts::{self, TaskArtifact};
use malbox_database::repositories::jobs::{self, Job, JobEnd};
use malbox_database::repositories::tasks::{self, Task};
use malbox_database::repositories::{plugin_reports, result_cache};
use malbox_plugin_core::report::{Gap, GapCode};
use malbox_plugin_manager::manager::handle::OutputFormat;
use tokio::sync::Notify;
use tracing::{debug, error, warn};

use crate::Shared;
use crate::actor::{JobFinished, JobOutcome, skip_message};
use crate::cache::{host_job_key, is_cacheable};
use crate::config::{secs_from_now, to_i64};
use crate::coordinator::Command;
use crate::error::{Result, SchedulerError};
use crate::ingest::{
    IngestContext, IngestSummary, LogBudget, LogInput, discard_reports, ingest_log, ingest_outputs,
    is_report, stored_gap,
};
use crate::live::LiveEvent;
use crate::plan::JobKindPlan;
use crate::routing::AnalyzerSpec;
use crate::runner::{DETONATION_REPORT_PLUGIN, GuestLogCapture, JobRunError, PluginOutputs};
use crate::submission::task_params;

/// Longest wait a plugin can impose on a job with one `malbox.defer` or
/// retry-after request (a day); longer waits are clamped to it.
const MAX_WAIT_SECS: u64 = 86_400;

/// Wake-ups for the executor loops.
#[derive(Default)]
pub(crate) struct Executors {
    host: Arc<Notify>,
    detonation: Arc<Notify>,
    enrichment: Arc<Notify>,
}

impl Executors {
    pub(crate) fn notify(&self, kind: JobKindPlan) {
        match kind {
            JobKindPlan::Host => self.host.notify_one(),
            JobKindPlan::Detonation => self.detonation.notify_one(),
        }
    }

    pub(crate) fn host_notify(&self) -> &Arc<Notify> {
        &self.host
    }

    pub(crate) fn detonation_notify(&self) -> &Arc<Notify> {
        &self.detonation
    }

    /// Wakes the indicator lookup worker when a lookup is queued.
    pub(crate) fn enrichment_notify(&self) -> &Arc<Notify> {
        &self.enrichment
    }
}

/// Which failure stands for a detonation whose plugins all failed: a higher
/// rank wins. One that a retry may cure comes before one it cannot, and the
/// more it says about the whole run the better.
fn failure_rank(e: &JobRunError) -> u8 {
    match e {
        JobRunError::Failed {
            code: ErrorCode::MachineLost,
            ..
        } => 3,
        JobRunError::Failed {
            code: ErrorCode::Timeout,
            ..
        } => 2,
        JobRunError::Failed { code, .. } => u8::from(code.is_retryable()),
        JobRunError::Canceled | JobRunError::RetryAfter { .. } => 1,
    }
}

/// The failure to report for `job`, all of whose plugins failed.
fn worst_failure(job: &Job, per_plugin: Vec<PluginOutputs>) -> JobRunError {
    let worst = per_plugin
        .into_iter()
        .filter_map(|p| p.result.err().map(|e| (p.plugin, e)))
        .filter(|(_, e)| !matches!(e, JobRunError::Canceled))
        .max_by_key(|(_, e)| failure_rank(e));
    match worst {
        // A detonation does not say which of its plugins failed.
        Some((plugin, JobRunError::Failed { code, message })) if job.kind == "detonation" => {
            JobRunError::failed(code, format!("{plugin}: {message}"))
        }
        Some((_, e)) => e,
        None => JobRunError::failed(ErrorCode::Internal, "no plugin produced a result"),
    }
}

/// What a runner returned for a job.
pub(crate) struct FinishedRun {
    pub(crate) result: Result<Vec<PluginOutputs>, JobRunError>,
    /// The guests' log streams of a detonation, stored whatever the result.
    pub(crate) guest_logs: Vec<GuestLogCapture>,
    /// What the run is missing, as the runner knows it.
    pub(crate) gaps: Vec<JobGap>,
}

impl FinishedRun {
    /// A run without guests.
    pub(crate) fn host(result: Result<Vec<PluginOutputs>, JobRunError>) -> Self {
        Self {
            result,
            guest_logs: Vec::new(),
            gaps: Vec::new(),
        }
    }
}

/// Load the job's task and input artifact.
pub(crate) async fn load_job_inputs(shared: &Shared, job: &Job) -> Result<(Task, TaskArtifact)> {
    let db = &shared.core.db;
    let task = tasks::fetch_task(db, job.task_id)
        .await?
        .ok_or_else(|| SchedulerError::Internal(format!("task {} not found", job.task_id)))?;
    let artifact = artifacts::fetch_artifact(db, job.artifact_id)
        .await?
        .ok_or_else(|| {
            SchedulerError::Internal(format!("artifact {} not found", job.artifact_id))
        })?;
    Ok((task, artifact))
}

pub(crate) fn send_finished(shared: &Shared, task_id: i32, finished: JobFinished) {
    // The coordinator only stops on shutdown, when outcomes are no longer
    // needed (unfinished jobs are recovered on the next start).
    let _ = shared
        .commands
        .send(Command::JobFinished(task_id, finished));
}

/// Record how the observation of detonation `job` ended, in the transaction
/// that ends or requeues it: subscribers learn both from one event.
async fn record_detonation_end(tx: &mut PgConnection, job: &Job) -> Result<()> {
    if let Some(end) = &job.detonation_end {
        jobs::set_detonation_end(tx, job.id, end).await?;
    }
    Ok(())
}

/// Close a job, then publish it to live subscribers.
async fn end_job(shared: &Shared, job: &Job, end: JobEnd, message: Option<&str>) -> Result<()> {
    let mut tx = shared.core.db.begin().await?;
    jobs::end_job(&mut *tx, job.id, end, message).await?;
    record_detonation_end(&mut tx, job).await?;
    tx.commit().await?;
    shared
        .live
        .publish(LiveEvent::job_ended(job, end, message, Vec::new()));
    Ok(())
}

/// Close a job that ran to its end, recording what it is missing. Reports
/// that only an earlier run of the job wrote, e.g. one a restart cut short,
/// are not results of this one and are deleted.
async fn complete_job(shared: &Shared, job: &Job, summary: &IngestSummary) -> Result<()> {
    let end = JobEnd::Completed;
    let gaps = summary.gaps.clone();
    let mut tx = shared.core.db.begin().await?;
    let outdated =
        plugin_reports::delete_outdated_reports(&mut *tx, job.id, &summary.reported).await?;
    jobs::set_job_gaps(&mut *tx, job.id, &gaps).await?;
    jobs::end_job(&mut *tx, job.id, end, None).await?;
    record_detonation_end(&mut tx, job).await?;
    tx.commit().await?;
    discard_reports(&shared.core, outdated).await;
    shared
        .live
        .publish(LiveEvent::job_ended(job, end, None, gaps));
    Ok(())
}

/// Mark a job failed for good and report it.
pub(crate) async fn fail_job(shared: &Shared, job: &Job, code: ErrorCode, message: String) {
    if let Err(e) = end_job(shared, job, JobEnd::Failed(code), Some(&message)).await {
        error!(job_id = job.id, error = %e, "failed to mark job failed");
    }
    send_finished(
        shared,
        job.task_id,
        JobFinished {
            job_id: job.id,
            outcome: JobOutcome::Failed { code, message },
        },
    );
}

/// Close a job without calling its plugin; `detail` replaces the reason's
/// usual message.
pub(crate) async fn skip_job(shared: &Shared, job: &Job, reason: SkipReason, detail: Option<&str>) {
    let message = detail.unwrap_or_else(|| skip_message(reason));
    if let Err(e) = end_job(shared, job, JobEnd::Skipped(reason), Some(message)).await {
        error!(job_id = job.id, error = %e, "failed to mark job skipped");
    }
    send_finished(
        shared,
        job.task_id,
        JobFinished {
            job_id: job.id,
            outcome: JobOutcome::Skipped,
        },
    );
}

/// Record a run's result: ingest outputs, set the job state, store the
/// cache entry, schedule a retry or report the outcome.
///
/// `cache_spec` is the analyzer of a host job whose result may be cached;
/// `None` for detonations and for runs whose outputs depend on the task.
pub(crate) async fn finish_job(
    shared: &Shared,
    task: Task,
    job: Job,
    artifact: TaskArtifact,
    cache_spec: Option<&AnalyzerSpec>,
    run: FinishedRun,
) {
    let job_id = job.id;
    let task_id = job.task_id;
    let params = task_params(&task);
    let ctx = IngestContext {
        policy: params.artifact_policy(),
        params,
        task,
        job,
        artifact,
    };
    let outcome = match finish_inner(shared, &ctx, cache_spec, run).await {
        Ok(Some(outcome)) => outcome,
        Ok(None) => {
            let _ = shared.commands.send(Command::JobRetrying(task_id, job_id));
            return;
        }
        Err(e) => {
            error!(job_id, error = %e, "failed to record job result");
            let message = format!("failed to record result: {e}");
            let code = ErrorCode::Internal;
            if let Err(e) = end_job(shared, &ctx.job, JobEnd::Failed(code), Some(&message)).await {
                error!(job_id, error = %e, "failed to mark job failed");
            }
            JobOutcome::Failed { code, message }
        }
    };
    send_finished(shared, task_id, JobFinished { job_id, outcome });
}

/// `Ok(None)` means a retry was scheduled.
async fn finish_inner(
    shared: &Shared,
    ctx: &IngestContext,
    cache_spec: Option<&AnalyzerSpec>,
    run: FinishedRun,
) -> Result<Option<JobOutcome>> {
    let core = &shared.core;
    let job = &ctx.job;
    let FinishedRun {
        result,
        guest_logs,
        gaps: run_gaps,
    } = run;

    // The plugins of a canceled detonation can still stop cleanly. A cancel
    // that came once the observation had ended cut nothing short.
    let canceled = job
        .detonation_end
        .as_ref()
        .is_some_and(|end| end.reason == StopReason::Canceled);

    // A failed run stores its guests' logs before returning; a successful
    // one after the plugins' own logs, which they must not crowd out.
    let mut logs = LogBudget::new(core.settings.max_job_log_bytes);
    let per_plugin = match result {
        Ok(per_plugin) => per_plugin,
        Err(e) => {
            ingest_guest_logs(core, ctx, guest_logs, &mut logs).await;
            let e = if canceled { JobRunError::Canceled } else { e };
            return handle_error(shared, job, e).await;
        }
    };

    let (launch_entries, per_plugin): (Vec<_>, Vec<_>) = per_plugin
        .into_iter()
        .partition(|p| p.plugin == DETONATION_REPORT_PLUGIN);
    let any_ok = per_plugin.is_empty() || per_plugin.iter().any(|p| p.result.is_ok());
    let launch_error = launch_entries
        .iter()
        .find_map(|p| p.result.as_ref().err().map(ToString::to_string));
    let mut summary = IngestSummary::default();
    for mut outputs in launch_entries.into_iter().filter_map(|p| p.result.ok()) {
        // Keep the lifecycle report even on failure. A retry reuses this job ID
        // but drops the admission summary, so it must not inherit capture edges.
        if !any_ok || launch_error.is_some() {
            outputs.retain(is_report);
        }
        summary
            .merge(ingest_outputs(core, ctx, DETONATION_REPORT_PLUGIN, outputs, &mut logs).await?);
    }
    if !any_ok {
        ingest_guest_logs(core, ctx, guest_logs, &mut logs).await;
        if canceled
            || per_plugin
                .iter()
                .all(|p| matches!(p.result, Err(JobRunError::Canceled)))
        {
            return cancel(shared, job).await;
        }
        return handle_error(shared, job, worst_failure(job, per_plugin)).await;
    }

    for p in per_plugin {
        match p.result {
            Ok(outputs) => {
                let s = ingest_outputs(core, ctx, &p.plugin, outputs, &mut logs).await?;
                summary.merge(s);
            }
            Err(e) => {
                let gap = Gap::new(GapCode::PluginFailed, e.to_string());
                summary.gaps.push(stored_gap(p.plugin, &gap));
            }
        }
    }
    ingest_guest_logs(core, ctx, guest_logs, &mut logs).await;
    if canceled {
        cancel(shared, job).await?;
        return Ok(Some(JobOutcome::Completed(summary)));
    }
    summary.gaps.extend(
        run_gaps
            .into_iter()
            .map(|g| stored_gap(g.plugin, &g.gap))
            .chain(logs.into_gaps()),
    );

    let failure = if let Some(e) = &summary.invalid_report {
        Some((ErrorCode::InvalidReport, format!("invalid report: {e}")))
    } else {
        launch_error.map(|e| (ErrorCode::LaunchFailed, format!("launch failed: {e}")))
    };
    if let Some((code, mut message)) = failure {
        // Only a completed job lists gaps: name the plugins that failed too.
        for g in &summary.gaps {
            if g.gap.code == GapCode::PluginFailed {
                message.push_str("; ");
                message.push_str(&g.plugin);
                message.push_str(" failed: ");
                message.push_str(&g.gap.message);
            }
        }
        end_job(shared, job, JobEnd::Failed(code), Some(&message)).await?;
    } else {
        complete_job(shared, job, &summary).await?;
        if let (Some(spec), Some(key)) = (cache_spec, &job.cache_key) {
            store_cache_entry(core, ctx, spec, key, &summary).await;
        }
    }
    Ok(Some(JobOutcome::Completed(summary)))
}

/// Mark a run that stopped on its cancel token canceled, with the cause the
/// cancel was requested for.
async fn cancel(shared: &Shared, job: &Job) -> Result<Option<JobOutcome>> {
    let request = shared.running.cancel_request(job.id);
    let end = JobEnd::Canceled(request.map(|r| r.cause));
    end_job(shared, job, end, request.map(|r| r.message)).await?;
    Ok(Some(JobOutcome::Canceled))
}

/// Store a detonation's guest log captures as `guest-boot<n>.log` job logs.
async fn ingest_guest_logs(
    core: &crate::OrchestratorCore,
    ctx: &IngestContext,
    guest_logs: Vec<GuestLogCapture>,
    logs: &mut LogBudget,
) {
    for g in guest_logs {
        let name = format!("guest-boot{}.log", g.boot);
        let log = LogInput {
            plugin: &g.plugin,
            name: &name,
            data: g.text,
            format: OutputFormat::Bytes,
            truncated: g.truncated,
        };
        ingest_log(core, ctx, log, logs).await;
    }
}

/// Store a completed host job's result in the cache when the run qualifies for caching.
async fn store_cache_entry(
    core: &crate::OrchestratorCore,
    ctx: &IngestContext,
    spec: &AnalyzerSpec,
    key: &str,
    summary: &IngestSummary,
) {
    let job = &ctx.job;
    let params = &ctx.params;
    // `key` was computed when the job was planned. A plugin reload since
    // (a new version, or new operator parameter values) means the run does
    // not match it, and storing it there would replay the wrong result.
    if host_job_key(&ctx.artifact.sha256, spec, params) != key {
        debug!(
            job_id = job.id,
            "plugin changed since planning; result not cached"
        );
        return;
    }
    if is_cacheable(spec, params)
        && job.reruns == 0
        && !job.ignore_cache
        && summary.changed_shared_keys.is_empty()
        && !summary.drop_requested
        && !summary.task_dependent
        && summary.gaps.is_empty()
    {
        let empty = summary.reported.is_empty() && summary.new_artifacts.is_empty();
        let ttl = if empty {
            core.settings.empty_result_cache_ttl_secs
        } else {
            core.settings.cache_ttl_secs
        };
        if let Err(e) = result_cache::store(&core.db, key, job.id, empty, to_i64(ttl)).await {
            warn!(job_id = job.id, error = %e, "failed to store cache entry");
        }
    }
}

/// Put a job its plugin deferred back in the queue with the plugin's
/// `state`, to run again after `after_secs` (clamped to
/// 1..=[`MAX_WAIT_SECS`]), and report it as retrying.
pub(crate) async fn defer(shared: &Shared, job: &Job, state: &str, after_secs: u64) {
    let not_before = secs_from_now(after_secs.clamp(1, MAX_WAIT_SECS));
    if let Err(e) = jobs::defer_job(&shared.core.db, job.id, state, not_before).await {
        error!(job_id = job.id, error = %e, "failed to record job deferral");
        let message = format!("failed to record deferral: {e}");
        fail_job(shared, job, ErrorCode::Internal, message).await;
        return;
    }
    shared.live.publish(LiveEvent::job_requeued(job, None));
    let _ = shared
        .commands
        .send(Command::JobRetrying(job.task_id, job.id));
}

/// How long to wait when a plugin asks to be retried after `after`: at
/// least the configured backoff (a plugin asking for 0 gets it), within
/// 1..=[`MAX_WAIT_SECS`].
pub(crate) fn retry_wait(
    after: std::time::Duration,
    retry_backoff_secs: u64,
) -> std::time::Duration {
    after
        .max(std::time::Duration::from_secs(retry_backoff_secs))
        .clamp(
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(MAX_WAIT_SECS),
        )
}

async fn handle_error(shared: &Shared, job: &Job, e: JobRunError) -> Result<Option<JobOutcome>> {
    // A retry would not know of the cancel meant for this attempt.
    let canceled = shared.running.cancel_request(job.id).is_some();
    let (code, message) = match e {
        JobRunError::Canceled => return cancel(shared, job).await,
        JobRunError::RetryAfter { .. } if canceled => return cancel(shared, job).await,
        JobRunError::RetryAfter { after, message } => {
            // Waiting is not failing: no attempt is consumed. The artifact and
            // task deadlines bound the total wait.
            let wait = retry_wait(after, shared.core.settings.retry_backoff_secs);
            let not_before = secs_from_now(wait.as_secs());
            let mut tx = shared.core.db.begin().await?;
            jobs::schedule_wait(&mut *tx, job.id, &message, not_before).await?;
            record_detonation_end(&mut tx, job).await?;
            tx.commit().await?;
            shared.live.publish(LiveEvent::job_requeued(
                job,
                Some((ErrorCode::Unavailable, &message)),
            ));
            warn!(job_id = job.id, wait_secs = wait.as_secs(), error = %message, "plugin asked to retry later");
            return Ok(None);
        }
        JobRunError::Failed { code, message } => (code, message),
    };
    if code.is_retryable() && job.attempts < job.max_attempts {
        if canceled {
            return cancel(shared, job).await;
        }
        let backoff = shared
            .core
            .settings
            .retry_backoff_secs
            .saturating_mul(u64::from(job.attempts.max(0).unsigned_abs()));
        let not_before = secs_from_now(backoff);
        let mut tx = shared.core.db.begin().await?;
        jobs::schedule_retry(&mut *tx, job.id, code, &message, not_before).await?;
        record_detonation_end(&mut tx, job).await?;
        tx.commit().await?;
        shared
            .live
            .publish(LiveEvent::job_requeued(job, Some((code, &message))));
        warn!(job_id = job.id, attempts = job.attempts, %code, error = %message, "job failed, retrying");
        return Ok(None);
    }
    end_job(shared, job, JobEnd::Failed(code), Some(&message)).await?;
    Ok(Some(JobOutcome::Failed { code, message }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_a_retry_may_cure_stands_for_the_run() {
        let fail = |code| JobRunError::failed(code, "x");
        let mut failures = [
            fail(ErrorCode::MachineLost),
            fail(ErrorCode::InvalidInput),
            fail(ErrorCode::Timeout),
            fail(ErrorCode::Unavailable),
        ];
        failures.sort_by_key(failure_rank);
        let codes: Vec<ErrorCode> = failures
            .iter()
            .filter_map(|e| match e {
                JobRunError::Failed { code, .. } => Some(*code),
                _ => None,
            })
            .collect();
        assert_eq!(
            codes,
            [
                ErrorCode::InvalidInput,
                ErrorCode::Unavailable,
                ErrorCode::Timeout,
                ErrorCode::MachineLost
            ]
        );
    }
}
