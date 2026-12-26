//! Job executors: claim ready jobs, run them through a runner, ingest the
//! outputs and report the outcome to the task's actor.

pub(crate) mod detonation;
pub(crate) mod enrichment;
pub(crate) mod host;

use std::sync::Arc;

use malbox_database::repositories::artifacts::{self, TaskArtifact};
use malbox_database::repositories::jobs::{self, Job};
use malbox_database::repositories::result_cache;
use malbox_database::repositories::tasks::{self, Task};
use malbox_plugin_manager::manager::handle::OutputFormat;
use tokio::sync::Notify;
use tracing::{debug, error, warn};

use crate::Shared;
use crate::actor::{ErrorClass, JobFinished, JobOutcome};
use crate::cache::{host_job_key, is_cacheable};
use crate::config::{secs_from_now, to_i64};
use crate::coordinator::Command;
use crate::error::{Result, SchedulerError};
use crate::ingest::{
    IngestContext, IngestSummary, LogBudget, LogInput, ingest_log, ingest_outputs, is_report,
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

fn class_of(e: &JobRunError) -> ErrorClass {
    match e {
        JobRunError::Timeout(_) => ErrorClass::Timeout,
        JobRunError::Recoverable(_) | JobRunError::Canceled | JobRunError::RetryAfter { .. } => {
            ErrorClass::Recoverable
        }
        JobRunError::Nonrecoverable(_) => ErrorClass::Nonrecoverable,
        JobRunError::MachineLost(_) => ErrorClass::MachineLost,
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

/// Persist a job's new state, then publish it to live subscribers.
async fn set_state(
    shared: &Shared,
    job: &Job,
    state: &str,
    class: Option<ErrorClass>,
    message: Option<&str>,
) -> Result<()> {
    let class = class.map(ErrorClass::as_str);
    jobs::set_job_state(&shared.core.db, job.id, state, class, message).await?;
    shared.live.publish(LiveEvent::job_state(job, state, class));
    Ok(())
}

/// Mark a job failed for good and report it.
pub(crate) async fn fail_job(shared: &Shared, job: &Job, class: ErrorClass, message: String) {
    if let Err(e) = set_state(shared, job, "failed", Some(class), Some(&message)).await {
        error!(job_id = job.id, error = %e, "failed to mark job failed");
    }
    send_finished(
        shared,
        job.task_id,
        JobFinished {
            job_id: job.id,
            outcome: JobOutcome::Failed { class, message },
        },
    );
}

/// Close a job that has nothing to run on, without calling its plugin.
pub(crate) async fn skip_job(shared: &Shared, job: &Job, message: &str) {
    if let Err(e) = set_state(shared, job, "skipped", None, Some(message)).await {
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
/// `guest_logs` are the guests' log streams of a detonation, stored whatever
/// the result.
pub(crate) async fn finish_job(
    shared: &Shared,
    task: Task,
    job: Job,
    artifact: TaskArtifact,
    cache_spec: Option<&AnalyzerSpec>,
    result: Result<Vec<PluginOutputs>, JobRunError>,
    guest_logs: Vec<GuestLogCapture>,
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
    let outcome = match finish_inner(shared, &ctx, cache_spec, result, guest_logs).await {
        Ok(Some(outcome)) => outcome,
        Ok(None) => {
            let _ = shared.commands.send(Command::JobRetrying(task_id, job_id));
            return;
        }
        Err(e) => {
            error!(job_id, error = %e, "failed to record job result");
            let message = format!("failed to record result: {e}");
            let class = ErrorClass::Recoverable;
            if let Err(e) = set_state(shared, &ctx.job, "failed", Some(class), Some(&message)).await
            {
                error!(job_id, error = %e, "failed to mark job failed");
            }
            JobOutcome::Failed { class, message }
        }
    };
    send_finished(shared, task_id, JobFinished { job_id, outcome });
}

/// `Ok(None)` means a retry was scheduled.
async fn finish_inner(
    shared: &Shared,
    ctx: &IngestContext,
    cache_spec: Option<&AnalyzerSpec>,
    result: Result<Vec<PluginOutputs>, JobRunError>,
    guest_logs: Vec<GuestLogCapture>,
) -> Result<Option<JobOutcome>> {
    let core = &shared.core;
    let job = &ctx.job;

    // A failed run stores its guests' logs before returning; a successful
    // one after the plugins' own logs, which they must not crowd out.
    let mut logs = LogBudget::new(core.settings.max_job_log_bytes);
    let per_plugin = match result {
        Ok(per_plugin) => per_plugin,
        Err(JobRunError::Canceled) => {
            ingest_guest_logs(core, ctx, guest_logs, &mut logs).await;
            set_state(shared, job, "canceled", None, None).await?;
            return Ok(Some(JobOutcome::Canceled));
        }
        Err(e) => {
            ingest_guest_logs(core, ctx, guest_logs, &mut logs).await;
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
        if per_plugin
            .iter()
            .all(|p| matches!(p.result, Err(JobRunError::Canceled)))
        {
            set_state(shared, job, "canceled", None, None).await?;
            return Ok(Some(JobOutcome::Canceled));
        }
        let worst = per_plugin
            .into_iter()
            .filter_map(|p| p.result.err())
            .filter(|e| !matches!(e, JobRunError::Canceled))
            .max_by_key(class_of)
            .unwrap_or(JobRunError::Recoverable(
                "no plugin produced a result".into(),
            ));
        return handle_error(shared, job, worst).await;
    }

    let mut messages: Vec<String> = Vec::new();
    for p in per_plugin {
        match p.result {
            Ok(outputs) => {
                let s = ingest_outputs(core, ctx, &p.plugin, outputs, &mut logs).await?;
                summary.merge(s);
            }
            Err(e) => messages.push(format!("guest plugin {} failed: {e}", p.plugin)),
        }
    }
    ingest_guest_logs(core, ctx, guest_logs, &mut logs).await;
    if let Some(m) = summary.discard_message() {
        messages.insert(0, m);
    }
    if let Some(m) = logs.drop_message() {
        messages.push(m);
    }

    let failure = if let Some(e) = &summary.invalid_report {
        Some(format!("invalid report: {e}"))
    } else {
        launch_error.map(|e| format!("launch failed: {e}"))
    };
    if let Some(f) = failure {
        messages.insert(0, f);
        let message = messages.join("; ");
        let class = Some(ErrorClass::Nonrecoverable);
        set_state(shared, job, "failed", class, Some(&message)).await?;
    } else {
        let message = (!messages.is_empty()).then(|| messages.join("; "));
        set_state(shared, job, "completed", None, message.as_deref()).await?;
        if let (Some(spec), Some(key)) = (cache_spec, &job.cache_key) {
            store_cache_entry(core, ctx, spec, key, &summary).await;
        }
    }
    Ok(Some(JobOutcome::Completed(summary)))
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
    {
        let empty = !summary.had_report && summary.new_artifacts.is_empty();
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
        fail_job(shared, job, ErrorClass::Recoverable, message).await;
        return;
    }
    shared
        .live
        .publish(LiveEvent::job_state(job, "ready", None));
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
    if let JobRunError::RetryAfter { after, message } = &e {
        // Waiting is not failing: no attempt is consumed. The artifact and
        // task deadlines bound the total wait.
        let wait = retry_wait(*after, shared.core.settings.retry_backoff_secs);
        let not_before = secs_from_now(wait.as_secs());
        jobs::schedule_wait(&shared.core.db, job.id, message, not_before).await?;
        let class = ErrorClass::Recoverable.as_str();
        shared
            .live
            .publish(LiveEvent::job_state(job, "ready", Some(class)));
        warn!(job_id = job.id, wait_secs = wait.as_secs(), error = %message, "plugin asked to retry later");
        return Ok(None);
    }
    let class = class_of(&e);
    let message = e.to_string();
    if class != ErrorClass::Nonrecoverable && job.attempts < job.max_attempts {
        let backoff = shared
            .core
            .settings
            .retry_backoff_secs
            .saturating_mul(u64::from(job.attempts.max(0).unsigned_abs()));
        let not_before = secs_from_now(backoff);
        jobs::schedule_retry(
            &shared.core.db,
            job.id,
            class.as_str(),
            &message,
            not_before,
        )
        .await?;
        shared
            .live
            .publish(LiveEvent::job_state(job, "ready", Some(class.as_str())));
        warn!(job_id = job.id, attempts = job.attempts, error = %message, "job failed, retrying");
        return Ok(None);
    }
    set_state(shared, job, "failed", Some(class), Some(&message)).await?;
    Ok(Some(JobOutcome::Failed { class, message }))
}
