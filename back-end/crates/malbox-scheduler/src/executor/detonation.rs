//! Detonation executor: matches ready detonation jobs to machines and runs
//! one session per acquired machine.

use std::sync::Arc;
use std::time::Duration;

use malbox_database::outcome::ErrorCode;
use malbox_database::repositories::artifacts::TaskArtifact;
use malbox_database::repositories::jobs::{self, Job};
use malbox_database::repositories::snapshots;
use malbox_database::repositories::tasks::Task;
use sqlx::types::Json;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tracing::{info, warn};

use super::{FinishedRun, fail_job, finish_job, load_job_inputs};
use crate::Shared;
use crate::companions::{self, CompanionLimits};
use crate::coordinator::Command;
use crate::jobctx::{TaskGraph, build_job_config_with};
use crate::live::{LiveEvent, ProgressReporter};
use crate::package;
use crate::plan::{DetonationRequest, UNMATCHED_PROFILE};
use crate::runner::{
    AcquireResult, Companion, DetonationJobRequest, DetonationRunner, JobRunError, Lease,
    selected_snapshot_plugins,
};
use crate::submission::task_params;

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const SCAN_LIMIT: i64 = 20;
pub(crate) async fn run(
    shared: Arc<Shared>,
    runner: Arc<dyn DetonationRunner>,
    machine_available: Option<Arc<Notify>>,
) {
    let mut inflight = JoinSet::new();
    let mut interval = tokio::time::interval(POLL_INTERVAL);
    let notify = Arc::clone(shared.executors.detonation_notify());

    loop {
        let machine_freed = async {
            match &machine_available {
                Some(n) => n.notified().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = shared.token.cancelled() => break,
            () = notify.notified() => {}
            () = machine_freed => {}
            _ = interval.tick() => {}
            Some(_) = inflight.join_next() => {}
        }
        while inflight.try_join_next().is_some() {}

        let ready = match jobs::fetch_ready_detonation_jobs(&shared.core.db, SCAN_LIMIT).await {
            Ok(j) => j,
            Err(e) => {
                warn!(error = %e, "failed to fetch ready detonation jobs");
                continue;
            }
        };
        for job in ready {
            if shared.token.is_cancelled() {
                break;
            }
            let request = match detonation_request(&job) {
                Ok(request) => request,
                Err((code, message)) => {
                    fail_unstarted(&shared, &job, code, message.to_string()).await;
                    continue;
                }
            };
            match runner.acquire(&request, job.task_id).await {
                AcquireResult::Busy => {}
                AcquireResult::Unserviceable(m) => {
                    fail_unstarted(&shared, &job, ErrorCode::NoMachine, m).await;
                }
                AcquireResult::Acquired(lease) => {
                    match jobs::claim_job_by_id(&shared.core.db, job.id).await {
                        Ok(Some(job)) => {
                            shared.live.publish(LiveEvent::job(&job));
                            // Its artifact's time budget starts now.
                            let _ = shared
                                .commands
                                .send(Command::JobStarted(job.task_id, job.id));
                            if let Err(e) = jobs::set_job_machine(
                                &shared.core.db,
                                job.id,
                                lease.machine_id,
                                lease.snapshot_id,
                            )
                            .await
                            {
                                warn!(job_id = job.id, error = %e, "failed to record job machine");
                            }
                            info!(
                                job_id = job.id,
                                machine_id = lease.machine_id,
                                "detonation started"
                            );
                            inflight.spawn(run_one(
                                Arc::clone(&shared),
                                Arc::clone(&runner),
                                lease,
                                job,
                                request,
                            ));
                        }
                        Ok(None) => runner.abandon(lease).await,
                        Err(e) => {
                            warn!(job_id = job.id, error = %e, "failed to claim detonation job");
                            runner.abandon(lease).await;
                        }
                    }
                }
            }
        }
    }
    while inflight.join_next().await.is_some() {}
}

/// What `job` asks to detonate, or why it cannot be detonated.
fn detonation_request(job: &Job) -> Result<DetonationRequest, (ErrorCode, &'static str)> {
    let request = job
        .detonation
        .clone()
        .and_then(|v| serde_json::from_value::<DetonationRequest>(v).ok())
        .ok_or((ErrorCode::Internal, "job has no valid detonation request"))?;
    if request.profile == UNMATCHED_PROFILE {
        return Err((
            ErrorCode::NoProfile,
            "no detonation profile matches this artifact",
        ));
    }
    Ok(request)
}

/// Claim the job (it may have been cancelled meanwhile) and fail it.
async fn fail_unstarted(shared: &Shared, job: &Job, code: ErrorCode, message: String) {
    match jobs::claim_job_by_id(&shared.core.db, job.id).await {
        Ok(Some(job)) => fail_job(shared, &job, code, message).await,
        Ok(None) => {}
        Err(e) => warn!(job_id = job.id, error = %e, "failed to claim detonation job"),
    }
}

async fn run_one(
    shared: Arc<Shared>,
    runner: Arc<dyn DetonationRunner>,
    lease: Lease,
    job: Job,
    request: DetonationRequest,
) {
    let job_id = job.id;
    execute(&shared, &*runner, lease, job, request).await;
    shared.running.remove(job_id);
    shared.live.forget_job(job_id);
    shared.executors.detonation_notify().notify_one();
}

/// Record on `job` the plugins expected to report: the guest plugins the
/// leased snapshot runs and the request's host plugins. Recorded before
/// the run, so the report lists each of them: pending while the job runs,
/// failed when it ends without their reports.
async fn record_guest_plugins(
    shared: &Shared,
    job: &Job,
    lease: &Lease,
    request: &DetonationRequest,
) {
    let db = &shared.core.db;
    let snapshot = match snapshots::fetch_snapshot_by_id(db, lease.snapshot_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return,
        Err(e) => {
            warn!(job_id = job.id, error = %e, "failed to load snapshot for guest plugins");
            return;
        }
    };
    let mut names = selected_snapshot_plugins(&snapshot, &request.guest_plugins);
    let routing = shared.routing.load();
    for name in &request.plugins {
        // Built-in and helper process creators report nothing.
        if routing.participant(name).is_some() && !names.contains(name) {
            names.push(name.clone());
        }
    }
    if let Err(e) = jobs::set_job_guest_plugins(db, job.id, &names).await {
        warn!(job_id = job.id, error = %e, "failed to record guest plugins");
    }
}

/// Archive siblings of `artifact` to stage next to it, unless the submission
/// asked for `detonate_alone`. A sibling whose blob is missing is skipped.
async fn load_companions(
    shared: &Shared,
    task: &Task,
    artifact: &TaskArtifact,
    graph: &TaskGraph,
) -> Vec<Companion> {
    if task_params(task).detonate_alone {
        return Vec::new();
    }
    let settings = &shared.core.settings;
    let limits = CompanionLimits {
        max_files: usize::try_from(settings.detonation_companion_max_files).unwrap_or(usize::MAX),
        max_bytes: settings.detonation_companion_max_bytes,
    };
    let mut out = Vec::new();
    for (name, sibling) in companions::select(artifact, &graph.artifacts, &graph.edges, &limits) {
        match shared.core.blobs.local_sample_path(&sibling.sha256).await {
            Ok(sample_path) => out.push(Companion {
                guest_path: package::guest_relative_path(Some(name), &sibling.sha256, None),
                sample_path,
            }),
            Err(e) => warn!(
                job_artifact = artifact.id,
                companion = sibling.id,
                error = %e,
                "companion blob unavailable, skipping"
            ),
        }
    }
    out
}

async fn execute(
    shared: &Shared,
    runner: &dyn DetonationRunner,
    lease: Lease,
    mut job: Job,
    request: DetonationRequest,
) {
    record_guest_plugins(shared, &job, &lease, &request).await;
    let prepared = async {
        let (task, artifact) = load_job_inputs(shared, &job).await?;
        let graph = TaskGraph::load(&shared.core.db, task.id).await?;
        let base_config =
            build_job_config_with(&shared.core, &task, &job, &artifact, None, &graph).await?;
        let sample_path = shared
            .core
            .blobs
            .local_sample_path(&artifact.sha256)
            .await?;
        let companions = load_companions(shared, &task, &artifact, &graph).await;
        Ok::<_, crate::SchedulerError>((task, artifact, base_config, sample_path, companions))
    }
    .await;
    let (task, artifact, base_config, sample_path, companions) = match prepared {
        Ok(v) => v,
        Err(e) => {
            runner.abandon(lease).await;
            fail_job(shared, &job, ErrorCode::Internal, e.to_string()).await;
            return;
        }
    };

    let token = shared.running.register(job.id);
    let (run, end) = if token.is_cancelled() {
        runner.abandon(lease).await;
        (FinishedRun::host(Err(JobRunError::Canceled)), None)
    } else {
        let req = DetonationJobRequest {
            task: task.clone(),
            job: job.clone(),
            artifact: artifact.clone(),
            request,
            sample_path,
            base_config,
            companions,
            routing: shared.routing.load_full(),
            progress: ProgressReporter::new(Arc::clone(&shared.live), task.id, job.id),
        };
        let run = runner.run(lease, req, token).await;
        let finished = FinishedRun {
            result: run.result,
            guest_logs: run.guest_logs,
            gaps: run.gaps,
        };
        (finished, run.end)
    };
    if shared.token.is_cancelled() {
        // Shutdown: leave the job running; startup recovery re-queues it.
        return;
    }
    // Stored with the job's outcome.
    job.detonation_end = end.map(Json);
    finish_job(shared, task, job, artifact, None, run).await;
}
