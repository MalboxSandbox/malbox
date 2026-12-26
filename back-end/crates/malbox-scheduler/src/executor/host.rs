//! Host job executor: claims ready host jobs up to `host_concurrency`, and
//! per host plugin up to the runner's capacity for it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use malbox_database::repositories::jobs::{self, Job};
use malbox_plugin_core::manifest::{ConnectorConfig, Stage};
use malbox_plugin_core::report::ReportReader;
use malbox_plugin_core::{DEFER_RESULT_NAME, job_config};
use malbox_plugin_manager::manager::handle::{OutputFormat, PluginOutput};
use malbox_utils::blob::StorageError;
use tokio::task::JoinSet;
use tracing::{debug, warn};

use super::{ErrorClass, defer, fail_job, finish_job, load_job_inputs, skip_job};
use crate::Shared;
use crate::jobctx::build_job_config;
use crate::live::{LiveEvent, ProgressReporter};
use crate::reports::TaskReports;
use crate::runner::{HostJobRequest, HostJobRunner, JobRunError, PluginOutputs};

const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Running jobs per analyzer.
type BusyPlugins = Arc<Mutex<HashMap<String, usize>>>;

fn busy_lock(busy: &BusyPlugins) -> std::sync::MutexGuard<'_, HashMap<String, usize>> {
    busy.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Analyzers already running as many jobs as the runner can take.
fn saturated(busy: &HashMap<String, usize>, runner: &dyn HostJobRunner) -> Vec<String> {
    busy.iter()
        .filter(|(analyzer, running)| **running >= runner.capacity(analyzer))
        .map(|(analyzer, _)| analyzer.clone())
        .collect()
}

pub(crate) async fn run(shared: Arc<Shared>, runner: Arc<dyn HostJobRunner>) {
    let busy: BusyPlugins = Arc::default();
    let mut inflight = JoinSet::new();
    let mut interval = tokio::time::interval(POLL_INTERVAL);
    let notify = Arc::clone(shared.executors.host_notify());
    let concurrency =
        usize::try_from(shared.core.settings.host_concurrency.max(1)).unwrap_or(usize::MAX);
    let per_task = i64::from(shared.core.settings.max_running_jobs_per_task.max(1));

    loop {
        tokio::select! {
            () = shared.token.cancelled() => break,
            () = notify.notified() => {}
            _ = interval.tick() => {}
            Some(_) = inflight.join_next() => {}
        }
        while inflight.try_join_next().is_some() {}

        while inflight.len() < concurrency && !shared.token.is_cancelled() {
            let busy_list = saturated(&busy_lock(&busy), &*runner);
            match jobs::claim_host_job(&shared.core.db, &busy_list, per_task).await {
                Ok(Some(job)) => {
                    debug!(job_id = job.id, analyzer = %job.analyzer, "claimed host job");
                    shared.live.publish(LiveEvent::job(&job));
                    *busy_lock(&busy).entry(job.analyzer.clone()).or_default() += 1;
                    inflight.spawn(run_one(
                        Arc::clone(&shared),
                        Arc::clone(&runner),
                        job,
                        Arc::clone(&busy),
                    ));
                }
                Ok(None) => break,
                Err(e) => {
                    warn!(error = %e, "failed to claim host job");
                    break;
                }
            }
        }
    }
    while inflight.join_next().await.is_some() {}
}

async fn run_one(shared: Arc<Shared>, runner: Arc<dyn HostJobRunner>, job: Job, busy: BusyPlugins) {
    let job_id = job.id;
    let analyzer = job.analyzer.clone();
    execute(&shared, &*runner, job).await;
    shared.running.remove(job_id);
    shared.live.forget_job(job_id);
    {
        let mut busy = busy_lock(&busy);
        if let Some(running) = busy.get_mut(&analyzer) {
            *running = running.saturating_sub(1);
            if *running == 0 {
                busy.remove(&analyzer);
            }
        }
    }
    shared.executors.host_notify().notify_one();
}

async fn execute(shared: &Shared, runner: &dyn HostJobRunner, job: Job) {
    let Some(spec) = shared.routing.load().analyzer(&job.analyzer).cloned() else {
        let message = format!("analyzer {} is not registered", job.analyzer);
        fail_job(shared, &job, ErrorClass::Nonrecoverable, message).await;
        return;
    };
    let (task, artifact) = match load_job_inputs(shared, &job).await {
        Ok(v) => v,
        Err(e) => {
            fail_job(shared, &job, ErrorClass::Recoverable, e.to_string()).await;
            return;
        }
    };
    let config = match build_job_config(&shared.core, &task, &job, &artifact, Some(&spec)).await {
        Ok(c) => c,
        Err(e) => {
            fail_job(shared, &job, ErrorClass::Recoverable, e.to_string()).await;
            return;
        }
    };
    if matches!(spec.connector, Some(ConnectorConfig::Indicator { .. }))
        && config
            .get(job_config::INDICATORS)
            .is_none_or(|indicators| indicators == "[]")
    {
        skip_job(shared, &job, "skipped: no matching indicators").await;
        return;
    }
    // `malbox.max_artifacts` is capped by the task's remaining artifact
    // budget. Output that reached the cap depends on this task.
    let artifact_cap = config
        .get(job_config::MAX_ARTIFACTS)
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let sample_path = match shared.core.blobs.local_sample_path(&artifact.sha256).await {
        Ok(p) => p,
        Err(e) => {
            let class = match e {
                StorageError::NotFound(_) | StorageError::InvalidHash(_) => {
                    ErrorClass::Nonrecoverable
                }
                _ => ErrorClass::Recoverable,
            };
            fail_job(shared, &job, class, e.to_string()).await;
            return;
        }
    };

    let token = shared.running.register(job.id);
    let result = if token.is_cancelled() {
        Err(JobRunError::Canceled)
    } else {
        let req = HostJobRequest {
            task_id: task.id,
            job: job.clone(),
            spec: spec.clone(),
            sample_path,
            config,
            progress: ProgressReporter::new(Arc::clone(&shared.live), task.id, job.id),
            reports: (spec.stage == Stage::Final).then(|| -> Arc<dyn ReportReader> {
                Arc::new(TaskReports::new(Arc::clone(&shared.core), task.clone()))
            }),
        };
        if matches!(spec.connector, Some(ConnectorConfig::Indicator { .. })) {
            crate::enrichment::task_lookup(shared, runner, req, token).await
        } else {
            runner.run(req, token).await
        }
    };
    if shared.token.is_cancelled() {
        // Shutdown: leave the job running; startup recovery re-queues it.
        return;
    }
    if let Ok(outputs) = &result
        && let Some(deferral) = outputs.iter().find(|o| is_deferral(o))
    {
        if let Ok(d) = serde_json::from_slice::<Deferral>(&deferral.data) {
            defer(shared, &job, &d.state, d.after_secs).await;
        } else {
            let invalid = Err(JobRunError::Nonrecoverable("invalid deferral".into()));
            finish_job(shared, task, job, artifact, None, invalid, Vec::new()).await;
        }
        return;
    }
    let cap_reached = result.as_ref().is_ok_and(|outputs| {
        let analysed = outputs
            .iter()
            .filter(|o| o.artifact.is_some_and(|m| m.analyze))
            .count();
        analysed >= artifact_cap
    });
    let result = result.map(|outputs| {
        vec![PluginOutputs {
            plugin: spec.name.clone(),
            result: Ok(outputs),
        }]
    });
    let cache_spec = (!cap_reached).then_some(&spec);
    finish_job(shared, task, job, artifact, cache_spec, result, Vec::new()).await;
}

/// The `malbox.defer` output a plugin returns to run the job again later.
#[derive(serde::Deserialize)]
struct Deferral {
    state: String,
    after_secs: u64,
}

fn is_deferral(output: &PluginOutput) -> bool {
    !output.log
        && output.artifact.is_none()
        && output.format == OutputFormat::Json
        && output.result_name == DEFER_RESULT_NAME
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::JobRunError;
    use async_trait::async_trait;
    use malbox_plugin_manager::manager::handle::PluginOutput;
    use tokio_util::sync::CancellationToken;

    struct TwoSlots;

    #[async_trait]
    impl HostJobRunner for TwoSlots {
        async fn run(
            &self,
            _req: HostJobRequest,
            _cancel: CancellationToken,
        ) -> Result<Vec<PluginOutput>, JobRunError> {
            unreachable!("only the capacity is queried")
        }

        fn capacity(&self, _analyzer: &str) -> usize {
            2
        }
    }

    #[test]
    fn analyzer_is_excluded_only_at_capacity() {
        let mut busy = HashMap::from([("yara".to_owned(), 1)]);
        assert_eq!(saturated(&busy, &TwoSlots), Vec::<String>::new());
        busy.insert("yara".to_owned(), 2);
        assert_eq!(saturated(&busy, &TwoSlots), ["yara"]);
    }
}
