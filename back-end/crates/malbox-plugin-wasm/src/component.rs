//! A compiled plugin and how one job runs on it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use malbox_plugin_transport::job_config;
use malbox_plugin_transport::{DEFER_RESULT_NAME, REPORT_RESULT_NAME};
use wasmtime::{Engine, Store, Trap, UpdateDeadline};

use crate::bindings::PluginPre;
use crate::bindings::malbox::plugin::types::{Artifact, Failure, Job, Outcome};
use crate::host::{RunLimits, RunState, State};
use crate::http::Secrets;
use crate::runtime::Shared;
use crate::{Grants, Output, RunError, RunRequest};

/// Largest state a deferral may carry.
const MAX_DEFER_STATE: usize = 64 << 10;
/// Longest deferral, in seconds.
const MAX_DEFER_SECS: u32 = 86_400;

/// A compiled WASM plugin checked against the `malbox:plugin` world. Every
/// [`run`](Self::run) gets a fresh instance: no guest state survives a job.
/// Cheap to clone.
#[derive(Clone)]
pub struct Component {
    inner: Arc<Inner>,
}

struct Inner {
    plugin: String,
    grants: Grants,
    engine: Engine,
    pre: PluginPre<State>,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for Component {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Component")
            .field("plugin", &self.inner.plugin)
            .field("grants", &self.inner.grants)
            .finish_non_exhaustive()
    }
}

/// Sets the run's cancel flag when the [`Component::run`] future is dropped
/// or finishes, so an abandoned guest stops within one epoch tick.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Component {
    pub(crate) fn new(
        plugin: String,
        grants: Grants,
        engine: Engine,
        pre: PluginPre<State>,
        shared: Arc<Shared>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                plugin,
                grants,
                engine,
                pre,
                shared,
            }),
        }
    }

    /// The grants this component runs with.
    pub fn grants(&self) -> &Grants {
        &self.inner.grants
    }

    /// Run one job in a fresh instance and collect its outputs.
    ///
    /// # Errors
    ///
    /// [`RunError::Timeout`] past `req.timeout`, [`RunError::Transient`]
    /// when the plugin asks to be retried, [`RunError::Failed`] when it
    /// fails or traps, and [`RunError::Violation`] for a report over the
    /// output limit.
    ///
    /// # Panics
    ///
    /// Panics when called outside a Tokio runtime.
    pub async fn run(&self, req: RunRequest) -> Result<Vec<Output>, RunError> {
        let cancel = Arc::new(AtomicBool::new(false));
        let _guard = CancelOnDrop(Arc::clone(&cancel));
        let handle = tokio::runtime::Handle::current();
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || inner.run_blocking(req, &cancel, handle))
            .await
            .map_err(|e| RunError::Failed(format!("wasm worker failed: {e}")))?
    }
}

impl Inner {
    fn run_blocking(
        &self,
        req: RunRequest,
        cancel: &Arc<AtomicBool>,
        handle: tokio::runtime::Handle,
    ) -> Result<Vec<Output>, RunError> {
        let deadline = Instant::now() + req.timeout;
        let job = job_record(&req);
        let secrets = Secrets::load(
            self.shared.secrets_dir.join(&self.plugin),
            &self.grants.secrets,
        );
        let max_artifacts = req
            .config
            .get(job_config::MAX_ARTIFACTS)
            .and_then(|v| v.parse().ok())
            .unwrap_or(usize::MAX);
        let memory = usize::try_from(self.grants.memory_mb)
            .unwrap_or(usize::MAX)
            .saturating_mul(1 << 20);
        let limits = RunLimits::new(memory);
        let run = RunState {
            plugin: self.plugin.clone(),
            task_id: req.task_id,
            grants: self.grants.clone(),
            secrets,
            shared: Arc::clone(&self.shared),
            handle,
            deadline,
            progress: req.progress,
            limits: req.limits,
            max_artifacts,
            sample_path: req.sample_path,
            sample: None,
            outputs: Vec::new(),
            total_bytes: 0,
            analysed: 0,
            log_lines: 0,
        };
        let mut store = Store::new(&self.engine, State::new(limits, run));
        store.limiter(|state| &mut state.limits);
        store.set_epoch_deadline(1);
        let stop = Arc::clone(cancel);
        store.epoch_deadline_callback(move |_| {
            Ok(
                if stop.load(Ordering::Relaxed) || Instant::now() >= deadline {
                    UpdateDeadline::Interrupt
                } else {
                    UpdateDeadline::Continue(1)
                },
            )
        });

        let result = self
            .pre
            .instantiate(&mut store)
            .and_then(|plugin| plugin.call_run(&mut store, &job));
        let run = store.into_data().run;
        match result {
            Ok(Ok(outcome)) => outputs(run, outcome),
            Ok(Err(Failure::Transient(retry))) => Err(RunError::Transient {
                after: Duration::from_secs(u64::from(retry.after_secs)),
                reason: run.secrets.redact(&retry.reason),
            }),
            Ok(Err(Failure::Failed(message))) => {
                Err(RunError::Failed(run.secrets.redact(&message)))
            }
            Err(e) if matches!(e.downcast_ref::<Trap>(), Some(Trap::Interrupt)) => {
                Err(RunError::Timeout)
            }
            Err(e) => Err(RunError::Failed(
                run.secrets.redact(&format!("component trapped: {e:#}")),
            )),
        }
    }
}

/// The `job` record the guest receives, from the job config.
fn job_record(req: &RunRequest) -> Job {
    let get = |key: &str| req.config.get(key).cloned();
    let size = std::fs::metadata(&req.sample_path).map_or(0, |m| m.len());
    Job {
        task_id: req.task_id,
        job_id: get(job_config::JOB_ID)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        artifact: Artifact {
            sha256: get(job_config::ARTIFACT_SHA256).unwrap_or_default(),
            kind: get(job_config::ARTIFACT_TYPE).unwrap_or_default(),
            name: get(job_config::ARTIFACT_NAME).unwrap_or_default(),
            depth: get(job_config::ARTIFACT_DEPTH)
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            size,
        },
        params: get(job_config::PARAMS).unwrap_or_else(|| "{}".to_owned()),
        indicators: get(job_config::INDICATORS).unwrap_or_else(|| "[]".to_owned()),
        state: get(job_config::CONTINUATION),
    }
}

/// The run's outputs for a successful `outcome`. The report counts against
/// the same limits as the outputs emitted during the run; a deferral
/// discards those (the job runs again).
fn outputs(mut run: RunState, outcome: Outcome) -> Result<Vec<Output>, RunError> {
    match outcome {
        Outcome::Report(report) => {
            let data = run.secrets.redact_bytes(report.into_bytes());
            run.admit(data.len())
                .map_err(|reason| RunError::Violation(format!("report rejected: {reason}")))?;
            run.outputs.push(Output {
                name: REPORT_RESULT_NAME.to_owned(),
                data,
                json: true,
                artifact: None,
            });
            Ok(run.outputs)
        }
        Outcome::Nothing => Ok(run.outputs),
        Outcome::Deferred(deferral) => {
            if deferral.state.len() > MAX_DEFER_STATE {
                return Err(RunError::Violation(
                    "deferred state larger than 64 KiB".to_owned(),
                ));
            }
            let after_secs = deferral.after_secs.clamp(1, MAX_DEFER_SECS);
            let data = serde_json::to_vec(&serde_json::json!({
                "state": deferral.state,
                "after_secs": after_secs,
            }))
            .map_err(|e| RunError::Failed(format!("encoding deferral: {e}")))?;
            Ok(vec![Output {
                name: DEFER_RESULT_NAME.to_owned(),
                data,
                json: true,
                artifact: None,
            }])
        }
    }
}
