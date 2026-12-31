//! A compiled plugin and how one job runs on it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use malbox_plugin_core::failure::FailureCode;
use malbox_plugin_core::job_config;
use malbox_plugin_core::manifest::ConnectorConfig;
use malbox_plugin_core::{
    ANSWERS_RESULT_NAME, DEFER_RESULT_NAME, REPORT_RESULT_NAME, SAMPLE_RESULT_NAME,
};
use wasmtime::{Engine, Store, Trap, UpdateDeadline};

use crate::bindings::PluginPre;
use crate::bindings::connector::ConnectorPre;
use crate::bindings::connector::malbox::plugin::connector_types::{
    CompletedTask, Context, Event, IndicatorBatch, Outcome,
};
use crate::bindings::malbox::plugin::types::{self, Artifact, Failure, Job};
use crate::host::{LimitReached, RunLimits, RunState, State};
use crate::http::Secrets;
use crate::runtime::Shared;
use crate::{Grants, Output, RunError, RunRequest};

/// Largest state a deferral may carry.
const MAX_DEFER_STATE: usize = 64 << 10;
/// Longest deferral, in seconds.
const MAX_DEFER_SECS: u32 = 86_400;

/// A compiled WASM plugin checked against the `plugin` or `connector` world
/// of `malbox:plugin`. Every [`run`](Self::run) gets a fresh instance: no
/// guest state survives a job. Cheap to clone.
#[derive(Clone)]
pub struct Component {
    inner: Arc<Inner>,
}

struct Inner {
    plugin: String,
    grants: Grants,
    engine: Engine,
    pre: Pre,
    shared: Arc<Shared>,
}

/// The component, checked against the world it implements.
pub(crate) enum Pre {
    /// `plugin` world: `run(job)`.
    Plugin(PluginPre<State>),
    /// `connector` world: `handle(ctx, event)`, with the trigger that
    /// decides the event.
    Connector(ConnectorPre<State>, ConnectorConfig),
}

/// One call of a component's export, with its arguments.
enum Call<'a> {
    Run(&'a PluginPre<State>, Job),
    Handle(&'a ConnectorPre<State>, &'a ConnectorConfig, Context, Event),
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
        pre: Pre,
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
            .map_err(|e| {
                RunError::Failed(FailureCode::PluginError, format!("wasm worker failed: {e}"))
            })?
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
        let call = match &self.pre {
            Pre::Plugin(pre) => Call::Run(pre, job_record(&req)),
            Pre::Connector(pre, connector) => {
                let (ctx, event) = event_record(&req, connector);
                Call::Handle(pre, connector, ctx, event)
            }
        };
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
            reports: req.reports,
            limits: req.limits,
            max_artifacts,
            sample_path: req.sample_path,
            sample: None,
            outputs: Vec::new(),
            total_bytes: 0,
            analysed: 0,
            log_lines: 0,
            failure: None,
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

        let (result, connector) = match call {
            Call::Run(pre, job) => (
                pre.instantiate(&mut store)
                    .and_then(|plugin| plugin.call_run(&mut store, &job))
                    .map(|result| result.map(connector_outcome)),
                None,
            ),
            Call::Handle(pre, connector, ctx, event) => (
                pre.instantiate(&mut store)
                    .and_then(|plugin| plugin.call_handle(&mut store, &ctx, &event)),
                Some(connector),
            ),
        };
        let run = store.into_data().run;
        match result {
            Ok(Ok(outcome)) => outputs(run, outcome, connector),
            Ok(Err(Failure::Transient(retry))) => Err(RunError::Transient {
                after: Duration::from_secs(u64::from(retry.after_secs)),
                reason: run.secrets.redact(&retry.reason),
            }),
            Ok(Err(Failure::Failed(message))) => {
                let code = run.failure_code(&message);
                Err(RunError::Failed(code, run.secrets.redact(&message)))
            }
            Err(e) if matches!(e.downcast_ref::<Trap>(), Some(Trap::Interrupt)) => {
                Err(RunError::Timeout)
            }
            Err(e) => {
                let code = if e.is::<LimitReached>() {
                    FailureCode::ResourceLimit
                } else {
                    FailureCode::PluginError
                };
                let message = run.secrets.redact(&format!("component trapped: {e:#}"));
                Err(RunError::Failed(code, message))
            }
        }
    }
}

/// The job id of the job config; 0 when absent.
fn job_id(req: &RunRequest) -> i64 {
    req.config
        .get(job_config::JOB_ID)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// `key` of the job config, else `default`.
fn config_or(req: &RunRequest, key: &str, default: &str) -> String {
    req.config
        .get(key)
        .map_or_else(|| default.to_owned(), Clone::clone)
}

/// The `artifact` record of the job config and the sample file.
fn artifact_record(req: &RunRequest) -> Artifact {
    Artifact {
        sha256: config_or(req, job_config::ARTIFACT_SHA256, ""),
        kind: config_or(req, job_config::ARTIFACT_TYPE, ""),
        name: config_or(req, job_config::ARTIFACT_NAME, ""),
        depth: req
            .config
            .get(job_config::ARTIFACT_DEPTH)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        size: std::fs::metadata(&req.sample_path).map_or(0, |m| m.len()),
    }
}

/// The `job` record a plugin receives, from the job config.
fn job_record(req: &RunRequest) -> Job {
    Job {
        task_id: req.task_id,
        job_id: job_id(req),
        artifact: artifact_record(req),
        params: config_or(req, job_config::PARAMS, "{}"),
        indicators: config_or(req, job_config::INDICATORS, "[]"),
        state: req.config.get(job_config::CONTINUATION).cloned(),
    }
}

/// The context and the event a connector receives for its trigger, from
/// the job config.
fn event_record(req: &RunRequest, connector: &ConnectorConfig) -> (Context, Event) {
    let ctx = Context {
        task_id: req.task_id,
        job_id: job_id(req),
        params: config_or(req, job_config::PARAMS, "{}"),
        state: req.config.get(job_config::CONTINUATION).cloned(),
    };
    let event = match connector {
        ConnectorConfig::Artifact { .. } => Event::Artifact(artifact_record(req)),
        ConnectorConfig::Indicator { .. } => Event::Indicators(IndicatorBatch {
            indicators: config_or(req, job_config::INDICATORS, "[]"),
        }),
        ConnectorConfig::Task {} => Event::Task(CompletedTask {
            artifact: artifact_record(req),
            summary: config_or(req, job_config::TASK_SUMMARY, "{}"),
        }),
        ConnectorConfig::Fetch { .. } => Event::Fetch(config_or(req, job_config::FETCH_HASH, "")),
    };
    (ctx, event)
}

/// A plugin's outcome as the connector world's, which has one more case.
fn connector_outcome(outcome: types::Outcome) -> Outcome {
    match outcome {
        types::Outcome::Report(report) => Outcome::Report(report),
        types::Outcome::Nothing => Outcome::Nothing,
        types::Outcome::Deferred(deferral) => Outcome::Deferred(deferral),
    }
}

/// The run's outputs for a successful `outcome` of a plugin (`connector`
/// is `None`) or of a connector. The report counts against the same limits
/// as the outputs emitted during the run; a deferral discards those (the
/// job runs again). A fetch connector outputs its sample or nothing; an
/// indicator connector outputs only its answers.
fn outputs(
    mut run: RunState,
    outcome: Outcome,
    connector: Option<&ConnectorConfig>,
) -> Result<Vec<Output>, RunError> {
    let fetch = matches!(connector, Some(ConnectorConfig::Fetch { .. }));
    if matches!(connector, Some(ConnectorConfig::Indicator { .. })) {
        let Outcome::Answers(json) = outcome else {
            return Err(RunError::Violation(
                "an indicator connector returns answers".to_owned(),
            ));
        };
        let data = run.secrets.redact_bytes(json.into_bytes());
        run.admit(data.len())
            .map_err(|reason| RunError::Violation(format!("answers rejected: {reason}")))?;
        return Ok(vec![Output {
            name: ANSWERS_RESULT_NAME.to_owned(),
            data,
            json: true,
            artifact: None,
        }]);
    }
    match outcome {
        Outcome::Answers(_) => Err(RunError::Violation(
            "answers are valid for an indicator connector only".to_owned(),
        )),
        Outcome::Sample(data) => {
            if !fetch {
                return Err(RunError::Violation(
                    "a sample outcome is only valid for a fetch connector".to_owned(),
                ));
            }
            run.admit(data.len())
                .map_err(|reason| RunError::Violation(format!("sample rejected: {reason}")))?;
            Ok(vec![Output {
                name: SAMPLE_RESULT_NAME.to_owned(),
                data,
                json: false,
                artifact: None,
            }])
        }
        Outcome::Nothing if fetch => Ok(Vec::new()),
        Outcome::Report(_) | Outcome::Deferred(_) if fetch => Err(RunError::Violation(
            "a fetch connector returns a sample or nothing".to_owned(),
        )),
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
            .map_err(|e| {
                RunError::Failed(FailureCode::PluginError, format!("encoding deferral: {e}"))
            })?;
            Ok(vec![Output {
                name: DEFER_RESULT_NAME.to_owned(),
                data,
                json: true,
                artifact: None,
            }])
        }
    }
}
