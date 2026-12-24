//! Result streaming + log entry conversion for the guest runtime.
//!
//! The guest linear task runs a [`GuestPlugin`]'s detonation sequence
//! (`DetonationStarted` -> launch -> observe -> `DetonationStopped`) and
//! streams results back over an mpsc channel. Auto-collection of artifacts
//! and external logs is handled after the plugin has seen the stop.

use crate::context::{Context, ResultSender};
use crate::event::{DetonationStop, Event};
use crate::plugin::guest::GuestPlugin;
use crate::runtime::rpc::send_final_marker;
use crate::stash::ResultStash;
use malbox_plugin_core::job_config;
use malbox_plugin_core::jobs::PluginJobs;
use malbox_plugin_transport::grpc::proto;
use malbox_plugin_transport::plugin::GrpcEmitter;
use malbox_plugin_transport::traits::TransportEmitter;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tonic::Status;
use tracing::{debug, error, info, instrument, warn};

use super::collector::{self, AutoCollectSection};

/// All parameters for a single guest task execution (everything except the
/// generic plugin instance).
pub(super) struct TaskExecution {
    pub task_id: i32,
    pub sample_path: PathBuf,
    pub config: HashMap<String, String>,
    pub result_tx: ResultSender,
    pub proto_tx: mpsc::Sender<std::result::Result<proto::TaskResult, Status>>,
    /// Fires when the daemon calls `StopTask` for this task.
    pub stop_rx: std::sync::mpsc::Receiver<()>,
    pub stash: Arc<ResultStash>,
    pub artifact_dir: PathBuf,
    pub external_log_dir: PathBuf,
    pub auto_collect_artifacts: AutoCollectSection,
    pub auto_collect_external_logs: AutoCollectSection,
    pub default_timeout: u64,
}

/// Tell the daemon the plugin is ready, with the jobs it does.
fn send_ready(
    task_id: i32,
    jobs: &PluginJobs,
    proto_tx: &mpsc::Sender<std::result::Result<proto::TaskResult, Status>>,
) {
    let data = match serde_json::to_vec(jobs) {
        Ok(data) => data,
        Err(e) => {
            error!(error = %e, "Failed to encode the plugin's jobs");
            Vec::new()
        }
    };
    let ready_result = proto::TaskResult {
        task_id,
        result_name: String::new(),
        data,
        format: proto::ResultFormat::Json.into(),
        is_final: false,
        kind: proto::ResultKind::Ready.into(),
        artifact: None,
        log: false,
    };
    if let Err(e) = proto_tx.blocking_send(Ok(ready_result)) {
        error!(error = %e, "Failed to send READY signal");
    }
}

/// Run a [`GuestPlugin`]'s linear lifecycle and stream results back over
/// the task's result channel.
///
/// The sequence is:
/// 1. `DetonationStarted` - plugin sets up monitoring
/// 2. READY with the plugin's jobs, after which the daemon launches the
///    sample
/// 3. Wait for a `StopTask` signal or the analysis timeout
/// 4. `DetonationStopped` - plugin flushes results
/// 5. Auto-collect artifacts and external logs
/// 6. Final marker
///
/// The task's context is in `contexts` while the task runs.
#[instrument(skip_all, fields(task_id = exec.task_id))]
pub(super) fn guest_linear_task<P: GuestPlugin>(
    plugin: &P,
    exec: TaskExecution,
    contexts: &Mutex<HashMap<i32, Context>>,
) {
    let TaskExecution {
        task_id,
        sample_path,
        config,
        result_tx,
        proto_tx,
        stop_rx,
        stash,
        artifact_dir,
        external_log_dir,
        auto_collect_artifacts,
        auto_collect_external_logs,
        default_timeout,
    } = exec;

    let emitter: Arc<dyn TransportEmitter + Send + Sync> =
        Arc::new(GrpcEmitter::with_task(task_id, proto_tx.clone()));

    let timeout = crate::job_key::job_key!(job_config::ANALYSIS_TIMEOUT)
        .get(&config)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default_timeout);

    let ctx = Context::guest_task(
        task_id,
        sample_path,
        config,
        emitter,
        result_tx.clone(),
        Some(Arc::clone(&stash)),
    );

    let lock = || {
        contexts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    lock().insert(task_id, ctx.clone());
    let deliver = |event: &Event| {
        if let Err(e) = plugin.on_event(&ctx, event) {
            warn!(error = %e, "{} handler failed", event.name());
        }
    };

    let started = plugin.on_event(&ctx, &Event::DetonationStarted);
    // Sent whether or not the handler succeeded so the daemon never waits on
    // a plugin that will not observe.
    send_ready(task_id, &PluginJobs::new(plugin.jobs().list()), &proto_tx);

    if let Err(e) = started {
        warn!(error = %e, "DetonationStarted handler failed");
        deliver(&Event::DetonationStopped(DetonationStop::new("stopped")));
        lock().remove(&task_id);
        send_final_marker(task_id, &result_tx);
        return;
    }

    info!(timeout_secs = timeout, "Observing sample");
    let reason = match stop_rx.recv_timeout(Duration::from_secs(timeout)) {
        Ok(()) => {
            info!("StopTask received, ending observation");
            "stopped"
        }
        Err(RecvTimeoutError::Timeout) => {
            debug!("Analysis timeout reached");
            "timeout"
        }
        Err(RecvTimeoutError::Disconnected) => {
            debug!("Stop channel closed");
            "stopped"
        }
    };

    deliver(&Event::DetonationStopped(DetonationStop::new(reason)));
    lock().remove(&task_id);

    if auto_collect_artifacts.enabled {
        debug!("auto-collecting artifacts from {}", artifact_dir.display());
        let claimed = ctx.claimed_paths();
        collector::auto_collect(
            &ctx,
            &artifact_dir,
            &auto_collect_artifacts,
            Some(&claimed),
            "artifacts",
        );
    }

    if auto_collect_external_logs.enabled {
        debug!(
            "auto-collecting external logs from {}",
            external_log_dir.display()
        );
        collector::auto_collect(
            &ctx,
            &external_log_dir,
            &auto_collect_external_logs,
            None,
            "ext-logs",
        );
    }

    send_final_marker(task_id, &result_tx);
}
