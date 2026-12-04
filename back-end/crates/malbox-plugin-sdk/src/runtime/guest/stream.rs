//! Result streaming + log entry conversion for the guest runtime.
//!
//! The guest linear task runs a [`GuestPlugin`]'s lifecycle sequence
//! (`on_start` -> launch -> observe -> `on_stop`) and streams
//! results back over an mpsc channel. Auto-collection of artifacts and
//! external logs is handled after `on_stop`.

use crate::context::{Context, ResultSender};
use crate::plugin::guest::{GuestPlugin, LaunchResult};
use crate::runtime::rpc::send_final_marker;
use crate::stash::ResultStash;
use malbox_plugin_transport::grpc::proto;
use malbox_plugin_transport::job_config;
use malbox_plugin_transport::plugin::GrpcEmitter;
use malbox_plugin_transport::traits::TransportEmitter;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;
use tokio::sync::mpsc;
use tonic::Status;
use tracing::{debug, error, info, instrument};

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

fn send_ready(
    task_id: i32,
    proto_tx: &mpsc::Sender<std::result::Result<proto::TaskResult, Status>>,
) -> bool {
    let ready_result = proto::TaskResult {
        task_id,
        result_name: String::new(),
        data: vec![],
        format: proto::ResultFormat::Unspecified.into(),
        is_final: false,
        kind: proto::ResultKind::Ready.into(),
        artifact: None,
    };
    match proto_tx.blocking_send(Ok(ready_result)) {
        Ok(()) => true,
        Err(e) => {
            error!(error = %e, "Failed to send READY signal");
            false
        }
    }
}

/// Launch the sample through the plugin (or the SDK default launcher).
fn launch_sample<P: GuestPlugin>(plugin: &P, sample_path: &Path) -> bool {
    info!(path = %sample_path.display(), "Calling execute_sample");
    match plugin.execute_sample(sample_path) {
        Ok(LaunchResult::Launched) => {
            info!(path = %sample_path.display(), "Sample launched successfully");
            true
        }
        Ok(LaunchResult::UseDefault) => {
            info!(path = %sample_path.display(), "Plugin returned UseDefault, using default launcher");
            match crate::plugin::guest::default_launch(sample_path) {
                LaunchResult::Launched => {
                    info!(path = %sample_path.display(), "Default launch succeeded");
                    true
                }
                LaunchResult::UseDefault => {
                    error!(path = %sample_path.display(), "Default launch also returned UseDefault, sample was never executed");
                    false
                }
            }
        }
        Err(e) => {
            error!(path = %sample_path.display(), error = %e, "execute_sample failed, sample was never executed");
            false
        }
    }
}

/// Run a [`GuestPlugin`]'s linear lifecycle and stream results back over
/// the task's result channel.
///
/// The sequence is:
/// 1. `on_start` - plugin sets up monitoring
/// 2. Launch: by the plugin (`malbox.launch_owner = plugin`, the default)
///    via `execute_sample`, or by the daemon (`daemon`) after READY
/// 3. Wait for the analysis timeout or a `StopTask` signal
/// 4. `on_stop` - plugin flushes results
/// 5. Auto-collect artifacts and external logs
/// 6. Final marker
///
/// READY is sent first in plugin mode, and after `on_start` returns in
/// daemon mode so the daemon launches only once every observer is set up.
#[instrument(skip_all, fields(task_id = exec.task_id))]
pub(super) fn guest_linear_task<P: GuestPlugin>(plugin: &P, exec: TaskExecution) {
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

    let launch_owner = config
        .get(job_config::LAUNCH_OWNER)
        .map_or("plugin", String::as_str);
    let daemon_launch = launch_owner == "daemon";

    if !daemon_launch && !send_ready(task_id, &proto_tx) {
        return;
    }

    let emitter: Arc<dyn TransportEmitter + Send + Sync> =
        Arc::new(GrpcEmitter::with_task(task_id, proto_tx.clone()));

    let ctx = Context::new(
        task_id,
        sample_path.clone(),
        config.clone(),
        emitter,
        Some(result_tx.clone()),
        Some(Arc::clone(&stash)),
    );

    let started = plugin.on_start(&ctx);
    if daemon_launch {
        // Sent whether or not on_start succeeded so the daemon never waits
        // on a plugin that will not observe.
        send_ready(task_id, &proto_tx);
    }

    if let Err(e) = started {
        error!(error = %e, "GuestPlugin on_start failed");
        if let Err(e) = plugin.on_stop(&ctx) {
            error!(error = %e, "GuestPlugin on_stop failed");
        }
        send_final_marker(task_id, &result_tx);
        return;
    }

    let launched = daemon_launch || launch_sample(plugin, &sample_path);

    if launched {
        let timeout = config
            .get(job_config::ANALYSIS_TIMEOUT)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(default_timeout);
        info!(timeout_secs = timeout, launch_owner, "Observing sample");
        match stop_rx.recv_timeout(Duration::from_secs(timeout)) {
            Ok(()) => info!("StopTask received, ending observation early"),
            Err(RecvTimeoutError::Timeout) => debug!("Analysis timeout reached"),
            Err(RecvTimeoutError::Disconnected) => debug!("Stop channel closed"),
        }
    }

    if let Err(e) = plugin.on_stop(&ctx) {
        error!(error = %e, "GuestPlugin on_stop failed");
    }

    if launched && auto_collect_artifacts.enabled {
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

    if launched && auto_collect_external_logs.enabled {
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
