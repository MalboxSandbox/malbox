//! Scoped handle for interacting with a running plugin instance.
//!
//! A [`PluginHandle`] is handed out by the plugin manager when a worker
//! acquires a plugin for task execution. It provides a safe, typed interface
//! for executing tasks and releasing the plugin back to the pool when done.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use malbox_plugin_core::artifact::ArtifactMeta;
use tokio::sync::{Mutex, oneshot};
use tracing::{debug, instrument};

use crate::discovery::types::{PluginEntry, PluginId, PoolPolicy};
use crate::manager::error::{ManagerError, Result};
use crate::manager::instance::{PluginInstance, PluginLifecycle, stop_instance};
use crate::manager::pool::Pool;
use malbox_plugin_core::manifest::PluginStateConfig;
use malbox_plugin_core::report::ReportReader;
use malbox_plugin_transport::daemon::GrpcClient;
use malbox_plugin_transport::error::TransportError;
use malbox_plugin_transport::grpc::proto;

/// Format of a plugin output payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutputFormat {
    /// UTF-8 JSON document.
    Json,
    /// Opaque binary data.
    Bytes,
}

/// A single named result produced by a plugin during task execution.
#[derive(Debug, Clone)]
pub struct PluginOutput {
    /// Name the plugin gave this result (e.g. `report`).
    pub result_name: String,
    /// Raw payload bytes.
    pub data: Vec<u8>,
    /// Encoding of `data`.
    pub format: OutputFormat,
    /// Artifact metadata the plugin attached to this output, if any.
    pub artifact: Option<ArtifactMeta>,
    /// Job log pushed with `push_log`; never an artifact or control result.
    pub log: bool,
}

/// One progress update a plugin reported while running a task
/// (SDK `ctx.progress(progress, message)`).
#[derive(Debug, Clone, PartialEq)]
pub struct TaskProgress {
    /// Completion fraction as reported, nominally in `[0.0, 1.0]`; not validated.
    pub progress: f64,
    /// Status message the plugin attached.
    pub message: String,
}

/// Wire form of a PROGRESS frame payload, shared by the IPC and gRPC paths.
#[derive(serde::Deserialize)]
struct ProgressPayload {
    progress: f64,
    #[serde(default)]
    message: String,
}

impl TaskProgress {
    /// Decode a PROGRESS frame payload (`{"progress": f64, "message": str}`).
    /// `None` when the payload is not valid JSON. Values are passed through
    /// unvalidated; the scheduler's progress reporter clamps and bounds them.
    pub(crate) fn decode(payload: &[u8]) -> Option<Self> {
        let p: ProgressPayload = serde_json::from_slice(payload).ok()?;
        Some(Self {
            progress: p.progress,
            message: p.message,
        })
    }
}

/// Receives the progress updates of one task run. Called on the transport's
/// thread (the IPC reactor thread for host plugins), so it must not block.
pub type ProgressSink = Arc<dyn Fn(TaskProgress) + Send + Sync>;

/// Decode a PROGRESS frame payload and hand it to `sink`. Undecodable
/// payloads are logged and dropped.
pub(crate) fn forward_progress(
    sink: Option<&ProgressSink>,
    plugin_id: &PluginId,
    task_id: i32,
    payload: &[u8],
) {
    let Some(p) = TaskProgress::decode(payload) else {
        debug!(plugin = %plugin_id, task_id, "ignoring undecodable progress update");
        return;
    };
    if let Some(sink) = sink {
        sink(p);
    }
}

/// An event a guest plugin published to its detonation session
/// (SDK `ctx.emit(kind, data)`).
#[derive(Debug, Clone, PartialEq)]
pub struct PluginEvent {
    /// Event kind, e.g. `window.opened`.
    pub kind: String,
    /// Event payload; `Null` when the plugin sent invalid JSON.
    pub data: serde_json::Value,
}

/// Receives the session events of one task run. Called on the transport's
/// task, so it must not block.
pub type EventSink = Arc<dyn Fn(PluginEvent) + Send + Sync>;

/// Answers the detonation session requests of host plugins.
///
/// `request` is a JSON-encoded
/// [`SessionRequest`](malbox_plugin_transport::session::SessionRequest); the
/// returned bytes must be a JSON-encoded
/// [`SessionResponse`](malbox_plugin_transport::session::SessionResponse).
/// The plugin may have several requests in flight at once (a held `Wait`
/// next to its other calls); each is answered on its own.
pub trait SessionHandler: Send + Sync {
    /// Answer one request of `plugin`. Called on the IPC reactor thread, so
    /// it must return the future without blocking; the future runs on the
    /// runtime the task was dispatched from.
    fn handle(
        &self,
        plugin: PluginId,
        request: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Vec<u8>> + Send>>;
}

/// A guest plugin's READY: the jobs it reports, or the error it sends in
/// place of READY when it cannot observe.
pub type ReadyAnswer = std::result::Result<malbox_plugin_core::jobs::PluginJobs, String>;

/// Per-run observers of a task execution.
#[derive(Default)]
pub struct TaskObservers {
    /// Fires on the plugin's first READY message, or on the error a guest
    /// plugin sends in its place. Only guest plugins send READY; host
    /// runtimes drop it.
    pub ready: Option<oneshot::Sender<ReadyAnswer>>,
    /// Receives every progress update the plugin reports during the run.
    pub progress: Option<ProgressSink>,
    /// Receives every session event the plugin publishes during the run.
    /// Only guest plugins publish them.
    pub events: Option<EventSink>,
    /// Answers the session requests the plugin sends during the run. Only
    /// host plugins on the IPC channel send them.
    pub session: Option<Arc<dyn SessionHandler>>,
    /// Reads the task's reports for a final-stage job: host plugins on the
    /// IPC channel reach it through report session requests, WASM plugins
    /// through their report imports.
    pub reports: Option<Arc<dyn ReportReader>>,
}

impl std::fmt::Debug for TaskObservers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskObservers")
            .field("ready", &self.ready.is_some())
            .field("progress", &self.progress.is_some())
            .field("events", &self.events.is_some())
            .field("session", &self.session.is_some())
            .field("reports", &self.reports.is_some())
            .finish()
    }
}

/// A handle to a running plugin instance, used by workers to execute tasks.
///
/// The handle holds a reference-counted pointer to the underlying
/// [`PluginInstance`] behind a [`tokio::sync::Mutex`], ensuring safe
/// concurrent access to the instance state. When the worker is done with the
/// plugin, it must call [`release`](Self::release) to hand the instance back
/// to its pool (or stop it, per the pool's recycling policy).
pub struct PluginHandle {
    plugin_id: PluginId,
    entry: Arc<PluginEntry>,
    instance: Arc<Mutex<PluginInstance>>,
    /// Control connection for rpc plugins; `None` for ipc plugins.
    control_client: Option<Arc<Mutex<GrpcClient>>>,
    /// Pool the instance belongs to; `None` for guest plugins, whose
    /// instance the handle owns alone.
    pool: Option<Arc<Mutex<Pool>>>,
    /// Recycling policy of `pool`.
    policy: PoolPolicy,
}

impl std::fmt::Debug for PluginHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginHandle")
            .field("plugin_id", &self.plugin_id)
            .field("has_control_client", &self.control_client.is_some())
            .field("pooled", &self.pool.is_some())
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl PluginHandle {
    /// Create a new handle for the given plugin instance.
    pub(crate) fn new(
        plugin_id: PluginId,
        entry: Arc<PluginEntry>,
        instance: Arc<Mutex<PluginInstance>>,
        control_client: Option<Arc<Mutex<GrpcClient>>>,
        pool: Option<Arc<Mutex<Pool>>>,
    ) -> Self {
        let policy = entry.pool;
        Self {
            plugin_id,
            entry,
            instance,
            control_client,
            pool,
            policy,
        }
    }

    /// Returns a reference to the plugin's unique identifier.
    pub fn plugin_id(&self) -> &PluginId {
        &self.plugin_id
    }

    /// Returns a reference to the plugin's registry entry.
    pub fn entry(&self) -> &PluginEntry {
        &self.entry
    }

    /// Execute a task on the plugin and collect the resulting outputs.
    ///
    /// `timeout` bounds the whole execution. `observers` receive the run's
    /// READY signal (guest plugins only) and its progress updates.
    ///
    /// # Errors
    ///
    /// Returns [`ManagerError::Timeout`] if `timeout` elapses,
    /// [`ManagerError::Crashed`] if the plugin disconnects mid-task,
    /// [`ManagerError::Reported`] if the plugin reports a task error,
    /// [`ManagerError::IncompatibleApi`] if a host plugin announces an
    /// unsupported plugin API (the instance is then stopped and marked
    /// failed, so it is never reused), [`ManagerError::ProtocolViolation`]
    /// if an rpc or wasm plugin exceeds an output limit,
    /// [`ManagerError::Transient`] if a wasm plugin asks to be retried, and
    /// [`ManagerError::ExecutionFailed`], [`ManagerError::Transport`] or
    /// [`ManagerError::Reactor`] for dispatch or transport failures.
    ///
    /// [`ManagerError::Timeout`]: crate::manager::error::ManagerError::Timeout
    /// [`ManagerError::Crashed`]: crate::manager::error::ManagerError::Crashed
    /// [`ManagerError::Reported`]: crate::manager::error::ManagerError::Reported
    /// [`ManagerError::IncompatibleApi`]: crate::manager::error::ManagerError::IncompatibleApi
    /// [`ManagerError::ProtocolViolation`]: crate::manager::error::ManagerError::ProtocolViolation
    /// [`ManagerError::ExecutionFailed`]: crate::manager::error::ManagerError::ExecutionFailed
    /// [`ManagerError::Transport`]: crate::manager::error::ManagerError::Transport
    /// [`ManagerError::Reactor`]: crate::manager::error::ManagerError::Reactor
    #[instrument(skip_all, fields(plugin = %self.plugin_id(), task_id), err)]
    pub async fn execute_task(
        &self,
        task_id: i32,
        sample_path: &str,
        config: HashMap<String, String>,
        timeout: Duration,
        observers: TaskObservers,
    ) -> Result<Vec<PluginOutput>> {
        self.instance
            .lock()
            .await
            .execute_task(task_id, sample_path, config, timeout, observers)
            .await
    }

    /// Ask a guest plugin to stop observing `task_id` early. Host plugins are
    /// cancelled by killing their process, so this is a no-op for them.
    ///
    /// # Errors
    ///
    /// Returns [`ManagerError::Transport`](crate::manager::error::ManagerError::Transport)
    /// if the `StopTask` RPC fails.
    pub async fn stop_task(&self, task_id: i32) -> Result<()> {
        let Some(client) = &self.control_client else {
            return Ok(());
        };
        client.lock().await.stop_task(task_id).await?;
        Ok(())
    }

    /// A clone of the control connection, so a long RPC does not hold the
    /// lock other control calls (e.g. `StopTask`) need.
    async fn control(&self) -> Option<GrpcClient> {
        match &self.control_client {
            Some(client) => Some(client.lock().await.clone()),
            None => None,
        }
    }

    /// Tell a guest plugin that the sample's root process `pid` exists, so
    /// it can attach before the process is resumed. A no-op for host plugins
    /// and for guest plugins built against a plugin API without this call.
    ///
    /// # Errors
    ///
    /// Returns [`ManagerError::Transport`] if the `SampleCreated` RPC fails
    /// or the plugin's handler reports an error.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "mirrors the SampleCreated request fields"
    )]
    pub async fn sample_created(
        &self,
        task_id: i32,
        pid: u32,
        image: &str,
        suspended: bool,
    ) -> Result<()> {
        let Some(mut client) = self.control().await else {
            return Ok(());
        };
        match client.sample_created(task_id, pid, image, suspended).await {
            Err(TransportError::GrpcStatus(status))
                if status.code() == tonic::Code::Unimplemented =>
            {
                debug!(plugin = %self.plugin_id, "plugin does not implement SampleCreated");
                Ok(())
            }
            other => Ok(other?),
        }
    }

    /// Ask a guest detonator plugin to create the sample process described
    /// by `spec_json` (a JSON-encoded `malbox_guest::launch::LaunchSpec`).
    ///
    /// # Errors
    ///
    /// Returns [`ManagerError::InvalidState`] for a plugin without a control
    /// connection (host plugins) and [`ManagerError::Transport`] if the
    /// `Launch` RPC fails or the plugin could not launch.
    pub async fn launch(&self, task_id: i32, spec_json: String) -> Result<proto::LaunchResponse> {
        let mut client = self.control().await.ok_or_else(|| self.no_control())?;
        Ok(client.launch(task_id, spec_json).await?)
    }

    /// Ask a guest detonator plugin to resume the sample `pid` it launched
    /// suspended.
    ///
    /// # Errors
    ///
    /// Returns [`ManagerError::InvalidState`] for a plugin without a control
    /// connection (host plugins) and [`ManagerError::Transport`] if the
    /// `ResumeSample` RPC fails or the plugin could not resume.
    pub async fn resume_sample(&self, task_id: i32, pid: u32) -> Result<()> {
        let mut client = self.control().await.ok_or_else(|| self.no_control())?;
        Ok(client.resume_sample(task_id, pid).await?)
    }

    fn no_control(&self) -> ManagerError {
        ManagerError::InvalidState(
            self.plugin_id.clone(),
            "plugin has no control connection".to_string(),
        )
    }

    /// Release the plugin instance after a task.
    ///
    /// A pooled instance returns to [`Ready`](PluginLifecycle::Ready),
    /// unless it failed or has served its pool's `recycle_after` tasks: then
    /// it is stopped and leaves the pool, and the pool spawns a replacement
    /// when needed.
    ///
    /// A guest instance follows its lifecycle: persistent and scoped ones
    /// return to `Ready` unless failed, ephemeral ones are marked stopped.
    pub async fn release(self) {
        let Some(pool) = &self.pool else {
            self.release_unpooled().await;
            return;
        };
        let mut instance = self.instance.lock().await;
        instance.tasks_served = instance.tasks_served.saturating_add(1);
        let served = instance.tasks_served;
        let retire = instance.lifecycle.is_retired()
            || self.policy.recycle_after.is_some_and(|n| served >= n.get());
        if !retire {
            instance.lifecycle = PluginLifecycle::Ready;
            return;
        }
        debug!(plugin = %self.plugin_id, tasks_served = served, "retiring plugin instance");
        stop_instance(&mut instance).await;
        drop(instance);
        pool.lock()
            .await
            .instances
            .retain(|i| !Arc::ptr_eq(i, &self.instance));
    }

    /// Kill the instance and remove it from its pool (cancellation, timeout,
    /// crash, protocol violation). A guest instance is just released.
    pub(crate) async fn kill(self) {
        let Some(pool) = &self.pool else {
            self.release_unpooled().await;
            return;
        };
        stop_instance(&mut *self.instance.lock().await).await;
        pool.lock()
            .await
            .instances
            .retain(|i| !Arc::ptr_eq(i, &self.instance));
    }

    async fn release_unpooled(&self) {
        let mut instance = self.instance.lock().await;
        match self.entry.manifest.runtime.state {
            PluginStateConfig::Persistent | PluginStateConfig::Scoped => {
                if !instance.lifecycle.is_failed() {
                    instance.lifecycle = PluginLifecycle::Ready;
                }
            }
            PluginStateConfig::Ephemeral => {
                instance.lifecycle = PluginLifecycle::Stopped;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_payload_decodes() {
        assert_eq!(
            TaskProgress::decode(br#"{"progress":0.25,"message":"unpacking"}"#),
            Some(TaskProgress {
                progress: 0.25,
                message: "unpacking".into()
            })
        );
        assert_eq!(
            TaskProgress::decode(br#"{"progress":1.5}"#),
            Some(TaskProgress {
                progress: 1.5,
                message: String::new()
            })
        );
        assert_eq!(TaskProgress::decode(b"not json"), None);
    }
}
