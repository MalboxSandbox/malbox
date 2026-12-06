//! Scoped handle for interacting with a running plugin instance.
//!
//! A [`PluginHandle`] is handed out by the plugin manager when a worker
//! acquires a plugin for task execution. It provides a safe, typed interface
//! for executing tasks and releasing the plugin back to the pool when done.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use malbox_plugin_transport::artifact::ArtifactMeta;
use tokio::sync::{Mutex, oneshot};
use tracing::{debug, instrument};

use crate::manager::error::Result;
use crate::manager::instance::{PluginInstance, PluginLifecycle, stop_instance};
use crate::manager::pool::Pool;
use crate::registry::manifest::PluginStateConfig;
use crate::registry::types::{PluginEntry, PluginId, PoolPolicy};
use crate::transport::daemon::GrpcClient;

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

/// Per-run observers of a task execution.
#[derive(Default)]
pub struct TaskObservers {
    /// Fires on the plugin's first READY message. Only guest plugins send
    /// READY; host runtimes drop it.
    pub ready: Option<oneshot::Sender<()>>,
    /// Receives every progress update the plugin reports during the run.
    pub progress: Option<ProgressSink>,
}

impl std::fmt::Debug for TaskObservers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskObservers")
            .field("ready", &self.ready.is_some())
            .field("progress", &self.progress.is_some())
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
