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

use crate::manager::error::{ManagerError, Result};
use crate::manager::instance::{PluginInstance, PluginLifecycle};
use crate::manager::runtime::PluginRuntime;
use crate::registry::manifest::PluginStateConfig;
use crate::registry::types::{PluginEntry, PluginId};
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
/// plugin, it must call [`release`](Self::release) to transition the instance
/// back to an appropriate lifecycle state based on its [`PluginStateConfig`].
pub struct PluginHandle {
    plugin_id: PluginId,
    entry: Arc<PluginEntry>,
    instance: Arc<Mutex<PluginInstance>>,
    /// Control connection for guest plugins; `None` for host plugins.
    control_client: Option<Arc<Mutex<GrpcClient>>>,
}

impl std::fmt::Debug for PluginHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginHandle")
            .field("plugin_id", &self.plugin_id)
            .field("has_control_client", &self.control_client.is_some())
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
    ) -> Self {
        Self {
            plugin_id,
            entry,
            instance,
            control_client,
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

    pub(crate) fn instance(&self) -> &Arc<Mutex<PluginInstance>> {
        &self.instance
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
    /// unsupported plugin API (its process is then killed and the instance
    /// marked failed, so it is never reused), and
    /// [`ManagerError::ExecutionFailed`], [`ManagerError::Transport`] or
    /// [`ManagerError::Reactor`] for dispatch or transport failures.
    #[instrument(skip_all, fields(plugin = %self.plugin_id(), task_id), err)]
    pub async fn execute_task(
        &self,
        task_id: i32,
        sample_path: &str,
        config: HashMap<String, String>,
        timeout: Duration,
        observers: TaskObservers,
    ) -> Result<Vec<PluginOutput>> {
        let mut instance = self.instance.lock().await;
        let result = instance
            .runtime
            .execute_task(
                &self.plugin_id,
                &self.entry,
                task_id,
                sample_path,
                config,
                timeout,
                observers,
            )
            .await;
        if let Err(ManagerError::IncompatibleApi(_, err)) = &result {
            if let PluginRuntime::Host(host) = &mut instance.runtime
                && let Err(e) = host.process.kill().await
            {
                debug!(plugin = %self.plugin_id, error = %e, "kill failed (process likely exited)");
            }
            instance.lifecycle = PluginLifecycle::Failed {
                reason: err.to_string(),
            };
        }
        result
    }

    /// Ask a guest plugin to stop observing `task_id` early. Host plugins are
    /// cancelled by killing their process, so this is a no-op for them.
    ///
    /// # Errors
    ///
    /// Returns [`ManagerError::Transport`] if the `StopTask` RPC fails.
    pub async fn stop_task(&self, task_id: i32) -> Result<()> {
        let Some(client) = &self.control_client else {
            return Ok(());
        };
        client
            .lock()
            .await
            .stop_task(task_id)
            .await
            .map_err(ManagerError::Transport)?;
        Ok(())
    }

    /// Release the plugin instance, transitioning it to the appropriate
    /// lifecycle state based on the plugin's [`PluginStateConfig`].
    ///
    /// - **Persistent** plugins return to [`PluginLifecycle::Ready`] so they
    ///   can accept new tasks immediately, unless the instance has
    ///   [`Failed`](PluginLifecycle::Failed); a failed instance stays failed
    ///   and is restarted by the next acquire.
    /// - **Ephemeral** plugins are stopped and their process is killed.
    /// - **Scoped** plugins are returned to [`PluginLifecycle::Ready`].
    pub async fn release(self) {
        let mut instance = self.instance.lock().await;

        match self.entry.manifest.runtime.state {
            PluginStateConfig::Persistent | PluginStateConfig::Scoped => {
                if !instance.lifecycle.is_failed() {
                    instance.lifecycle = PluginLifecycle::Ready;
                }
            }
            PluginStateConfig::Ephemeral => {
                instance.lifecycle = PluginLifecycle::Stopping;

                if let PluginRuntime::Host(ref mut host) = instance.runtime {
                    let _ = host.process.kill().await;
                }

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
