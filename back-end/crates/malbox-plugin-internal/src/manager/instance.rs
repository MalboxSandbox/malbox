//! Plugin instance lifecycle and runtime state.
//!
//! Each running plugin is represented by a [`PluginInstance`]: the
//! [`Workload`] that runs it, the [`Channel`] the daemon talks to it over,
//! and its current lifecycle state. The [`PluginLifecycle`] enum models the
//! state machine that governs what operations are valid at any point in time.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::signal::{Signal, kill, killpg};
use nix::unistd::Pid;
use tokio::sync::Mutex;
use tracing::{debug, warn};

use crate::manager::error::{ManagerError, Result};
use crate::manager::handle::{PluginOutput, TaskObservers};
use crate::manager::limits::RPC_LIMITS;
use crate::manager::workload::{Channel, Workload};
use crate::registry::types::{PluginEntry, PluginId};
use crate::transport::daemon::GrpcClient;

/// Lifecycle state machine for a plugin instance.
///
/// Transitions follow a directed graph:
///
/// ```text
/// Ready -> Busy -> Ready
///   |        |
///   v        v
/// Stopping  Stopping
///   |        |
///   v        v
/// Stopped  Stopped
///
/// Any state can transition to Failed on crash or timeout.
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PluginLifecycle {
    /// Plugin is idle and available for task assignment.
    Ready,
    /// Plugin is handed out to a task.
    Busy {
        /// ID of the task being executed.
        task_id: i32,
    },
    /// The instance is being stopped.
    Stopping,
    /// The instance is stopped and will never run again.
    Stopped,
    /// Plugin crashed, became unresponsive, or encountered an unrecoverable error.
    Failed {
        /// Human-readable description of what went wrong.
        reason: String,
    },
}

impl PluginLifecycle {
    /// Returns `true` if the plugin is in the [`Ready`](Self::Ready) state.
    #[cfg(test)]
    pub(crate) fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }

    /// Returns `true` if the plugin is in the [`Busy`](Self::Busy) state.
    #[cfg(test)]
    pub(crate) fn is_busy(&self) -> bool {
        matches!(self, Self::Busy { .. })
    }

    /// Returns `true` if the plugin is in the [`Failed`](Self::Failed) state.
    pub(crate) fn is_failed(&self) -> bool {
        matches!(self, Self::Failed { .. })
    }

    /// Returns `true` if the instance can never serve again:
    /// [`Failed`](Self::Failed) or [`Stopped`](Self::Stopped).
    pub(crate) fn is_retired(&self) -> bool {
        matches!(self, Self::Failed { .. } | Self::Stopped)
    }

    /// Returns `true` if a new task can be assigned to this plugin.
    ///
    /// Only plugins in the [`Ready`](Self::Ready) state accept work.
    pub(crate) fn can_acquire(&self) -> bool {
        matches!(self, Self::Ready)
    }
}

impl fmt::Display for PluginLifecycle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ready => write!(f, "ready"),
            Self::Busy { task_id } => write!(f, "busy (task {task_id})"),
            Self::Stopping => write!(f, "stopping"),
            Self::Stopped => write!(f, "stopped"),
            Self::Failed { reason } => write!(f, "failed: {reason}"),
        }
    }
}

/// How [`stop_instance`] ends an instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopMode {
    /// Let the plugin shut down cleanly where its channel supports it.
    Graceful,
    /// End it immediately.
    Kill,
}

/// A running plugin instance: what runs it, how to reach it, and its
/// lifecycle metadata.
pub(crate) struct PluginInstance {
    /// Static registry entry this instance was created from.
    pub(crate) entry: Arc<PluginEntry>,
    /// Current lifecycle state.
    pub(crate) lifecycle: PluginLifecycle,
    /// What runs the plugin.
    pub(crate) workload: Workload,
    /// How the daemon talks to the plugin.
    pub(crate) channel: Channel,
    /// Tasks this instance has finished.
    pub(crate) tasks_served: u32,
    /// Wall-clock time when the plugin process was started.
    pub(crate) started_at: Option<Instant>,
    /// Wall-clock time of the most recent successful health check.
    pub(crate) last_health_check: Option<Instant>,
    /// Path to the log file for this plugin instance's log stream.
    pub(crate) log_file_path: Option<PathBuf>,
}

impl PluginInstance {
    /// A new instance in the [`Ready`](PluginLifecycle::Ready) state.
    pub(crate) fn new(entry: Arc<PluginEntry>, workload: Workload, channel: Channel) -> Self {
        Self {
            entry,
            lifecycle: PluginLifecycle::Ready,
            workload,
            channel,
            tasks_served: 0,
            started_at: Some(Instant::now()),
            last_health_check: None,
            log_file_path: None,
        }
    }

    /// A second handle on the rpc connection for control calls (`StopTask`)
    /// while a task stream is open; `None` on ipc.
    pub(crate) fn control_client(&self) -> Option<Arc<Mutex<GrpcClient>>> {
        match &self.channel {
            Channel::Rpc(client) => Some(Arc::new(Mutex::new(client.clone()))),
            Channel::Ipc { .. } => None,
        }
    }

    /// Run one task on this instance.
    ///
    /// A restricted instance gets the sample staged into its read-only
    /// `/in` mount for the duration of the task. An instance that announces
    /// an unsupported plugin API is stopped and marked
    /// [`Failed`](PluginLifecycle::Failed), so it is never reused.
    ///
    /// # Errors
    ///
    /// [`ManagerError::ExecutionFailed`] when the sample cannot be staged,
    /// and any error of [`Channel::execute_task`].
    pub(crate) async fn execute_task(
        &mut self,
        task_id: i32,
        sample_path: &str,
        config: HashMap<String, String>,
        timeout: Duration,
        observers: TaskObservers,
    ) -> Result<Vec<PluginOutput>> {
        let staged = match &self.workload {
            Workload::Container(container) => Some(
                container
                    .stage_sample(task_id, Path::new(sample_path))
                    .map_err(|e| {
                        ManagerError::ExecutionFailed(
                            self.entry.id.clone(),
                            format!("staging sample: {e}"),
                        )
                    })?,
            ),
            Workload::Process(_) | Workload::Guest => None,
        };
        let path = staged
            .as_ref()
            .map_or(sample_path, |s| s.container_path.as_str());
        let result = self
            .channel
            .execute_task(
                &self.entry.id,
                task_id,
                path,
                config,
                timeout,
                observers,
                &RPC_LIMITS,
            )
            .await;
        drop(staged);
        if let Err(ManagerError::IncompatibleApi(_, err)) = &result {
            stop_instance(self, StopMode::Kill).await;
            self.lifecycle = PluginLifecycle::Failed {
                reason: err.to_string(),
            };
        }
        result
    }
}

impl fmt::Debug for PluginInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let channel = match &self.channel {
            Channel::Ipc { .. } => "ipc",
            Channel::Rpc(_) => "rpc",
        };
        f.debug_struct("PluginInstance")
            .field("plugin_id", &self.entry.id)
            .field("lifecycle", &self.lifecycle)
            .field("workload", &self.workload.kind())
            .field("channel", &channel)
            .field("tasks_served", &self.tasks_served)
            .field("started_at", &self.started_at)
            .field("last_health_check", &self.last_health_check)
            .field("log_file_path", &self.log_file_path)
            .finish()
    }
}

/// Stop an instance and mark it [`Stopped`](PluginLifecycle::Stopped).
/// Stopping an already stopped instance does nothing.
///
/// A process is killed with its whole session, reaped, and its ipc
/// channels are dropped. The ipc channel has no shutdown request, so both
/// modes kill. A container is asked to shut down first when graceful, then
/// killed and removed with everything it owns on the host. A guest's
/// process belongs to its VM and is left alone.
pub(crate) async fn stop_instance(instance: &mut PluginInstance, mode: StopMode) {
    if instance.lifecycle == PluginLifecycle::Stopped {
        return;
    }
    debug!(plugin = %instance.entry.id, ?mode, "stopping plugin instance");
    instance.lifecycle = PluginLifecycle::Stopping;
    match &mut instance.workload {
        Workload::Process(child) => {
            kill_process_group(&instance.entry.id, child).await;
            if let Channel::Ipc { reactor, key } = &instance.channel {
                reactor.remove_channels(key.clone());
            }
        }
        Workload::Container(container) => {
            let client = match &mut instance.channel {
                Channel::Rpc(client) => Some(client),
                Channel::Ipc { .. } => None,
            };
            container.stop(client, mode).await;
        }
        Workload::Guest => {}
    }
    instance.lifecycle = PluginLifecycle::Stopped;
}

/// SIGKILL the session and process group `child` leads, then reap `child`.
async fn kill_process_group(plugin_id: &PluginId, child: &mut tokio::process::Child) {
    // `id()` is `None` once the child was reaped; its pid may be reused then.
    // While it is not, no other process can lead a session or group of it.
    if let Some(pid) = child.id().and_then(|id| i32::try_from(id).ok()) {
        match killpg(Pid::from_raw(pid), Signal::SIGKILL) {
            Ok(()) | Err(Errno::ESRCH) => {}
            Err(e) => warn!(plugin = %plugin_id, error = %e, "killpg failed"),
        }
        kill_session(plugin_id, pid);
    }
    if let Err(e) = child.kill().await {
        debug!(plugin = %plugin_id, error = %e, "kill failed (process likely exited)");
    }
}

/// How many times [`kill_session`] rescans for members: a process forking
/// while it is being killed can add a member after a scan.
const SESSION_KILL_PASSES: usize = 3;

/// SIGKILL every live process of session `sid`, which catches descendants
/// that moved to process groups of their own.
fn kill_session(plugin_id: &PluginId, sid: i32) {
    for _ in 0..SESSION_KILL_PASSES {
        let members = session_members(sid);
        if members.is_empty() {
            return;
        }
        for pid in members {
            match kill(Pid::from_raw(pid), Signal::SIGKILL) {
                Ok(()) | Err(Errno::ESRCH) => {}
                Err(e) => warn!(plugin = %plugin_id, pid, error = %e, "kill failed"),
            }
        }
    }
}

/// Pids of the processes of session `sid` that are not zombies, read from
/// `/proc`. A process exiting during the scan is skipped.
fn session_members(sid: i32) -> Vec<i32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let pid: i32 = entry.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(entry.path().join("stat")).ok()?;
            stat_session(&stat)
                .is_some_and(|(state, session)| session == sid && !matches!(state, "Z" | "X"))
                .then_some(pid)
        })
        .collect()
}

/// The state and session id of a `/proc/<pid>/stat` line. They follow the
/// command name, which may itself hold spaces and parentheses.
fn stat_session(stat: &str) -> Option<(&str, i32)> {
    let (_, rest) = stat.rsplit_once(')')?;
    let mut fields = rest.split_ascii_whitespace();
    let state = fields.next()?;
    let session = fields.nth(2)?.parse().ok()?;
    Some((state, session))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_session_reads_past_a_tricky_command_name() {
        let stat = "4242 (a) b (c) S 1 4200 4100 0 -1 4194304 99 0 0 0";
        assert_eq!(stat_session(stat), Some(("S", 4100)));
    }

    #[test]
    fn lifecycle_can_acquire_when_ready() {
        let state = PluginLifecycle::Ready;

        assert!(state.is_ready());
        assert!(state.can_acquire());
        assert!(!state.is_busy());
        assert!(!state.is_failed());
        assert!(!state.is_retired());
    }

    #[test]
    fn lifecycle_cannot_acquire_when_busy() {
        let state = PluginLifecycle::Busy { task_id: 42 };

        assert!(state.is_busy());
        assert!(!state.can_acquire());
        assert!(!state.is_ready());
        assert!(!state.is_failed());
        assert!(!state.is_retired());
    }

    #[test]
    fn lifecycle_cannot_acquire_when_failed() {
        let state = PluginLifecycle::Failed {
            reason: "segfault".into(),
        };

        assert!(state.is_failed());
        assert!(state.is_retired());
        assert!(!state.can_acquire());
        assert!(!state.is_ready());
        assert!(!state.is_busy());
    }

    #[test]
    fn lifecycle_display() {
        assert_eq!(format!("{}", PluginLifecycle::Ready), "ready");
        assert_eq!(
            format!("{}", PluginLifecycle::Busy { task_id: 7 }),
            "busy (task 7)"
        );
        assert_eq!(format!("{}", PluginLifecycle::Stopping), "stopping");
        assert_eq!(format!("{}", PluginLifecycle::Stopped), "stopped");
        assert_eq!(
            format!(
                "{}",
                PluginLifecycle::Failed {
                    reason: "oom".into()
                }
            ),
            "failed: oom"
        );
    }

    #[test]
    fn lifecycle_stopping_and_stopped_cannot_acquire() {
        assert!(!PluginLifecycle::Stopping.can_acquire());
        assert!(!PluginLifecycle::Stopped.can_acquire());
        assert!(PluginLifecycle::Stopped.is_retired());
    }
}
