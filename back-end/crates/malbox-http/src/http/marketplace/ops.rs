//! Plugin operations (install, update, remove) running in the background,
//! with their progress kept for replay and broadcast to live listeners.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use malbox_installer::ProgressObserver;
use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::http::error::Error;

/// Operations kept, newest first; older finished ones are forgotten.
pub(crate) const MAX_OPERATIONS: usize = 50;
/// Events kept per operation for replay.
pub(crate) const MAX_EVENTS: usize = 2000;
/// Live events buffered per listener before it lags.
const CHANNEL_CAPACITY: usize = 1024;
/// Download progress is reported in steps of at least this many bytes.
const DOWNLOAD_STEP: u64 = 1 << 20;

/// What an operation does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
#[schema(as = PluginOperationKind)]
pub(crate) enum OpKind {
    /// Install a plugin.
    Install,
    /// Update an installed plugin.
    Update,
    /// Remove an installed plugin.
    Remove,
}

impl OpKind {
    /// Audit actions of a successful and of a failed operation of this kind.
    pub(crate) fn audit_actions(self) -> (&'static str, &'static str) {
        match self {
            Self::Install => ("plugin.installed", "plugin.install_failed"),
            Self::Update => ("plugin.updated", "plugin.update_failed"),
            Self::Remove => ("plugin.removed", "plugin.remove_failed"),
        }
    }
}

/// Where an operation is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
#[schema(as = PluginOperationStatus)]
pub(crate) enum OpStatus {
    /// Waiting for another plugin operation to finish.
    Queued,
    /// Running.
    Running,
    /// Finished successfully.
    Succeeded,
    /// Finished with an error.
    Failed,
}

/// One progress event of an operation; the server-sent event of
/// `GET /v1/marketplace/operations/{id}/events` is named after `type`.
#[derive(Debug, Clone, PartialEq, Serialize, utoipa::ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
#[schema(as = PluginOperationEvent)]
pub(crate) enum OpEvent {
    /// A step began.
    StepStarted {
        /// Step label.
        step: String,
    },
    /// A step finished.
    StepCompleted {
        /// Step label.
        step: String,
        /// What the step produced; may be empty.
        detail: String,
    },
    /// A step failed.
    StepFailed {
        /// Step label.
        step: String,
        /// Why.
        error: String,
    },
    /// A source build compiled `done` of `total` units (`total` 0 when unknown).
    BuildProgress {
        /// Units compiled.
        done: usize,
        /// Units to compile; 0 when unknown.
        total: usize,
        /// What is being built.
        label: String,
    },
    /// A line of build tool output.
    BuildOutput {
        /// The line.
        line: String,
    },
    /// Bytes of a download arrived; sent per MiB and at the end.
    DownloadProgress {
        /// Bytes received.
        done: u64,
        /// Bytes expected, when known.
        total: Option<u64>,
        /// What is being downloaded.
        label: String,
    },
    /// The operation ended; always the last event.
    Finished {
        /// `succeeded` or `failed`.
        status: OpStatus,
        /// Why it failed.
        error: Option<String>,
        /// Version installed, updated to, or removed.
        version: Option<String>,
    },
}

impl OpEvent {
    /// The event's server-sent event name: its `type`.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::StepStarted { .. } => "step_started",
            Self::StepCompleted { .. } => "step_completed",
            Self::StepFailed { .. } => "step_failed",
            Self::BuildProgress { .. } => "build_progress",
            Self::BuildOutput { .. } => "build_output",
            Self::DownloadProgress { .. } => "download_progress",
            Self::Finished { .. } => "finished",
        }
    }
}

/// A plugin operation.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = PluginOperation)]
pub(crate) struct OperationDto {
    /// Operation ID.
    id: Uuid,
    /// What the operation does.
    kind: OpKind,
    /// Plugin specifier or name the operation was asked for.
    plugin: String,
    /// Where the operation is.
    status: OpStatus,
    /// Why it failed.
    error: Option<String>,
    /// Version installed, updated to, or removed, once finished.
    version: Option<String>,
    /// Username of who started it.
    requested_by: String,
    /// When it was accepted (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    started_at: OffsetDateTime,
    /// When it finished (RFC 3339).
    #[serde(with = "time::serde::rfc3339::option")]
    finished_at: Option<OffsetDateTime>,
    /// Its events so far, oldest first; empty in lists.
    events: Vec<OpEvent>,
}

/// The mutable part of an [`Op`].
#[derive(Debug)]
struct OpState {
    status: OpStatus,
    error: Option<String>,
    version: Option<String>,
    finished_at: Option<OffsetDateTime>,
    events: VecDeque<OpEvent>,
    /// Bytes of the current download last reported.
    reported_download: u64,
}

/// One plugin operation.
#[derive(Debug)]
pub(crate) struct Op {
    id: Uuid,
    kind: OpKind,
    plugin: String,
    requested_by: String,
    started_at: OffsetDateTime,
    state: Mutex<OpState>,
    live: broadcast::Sender<OpEvent>,
}

impl Op {
    fn lock(&self) -> MutexGuard<'_, OpState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Operation ID.
    pub(crate) fn id(&self) -> Uuid {
        self.id
    }

    /// Plugin specifier or name the operation was asked for.
    pub(crate) fn plugin(&self) -> &str {
        &self.plugin
    }

    /// What the operation does.
    pub(crate) fn kind(&self) -> OpKind {
        self.kind
    }

    /// Whether the operation is still queued or running.
    pub(crate) fn is_active(&self) -> bool {
        matches!(self.lock().status, OpStatus::Queued | OpStatus::Running)
    }

    /// Record `event` for replay and send it to live listeners. Beyond
    /// [`MAX_EVENTS`], the oldest build output line is dropped first.
    pub(crate) fn emit(&self, event: OpEvent) {
        let mut state = self.lock();
        state.events.push_back(event.clone());
        if state.events.len() > MAX_EVENTS {
            let oldest_output = state
                .events
                .iter()
                .position(|e| matches!(e, OpEvent::BuildOutput { .. }));
            match oldest_output {
                Some(i) => {
                    state.events.remove(i);
                }
                None => {
                    state.events.pop_front();
                }
            }
        }
        // Sent under the lock, so `subscribe` sees each event exactly once.
        // No listener is not an error.
        let _ = self.live.send(event);
    }

    /// The operation got the install lock and runs.
    pub(crate) fn set_running(&self) {
        self.lock().status = OpStatus::Running;
    }

    /// End the operation with `result` (the version, or why it failed) and
    /// emit [`OpEvent::Finished`].
    pub(crate) fn finish(&self, result: Result<Option<String>, String>) {
        let (status, version, error) = match result {
            Ok(version) => (OpStatus::Succeeded, version, None),
            Err(error) => (OpStatus::Failed, None, Some(error)),
        };
        {
            let mut state = self.lock();
            state.status = status;
            state.version.clone_from(&version);
            state.error.clone_from(&error);
            state.finished_at = Some(OffsetDateTime::now_utc());
        }
        self.emit(OpEvent::Finished {
            status,
            error,
            version,
        });
    }

    /// The events so far and a receiver of every later one.
    pub(crate) fn subscribe(&self) -> (Vec<OpEvent>, broadcast::Receiver<OpEvent>) {
        let state = self.lock();
        (
            state.events.iter().cloned().collect(),
            self.live.subscribe(),
        )
    }

    /// The operation as returned by the API, without its events.
    pub(crate) fn dto(&self) -> OperationDto {
        self.to_dto(None)
    }

    /// The operation as returned by the API, with its events so far.
    pub(crate) fn dto_with_events(&self) -> OperationDto {
        let events = self.lock().events.iter().cloned().collect();
        self.to_dto(Some(events))
    }

    fn to_dto(&self, events: Option<Vec<OpEvent>>) -> OperationDto {
        let state = self.lock();
        OperationDto {
            id: self.id,
            kind: self.kind,
            plugin: self.plugin.clone(),
            status: state.status,
            error: state.error.clone(),
            version: state.version.clone(),
            requested_by: self.requested_by.clone(),
            started_at: self.started_at,
            finished_at: state.finished_at,
            events: events.unwrap_or_default(),
        }
    }
}

/// The plugin operations the daemon knows about, newest first.
#[derive(Debug, Default)]
pub(crate) struct Ops {
    ops: Mutex<VecDeque<Arc<Op>>>,
}

impl Ops {
    fn lock(&self) -> MutexGuard<'_, VecDeque<Arc<Op>>> {
        self.ops.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Accept a new operation on `plugin`, queued.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Conflict`] while another operation on `plugin` is
    /// queued or running.
    pub(crate) fn start(
        &self,
        kind: OpKind,
        plugin: &str,
        requested_by: &str,
    ) -> Result<Arc<Op>, Error> {
        let mut ops = self.lock();
        if ops.iter().any(|op| op.plugin == plugin && op.is_active()) {
            return Err(Error::Conflict(format!(
                "another operation on '{plugin}' is in progress"
            )));
        }
        let op = Arc::new(Op {
            id: Uuid::new_v4(),
            kind,
            plugin: plugin.to_owned(),
            requested_by: requested_by.to_owned(),
            started_at: OffsetDateTime::now_utc(),
            state: Mutex::new(OpState {
                status: OpStatus::Queued,
                error: None,
                version: None,
                finished_at: None,
                events: VecDeque::new(),
                reported_download: 0,
            }),
            live: broadcast::channel(CHANNEL_CAPACITY).0,
        });
        ops.push_front(Arc::clone(&op));
        while ops.len() > MAX_OPERATIONS {
            let Some(oldest_finished) = ops.iter().rposition(|op| !op.is_active()) else {
                break;
            };
            ops.remove(oldest_finished);
        }
        Ok(op)
    }

    /// The operation `id`.
    pub(crate) fn get(&self, id: Uuid) -> Option<Arc<Op>> {
        self.lock().iter().find(|op| op.id == id).map(Arc::clone)
    }

    /// Every known operation, newest first.
    pub(crate) fn list(&self) -> Vec<Arc<Op>> {
        self.lock().iter().map(Arc::clone).collect()
    }
}

/// Reports install progress as events of an operation.
#[derive(Debug)]
pub(crate) struct OpObserver(pub(crate) Arc<Op>);

impl ProgressObserver for OpObserver {
    fn step_started(&self, step: &str) {
        self.0.emit(OpEvent::StepStarted {
            step: step.to_owned(),
        });
    }

    fn step_completed(&self, step: &str, detail: &str) {
        self.0.emit(OpEvent::StepCompleted {
            step: step.to_owned(),
            detail: detail.to_owned(),
        });
    }

    fn step_failed(&self, step: &str, error: &str) {
        self.0.emit(OpEvent::StepFailed {
            step: step.to_owned(),
            error: error.to_owned(),
        });
    }

    fn build_progress(&self, compiled: usize, total: usize, crate_name: &str) {
        self.0.emit(OpEvent::BuildProgress {
            done: compiled,
            total,
            label: crate_name.to_owned(),
        });
    }

    fn build_output(&self, line: &str) {
        self.0.emit(OpEvent::BuildOutput {
            line: line.to_owned(),
        });
    }

    fn download_progress(&self, done: u64, total: Option<u64>, label: &str) {
        {
            let mut state = self.0.lock();
            // A smaller count starts another download.
            if done < state.reported_download {
                state.reported_download = 0;
            }
            let advanced = done - state.reported_download >= DOWNLOAD_STEP;
            if !advanced && total != Some(done) {
                return;
            }
            state.reported_download = done;
        }
        self.0.emit(OpEvent::DownloadProgress {
            done,
            total,
            label: label.to_owned(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(n: usize) -> OpEvent {
        OpEvent::BuildOutput {
            line: n.to_string(),
        }
    }

    #[test]
    fn one_active_operation_per_plugin() {
        let ops = Ops::default();
        let first = ops.start(OpKind::Install, "yara", "admin").unwrap();
        assert!(matches!(
            ops.start(OpKind::Update, "yara", "admin"),
            Err(Error::Conflict(_))
        ));
        first.set_running();
        assert!(matches!(
            ops.start(OpKind::Remove, "yara", "admin"),
            Err(Error::Conflict(_))
        ));
        let other = ops.start(OpKind::Install, "other", "admin").unwrap();

        first.finish(Ok(Some("1.0.0".into())));
        let again = ops.start(OpKind::Update, "yara", "admin").unwrap();
        let listed: Vec<Uuid> = ops.list().iter().map(|op| op.id()).collect();
        assert_eq!(listed, [again.id(), other.id(), first.id()], "newest first");
        assert_eq!(
            ops.get(first.id()).unwrap().dto().status,
            OpStatus::Succeeded
        );
        assert!(ops.get(Uuid::new_v4()).is_none());
    }

    #[test]
    fn finished_operations_beyond_the_cap_are_forgotten() {
        let ops = Ops::default();
        let running = ops.start(OpKind::Install, "running", "admin").unwrap();
        for i in 0..MAX_OPERATIONS {
            let op = ops
                .start(OpKind::Install, &format!("p{i}"), "admin")
                .unwrap();
            op.finish(Err("failed".into()));
        }
        assert_eq!(ops.list().len(), MAX_OPERATIONS);
        assert!(
            ops.get(running.id()).is_some(),
            "a running operation is kept"
        );
    }

    #[tokio::test]
    async fn subscribers_get_the_past_then_the_live_events_in_order() {
        let ops = Ops::default();
        let op = ops.start(OpKind::Install, "p", "admin").unwrap();
        let observer = OpObserver(Arc::clone(&op));
        observer.step_started("Downloading asset");
        let (past, mut live) = op.subscribe();
        assert_eq!(
            past,
            [OpEvent::StepStarted {
                step: "Downloading asset".into()
            }]
        );
        observer.step_completed("Downloading asset", "1.0 MB");
        op.finish(Ok(Some("0.1.0".into())));
        assert_eq!(
            live.recv().await.unwrap(),
            OpEvent::StepCompleted {
                step: "Downloading asset".into(),
                detail: "1.0 MB".into()
            }
        );
        assert_eq!(
            live.recv().await.unwrap(),
            OpEvent::Finished {
                status: OpStatus::Succeeded,
                error: None,
                version: Some("0.1.0".into())
            }
        );
        let dto = op.dto_with_events();
        assert_eq!(dto.events.len(), 3);
        assert!(dto.finished_at.is_some());
        assert_eq!(op.dto().events, []);
    }

    #[test]
    fn the_event_buffer_drops_build_output_first() {
        let ops = Ops::default();
        let op = ops.start(OpKind::Install, "p", "admin").unwrap();
        op.emit(OpEvent::StepStarted {
            step: "Building".into(),
        });
        for i in 0..MAX_EVENTS + 10 {
            op.emit(output(i));
        }
        let (events, _) = op.subscribe();
        assert_eq!(events.len(), MAX_EVENTS);
        assert_eq!(
            events[0],
            OpEvent::StepStarted {
                step: "Building".into()
            }
        );
        assert_eq!(events[1], output(11));

        // With no build output left to drop, the oldest event goes.
        let op = ops.start(OpKind::Install, "q", "admin").unwrap();
        for i in 0..=MAX_EVENTS {
            op.emit(OpEvent::StepStarted {
                step: i.to_string(),
            });
        }
        let (events, _) = op.subscribe();
        assert_eq!(events.len(), MAX_EVENTS);
        assert_eq!(events[0], OpEvent::StepStarted { step: "1".into() });
    }

    #[test]
    fn download_progress_is_throttled() {
        let ops = Ops::default();
        let op = ops.start(OpKind::Install, "p", "admin").unwrap();
        let observer = OpObserver(Arc::clone(&op));
        let total = Some(3 * DOWNLOAD_STEP);
        for done in (1..=3 * DOWNLOAD_STEP).step_by(64 * 1024) {
            observer.download_progress(done, total, "plugin archive");
        }
        observer.download_progress(3 * DOWNLOAD_STEP, total, "plugin archive");
        // A second download starts from zero again.
        observer.download_progress(DOWNLOAD_STEP, None, "other");
        let (events, _) = op.subscribe();
        let reported: Vec<u64> = events
            .iter()
            .map(|e| match e {
                OpEvent::DownloadProgress { done, .. } => *done,
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(
            reported,
            [
                DOWNLOAD_STEP + 1,
                2 * DOWNLOAD_STEP + 1,
                3 * DOWNLOAD_STEP,
                DOWNLOAD_STEP
            ]
        );
    }
}
