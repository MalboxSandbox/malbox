//! Hunts: YARA rules scanned over the files Malbox stores.
//!
//! A *run* scans every stored file its starter can see with one version of a
//! hunt's rules; a *livehunt* scans each newly stored file its owner can see
//! with the current version, and raises alerts. [`start`] runs both.
//!
//! Rules and files are hostile input, so compiling and scanning happen only in
//! worker processes, never in the daemon. A program that starts this service
//! with [`WorkerCommand::this_program`] must call [`worker_main`] when its
//! first argument is [`WORKER_ARG`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use malbox_config::HuntsConfig;
use malbox_database::PgPool;
use malbox_database::error::DatabaseError;
use malbox_database::repositories::hunts::{self, HuntRun, HuntRunStatus};
use malbox_utils::BlobStore;
use serde::Serialize;
use tokio::sync::{Notify, Semaphore, broadcast};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{error, info};
use uuid::Uuid;

mod live;
mod process;
mod protocol;
mod retro;
mod verdict;
mod worker;

pub use process::{WorkerCommand, WorkerFailure};
pub use protocol::{Diagnostic, RuleCheck, RuleInfo, RuleMatch, StringMatch};
pub use worker::{WORKER_ARG, worker_main};

use process::Worker;
use protocol::RuleSet;

/// Rule checks that may run at once; each has its own worker.
const CONCURRENT_CHECKS: usize = 2;
/// Events a subscriber may fall behind before it misses some.
const EVENT_CAPACITY: usize = 1024;

/// What the hunt service works with.
#[derive(Debug, Clone)]
pub struct HuntCore {
    /// Database pool.
    pub db: PgPool,
    /// Where stored files are read from.
    pub blobs: Arc<BlobStore>,
    /// Limits of runs and livehunts.
    pub settings: Arc<HuntsConfig>,
    /// How to start a scan worker.
    pub worker: WorkerCommand,
}

/// Why a hunt operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HuntError {
    /// A query failed.
    #[error(transparent)]
    Database(#[from] DatabaseError),
    /// The scan worker failed.
    #[error(transparent)]
    Worker(#[from] WorkerFailure),
}

/// A hunt run made progress or changed its status.
// Serialized inside `HuntEvent`, which adds `"kind": "hunt_run"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct HuntRunChanged {
    /// The run.
    pub run_id: i64,
    /// Its hunt.
    pub hunt_id: i64,
    /// Status after the change.
    pub status: HuntRunStatus,
    /// Files to scan; `null` until they are counted.
    pub files_total: Option<i64>,
    /// Files scanned so far.
    pub files_scanned: i64,
    /// Files skipped so far.
    pub files_skipped: i64,
    /// Matches so far, one per file and rule.
    pub matches: i64,
    /// User who started the run, the only one to be told.
    #[serde(skip)]
    pub user_id: Uuid,
}

impl From<&HuntRun> for HuntRunChanged {
    fn from(run: &HuntRun) -> Self {
        Self {
            run_id: run.id,
            hunt_id: run.hunt_id,
            status: run.status,
            files_total: run.files_total,
            files_scanned: run.files_scanned,
            files_skipped: run.files_skipped,
            matches: run.matches,
            user_id: run.started_by,
        }
    }
}

/// A livehunt matched a new file and raised an alert.
// Serialized inside `HuntEvent`, which adds `"kind": "alert"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct AlertRaised {
    /// The alert.
    pub alert_id: i64,
    /// Its hunt.
    pub hunt_id: i64,
    /// Name of the hunt.
    pub hunt_name: String,
    /// The hunt's owner, the only one to be told.
    #[serde(skip)]
    pub user_id: Uuid,
}

/// Something a user should hear about, published after it was stored.
/// Serialized with its kind in a `kind` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum HuntEvent {
    /// A run made progress or changed its status.
    HuntRun(HuntRunChanged),
    /// A livehunt raised an alert.
    Alert(AlertRaised),
}

impl HuntEvent {
    /// The event kind, as serialized in `kind`: `hunt_run` or `alert`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::HuntRun(_) => "hunt_run",
            Self::Alert(_) => "alert",
        }
    }

    /// The only user who may see the event.
    pub fn user_id(&self) -> Uuid {
        match self {
            Self::HuntRun(e) => e.user_id,
            Self::Alert(e) => e.user_id,
        }
    }
}

#[derive(Debug)]
struct Shared {
    core: HuntCore,
    /// Signaled when a run was queued.
    queued: Notify,
    events: broadcast::Sender<HuntEvent>,
    /// Cancels the runs being executed, by id.
    running: Mutex<HashMap<i64, CancellationToken>>,
    checks: Semaphore,
}

impl Shared {
    fn publish(&self, event: HuntEvent) {
        // An error only means that nobody listens.
        let _ = self.events.send(event);
    }

    fn publish_run(&self, run: &HuntRun) {
        self.publish(HuntEvent::HuntRun(run.into()));
    }

    fn running(&self) -> std::sync::MutexGuard<'_, HashMap<i64, CancellationToken>> {
        // Every critical section is a single map operation.
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Access to the hunt service. Cheap to clone.
#[derive(Debug, Clone)]
pub struct HuntHandle(Arc<Shared>);

impl HuntHandle {
    /// A handle without the loops that execute runs and livehunts, which
    /// [`start`] adds.
    pub fn new(core: HuntCore) -> Self {
        Self(Arc::new(Shared {
            core,
            queued: Notify::new(),
            events: broadcast::channel(EVENT_CAPACITY).0,
            running: Mutex::default(),
            checks: Semaphore::new(CONCURRENT_CHECKS),
        }))
    }

    /// Limits of runs and livehunts.
    pub fn settings(&self) -> &HuntsConfig {
        &self.0.core.settings
    }

    /// Compiles rules in a worker of their own and reports what it says about
    /// them. Waits while other checks run.
    ///
    /// # Errors
    ///
    /// Returns [`HuntError::Worker`] when the worker could not be started or
    /// broke over the rules.
    ///
    /// # Panics
    ///
    /// Never in practice: the semaphore of the checks is never closed.
    pub async fn check(&self, source: &str) -> Result<RuleCheck, HuntError> {
        let _permit = self
            .0
            .checks
            .acquire()
            .await
            .expect("the semaphore is never closed");
        let sets = vec![RuleSet {
            id: 0,
            source: source.to_owned(),
        }];
        let (_worker, loaded) =
            Worker::start(&self.0.core.worker, &self.0.core.settings, sets).await?;
        let set = loaded.into_iter().next();
        Ok(set
            .ok_or_else(|| WorkerFailure::Protocol("no answer about the rules".to_owned()))?
            .check)
    }

    /// Tells the service that a run was queued.
    pub fn wake(&self) {
        self.0.queued.notify_one();
    }

    /// Cancels a queued or running run; `None` when it already ended.
    ///
    /// # Errors
    ///
    /// Returns [`HuntError::Database`] when the query fails.
    pub async fn cancel_run(&self, id: i64) -> Result<Option<HuntRun>, HuntError> {
        let canceled = hunts::cancel_run(&self.0.core.db, id).await?;
        if let Some(run) = &canceled {
            // The stored status is what stops the run; the token only spares
            // it the file it is scanning.
            if let Some(token) = self.0.running().get(&id) {
                token.cancel();
            }
            self.0.publish_run(run);
        }
        Ok(canceled)
    }

    /// Every event from now on. Each is meant for its
    /// [`user_id`](HuntEvent::user_id) alone.
    pub fn subscribe(&self) -> broadcast::Receiver<HuntEvent> {
        self.0.events.subscribe()
    }
}

/// Starts executing runs and livehunts until `token` is canceled. Runs a
/// stopped daemon left unfinished are resumed. The returned task ends when
/// everything has stopped.
///
/// # Errors
///
/// Returns [`HuntError::Database`] when the unfinished runs cannot be queued.
pub async fn start(
    core: HuntCore,
    token: CancellationToken,
) -> Result<(HuntHandle, JoinHandle<()>), HuntError> {
    let resumed = hunts::recover_runs(&core.db).await?;
    if resumed > 0 {
        info!(runs = resumed, "Resuming interrupted hunt runs");
    }
    let handle = HuntHandle::new(core);
    let mut loops = JoinSet::new();
    for _ in 0..handle.settings().max_concurrent_runs {
        loops.spawn(retro::execute_runs(Arc::clone(&handle.0), token.clone()));
    }
    loops.spawn(live::scan_new_files(Arc::clone(&handle.0), token));
    let join = tokio::spawn(async move {
        while let Some(ended) = loops.join_next().await {
            if let Err(e) = ended {
                error!(error = %e, "Hunt task panicked");
            }
        }
    });
    Ok((handle, join))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_serialize_with_their_kind_and_without_the_user() {
        let alert = HuntEvent::Alert(AlertRaised {
            alert_id: 1,
            hunt_id: 2,
            hunt_name: "h".into(),
            user_id: Uuid::nil(),
        });
        assert_eq!(
            serde_json::to_value(&alert).unwrap(),
            serde_json::json!({"kind": "alert", "alert_id": 1, "hunt_id": 2, "hunt_name": "h"})
        );
        let run = HuntEvent::HuntRun(HuntRunChanged {
            run_id: 1,
            hunt_id: 2,
            status: HuntRunStatus::Running,
            files_total: None,
            files_scanned: 0,
            files_skipped: 0,
            matches: 0,
            user_id: Uuid::nil(),
        });
        let json = serde_json::to_value(&run).unwrap();
        assert_eq!(json["kind"], run.kind());
        assert_eq!(json["status"], "running");
        assert!(json.get("user_id").is_none());
    }
}
