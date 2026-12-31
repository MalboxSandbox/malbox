//! Livehunts: scans every newly stored file with the current rules of the
//! hunts whose owner can see it, and raises alerts.
//!
//! A database trigger queues the files. One stays queued until its results are
//! stored, in the transaction that takes it off the queue, so a restart or an
//! error never loses a file.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use malbox_auth::{Permission, permissions_of};
use malbox_database::Viewer;
use malbox_database::error::DatabaseError;
use malbox_database::repositories::hunts::{self, LiveFile, LiveHunt, LiveResult, LiveStop};
use malbox_utils::blob::StorageError;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::process::{ScanReply, Worker, WorkerFailure};
use crate::protocol::RuleSet;
use crate::verdict::{Verdict, is_too_large};
use crate::{AlertRaised, HuntEvent, Shared};

/// How often the empty queue is read.
const POLL: Duration = Duration::from_secs(2);
/// Files taken from the queue at once.
const BATCH: i64 = 64;
/// A worker without files to scan is stopped after this long.
const IDLE_WORKER: Duration = Duration::from_mins(5);
/// Pauses after an error grow from the first to the second.
const MIN_PAUSE: Duration = Duration::from_secs(1);
const MAX_PAUSE: Duration = Duration::from_mins(1);
/// A livehunt is stopped after this many files in a row that its rules could
/// not cope with.
const MAX_FAILURES_IN_A_ROW: u32 = 5;

/// Why the queue cannot be worked off right now.
#[derive(Debug, thiserror::Error)]
enum LiveError {
    #[error(transparent)]
    Database(#[from] DatabaseError),
    #[error(transparent)]
    Worker(#[from] WorkerFailure),
    #[error("cannot read a stored file: {0}")]
    Storage(StorageError),
}

/// What a look at the queue found.
enum Queue {
    Empty,
    HadFiles,
}

/// Works off the queue of new files until `shutdown` is canceled.
pub(crate) async fn scan_new_files(shared: Arc<Shared>, shutdown: CancellationToken) {
    let mut scanner = LiveScanner {
        shared,
        worker: None,
        used: Instant::now(),
        failures: HashMap::new(),
    };
    let mut error_pause = MIN_PAUSE;
    loop {
        // Dropping a step halfway is safe: a file is settled in one
        // transaction or stays queued.
        let step = tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            step = scanner.work_off_batch() => step,
        };
        let pause = match step {
            Ok(queue) => {
                error_pause = MIN_PAUSE;
                match queue {
                    Queue::HadFiles => Duration::ZERO,
                    Queue::Empty => POLL,
                }
            }
            Err(e) => {
                warn!(error = %e, retry_in = ?error_pause, "Livehunts interrupted");
                let pause = error_pause;
                error_pause = (error_pause * 2).min(MAX_PAUSE);
                pause
            }
        };
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(pause) => {}
        }
    }
}

/// A hunt that may scan, and whose files.
struct EligibleHunt {
    id: i64,
    version_id: i64,
    viewer: Viewer,
}

impl EligibleHunt {
    /// `None` when the owner lost the permission to hunt.
    fn new(hunt: &LiveHunt) -> Option<Self> {
        let permissions = permissions_of(hunt.owner_roles.iter().map(String::as_str));
        permissions.contains(Permission::HuntWrite).then(|| Self {
            id: hunt.hunt_id,
            version_id: hunt.version_id,
            viewer: if permissions.contains(Permission::TaskAll) {
                Viewer::All
            } else {
                Viewer::User(hunt.owner_id)
            },
        })
    }
}

/// A worker with one rule set per hunt version.
struct LoadedWorker {
    worker: Worker,
    /// In the order of the hunts; every one compiled.
    versions: Vec<i64>,
}

struct LiveScanner {
    shared: Arc<Shared>,
    worker: Option<LoadedWorker>,
    /// When the worker last had something to do.
    used: Instant,
    /// Files in a row that a version could not cope with.
    failures: HashMap<i64, u32>,
}

impl LiveScanner {
    async fn work_off_batch(&mut self) -> Result<Queue, LiveError> {
        let shared = Arc::clone(&self.shared);
        let db = &shared.core.db;
        // The files before the hunts: see `fetch_live_batch`.
        let files = hunts::fetch_live_batch(db, BATCH).await?;
        if files.is_empty() {
            if self.used.elapsed() >= IDLE_WORKER {
                self.worker = None;
            }
            return Ok(Queue::Empty);
        }
        let mut hunts: Vec<EligibleHunt> = hunts::fetch_live_hunts(db)
            .await?
            .iter()
            .filter_map(EligibleHunt::new)
            .collect();
        self.failures
            .retain(|version, _| hunts.iter().any(|h| h.version_id == *version));
        if hunts.is_empty() {
            self.worker = None;
            let ids: Vec<i64> = files.iter().map(|f| f.artifact_id).collect();
            hunts::discard_live_files(db, &ids).await?;
            return Ok(Queue::HadFiles);
        }
        for file in &files {
            self.settle(file, &mut hunts).await?;
        }
        self.used = Instant::now();
        Ok(Queue::HadFiles)
    }

    /// Scans one file for the hunts whose owner can see it and stores what
    /// they found. Hunts that had to be stopped are removed from `hunts`.
    async fn settle(
        &mut self,
        file: &LiveFile,
        hunts: &mut Vec<EligibleHunt>,
    ) -> Result<(), LiveError> {
        // Before choosing the hunts: it may stop some of them.
        if !hunts.is_empty() {
            self.ensure_worker(hunts).await?;
        }
        let seeing: Vec<(i64, i64)> = hunts
            .iter()
            .filter(|h| h.viewer.sees_task(file.visibility, file.owner_id))
            .map(|h| (h.id, h.version_id))
            .collect();
        let versions: Vec<i64> = seeing.iter().map(|(_, version)| *version).collect();
        let verdicts = self.scan(file, &versions, hunts).await?;

        let mut stopped = Vec::new();
        let mut results = Vec::with_capacity(seeing.len());
        for ((hunt_id, version_id), verdict) in seeing.into_iter().zip(verdicts) {
            if verdict.scan_problem().is_some() {
                let failures = self.failures.entry(version_id).or_default();
                *failures += 1;
                if *failures >= MAX_FAILURES_IN_A_ROW {
                    stopped.push((hunt_id, version_id));
                }
            } else {
                self.failures.remove(&version_id);
            }
            let (matches, skip) = verdict.into_rows(&file.sha256);
            results.push(LiveResult {
                hunt_id,
                version_id,
                matches,
                skip,
            });
        }

        let core = &self.shared.core;
        let limit = i64::from(core.settings.alert_limit_per_day);
        for alert in hunts::settle_live(&core.db, file, &results, limit).await? {
            self.shared.publish(HuntEvent::Alert(AlertRaised {
                alert_id: alert.alert_id,
                hunt_id: alert.hunt_id,
                hunt_name: alert.hunt_name,
                user_id: alert.user_id,
            }));
        }
        for (hunt_id, version_id) in stopped {
            self.stop(hunt_id, version_id, LiveStop::ScanFailures)
                .await?;
            hunts.retain(|h| h.id != hunt_id);
        }
        Ok(())
    }

    /// What becomes of a file for each of `versions`, in order. `hunts` are
    /// those the worker is loaded for.
    async fn scan(
        &mut self,
        file: &LiveFile,
        versions: &[i64],
        hunts: &mut Vec<EligibleHunt>,
    ) -> Result<Vec<Verdict>, LiveError> {
        let for_all = |verdict: Verdict| Ok(vec![verdict; versions.len()]);
        if versions.is_empty() {
            return Ok(Vec::new());
        }
        if is_too_large(file.size_bytes, &self.shared.core.settings) {
            return for_all(Verdict::TOO_LARGE);
        }
        let path: PathBuf = match self.shared.core.blobs.local_sample_path(&file.sha256).await {
            Ok(path) => path,
            Err(StorageError::NotFound(_)) => return for_all(Verdict::MISSING),
            Err(e) => return Err(LiveError::Storage(e)),
        };

        let mut verdicts: Vec<Verdict> = Vec::with_capacity(versions.len());
        while verdicts.len() < versions.len() {
            let loaded = self.ensure_worker(hunts).await?;
            match loaded.worker.scan(&path, &versions[verdicts.len()..]).await {
                ScanReply::Unreadable(error) => {
                    verdicts.resize(versions.len(), Verdict::unreadable(error));
                }
                ScanReply::Scanned { outcomes, failure } => {
                    verdicts.extend(outcomes.into_iter().map(Verdict::from));
                    if let Some(failure) = failure {
                        self.worker = None;
                        verdicts.push(Verdict::broke_worker(&failure));
                    }
                }
            }
        }
        Ok(verdicts)
    }

    /// The worker, started again unless it is loaded with the rules of
    /// exactly `hunts`. A hunt whose rules do not compile is stopped and
    /// removed from `hunts`.
    async fn ensure_worker(
        &mut self,
        hunts: &mut Vec<EligibleHunt>,
    ) -> Result<&mut LoadedWorker, LiveError> {
        let current = self
            .worker
            .take()
            .filter(|w| w.versions.iter().eq(hunts.iter().map(|h| &h.version_id)));
        let loaded = match current {
            Some(loaded) => loaded,
            None => self.start_worker(hunts).await?,
        };
        Ok(self.worker.insert(loaded))
    }

    async fn start_worker(&self, hunts: &mut Vec<EligibleHunt>) -> Result<LoadedWorker, LiveError> {
        let core = &self.shared.core;
        let mut sets = Vec::with_capacity(hunts.len());
        for hunt in &*hunts {
            // Missing when the hunt was deleted a moment ago.
            if let Some(version) = hunts::fetch_version(&core.db, hunt.version_id).await? {
                sets.push(RuleSet {
                    id: version.id,
                    source: version.source,
                });
            }
        }
        let (worker, loaded) = Worker::start(&core.worker, &core.settings, sets).await?;
        let mut versions = Vec::with_capacity(loaded.len());
        for set in loaded {
            if set.check.errors.is_empty() {
                versions.push(set.id);
            } else if let Some(hunt) = hunts.iter().find(|h| h.version_id == set.id) {
                self.stop(hunt.id, set.id, LiveStop::InvalidRules).await?;
            }
        }
        hunts.retain(|h| versions.contains(&h.version_id));
        Ok(LoadedWorker { worker, versions })
    }

    async fn stop(&self, hunt_id: i64, version_id: i64, reason: LiveStop) -> Result<(), LiveError> {
        warn!(hunt = hunt_id, reason = reason.as_str(), "Livehunt stopped");
        hunts::stop_live(&self.shared.core.db, hunt_id, version_id, reason).await?;
        Ok(())
    }
}
