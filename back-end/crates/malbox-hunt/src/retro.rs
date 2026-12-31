//! Executes runs: one version of a hunt's rules over the stored files its
//! starter can see.
//!
//! Files are settled in hash order, and the hash of the last one is stored
//! with the counters and results of all before it, so a run interrupted at any
//! point resumes without counting a file twice.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use malbox_database::error::DatabaseError;
use malbox_database::repositories::hunts::{
    self, CandidateFile, HuntRun, NewMatch, NewSkip, RunEnd,
};
use malbox_utils::blob::StorageError;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::process::{ScanReply, Worker, WorkerFailure};
use crate::protocol::RuleSet;
use crate::verdict::{Verdict, is_too_large};
use crate::{HuntEvent, HuntRunChanged, Shared};

/// How often an idle executor looks for queued runs without being woken.
const POLL: Duration = Duration::from_secs(5);
/// Pause before a failed query is repeated.
const DATABASE_RETRY: Duration = Duration::from_secs(5);
/// Files fetched at once.
const BATCH: i64 = 256;
/// Progress is stored at least this often while files are settled.
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(2);
/// Progress is also stored when this many matches are pending, which bounds
/// the memory they take.
const MAX_PENDING_MATCHES: usize = 1000;
/// Pauses before a file is fetched again from a store that does not answer.
const STORAGE_RETRIES: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(25),
];
/// A run fails after this many files in a row that could not be scanned: the
/// rules are at fault then, not the files.
const MAX_FAILURES_IN_A_ROW: u32 = 20;
/// Id of the only rule set of a run's worker.
const SET: i64 = 0;

/// Why a run stops before its last file.
enum Halt {
    /// It reached the match limit.
    Truncated,
    /// It cannot go on; holds the message for the user.
    Failed(String),
    /// A query failed.
    Database(DatabaseError),
    /// It was canceled or deleted, so there is nothing left to write.
    Gone,
    /// The daemon stops; the run is resumed when it starts again.
    Shutdown,
}

impl From<DatabaseError> for Halt {
    fn from(e: DatabaseError) -> Self {
        Self::Database(e)
    }
}

impl From<WorkerFailure> for Halt {
    fn from(failure: WorkerFailure) -> Self {
        Self::Failed(failure.to_string())
    }
}

/// Executes queued runs, one at a time, until `shutdown` is canceled.
pub(crate) async fn execute_runs(shared: Arc<Shared>, shutdown: CancellationToken) {
    while !shutdown.is_cancelled() {
        match hunts::claim_run(&shared.core.db).await {
            Ok(Some(run)) => execute(&shared, run, &shutdown).await,
            Ok(None) => {
                tokio::select! {
                    () = shutdown.cancelled() => {}
                    () = shared.queued.notified() => {}
                    () = tokio::time::sleep(POLL) => {}
                }
            }
            Err(e) => {
                warn!(error = %e, "Cannot look for queued hunt runs");
                tokio::select! {
                    () = shutdown.cancelled() => {}
                    () = tokio::time::sleep(DATABASE_RETRY) => {}
                }
            }
        }
    }
}

/// Executes a claimed run and stores how it ended.
async fn execute(shared: &Shared, run: HuntRun, shutdown: &CancellationToken) {
    let id = run.id;
    let canceled = CancellationToken::new();
    shared.running().insert(id, canceled.clone());
    let stops = Stops { canceled, shutdown };
    info!(run = id, hunt = run.hunt_id, "Hunt run started");
    shared.publish_run(&run);

    let mut scan = RunScan {
        shared,
        run,
        source: String::new(),
        worker: None,
        matches: Vec::new(),
        skips: Vec::new(),
        failures_in_a_row: 0,
        checkpointed: Instant::now(),
    };
    let mut result = scan.settle_files(&stops).await;
    if matches!(result, Err(Halt::Shutdown)) {
        // Best effort: files settled since the last checkpoint are otherwise
        // scanned again after the restart.
        if let Err(Halt::Database(e)) = scan.checkpoint().await {
            warn!(run = id, error = %e, "Progress of an interrupted hunt run not stored");
        }
        result = Err(Halt::Gone);
    }
    drop(scan);
    shared.running().remove(&id);

    let failed;
    let end = match result {
        Ok(()) => RunEnd::Completed,
        Err(Halt::Truncated) => RunEnd::Truncated,
        Err(Halt::Failed(message)) => {
            failed = message;
            RunEnd::Failed(&failed)
        }
        Err(Halt::Database(e)) => {
            error!(run = id, error = %e, "Hunt run stopped by a database error");
            RunEnd::Failed("database error")
        }
        Err(Halt::Gone | Halt::Shutdown) => return,
    };
    finish(shared, id, end, shutdown).await;
}

/// Stores the end of a run, trying until the database takes it.
async fn finish(shared: &Shared, id: i64, end: RunEnd<'_>, shutdown: &CancellationToken) {
    loop {
        match hunts::finish_run(&shared.core.db, id, end).await {
            Ok(Some(run)) => {
                info!(
                    run = id,
                    status = ?run.status,
                    scanned = run.files_scanned,
                    skipped = run.files_skipped,
                    matches = run.matches,
                    "Hunt run ended"
                );
                shared.publish_run(&run);
                return;
            }
            // Canceled or deleted in the meantime.
            Ok(None) => return,
            Err(e) => warn!(run = id, error = %e, "End of a hunt run not stored; retrying"),
        }
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(DATABASE_RETRY) => {}
        }
    }
}

/// What can stop a run from outside.
struct Stops<'a> {
    canceled: CancellationToken,
    shutdown: &'a CancellationToken,
}

impl Stops<'_> {
    /// Runs `step`, dropping it when the run has to stop. Only for steps that
    /// leave nothing half recorded.
    async fn interrupt<T>(&self, step: impl Future<Output = Result<T, Halt>>) -> Result<T, Halt> {
        tokio::select! {
            biased;
            () = self.canceled.cancelled() => Err(Halt::Gone),
            () = self.shutdown.cancelled() => Err(Halt::Shutdown),
            result = step => result,
        }
    }
}

/// A run being executed.
struct RunScan<'a> {
    shared: &'a Shared,
    /// Cursor and counters are ahead of the stored ones by the pending rows.
    run: HuntRun,
    source: String,
    /// `None` after it broke.
    worker: Option<Worker>,
    /// Pending rows, stored by the next checkpoint.
    matches: Vec<NewMatch>,
    skips: Vec<NewSkip>,
    failures_in_a_row: u32,
    checkpointed: Instant,
}

impl RunScan<'_> {
    /// Settles every file after the run's cursor.
    async fn settle_files(&mut self, stops: &Stops<'_>) -> Result<(), Halt> {
        let db = &self.shared.core.db;
        if self.run.files_total.is_none() {
            let totals = hunts::set_run_totals(db, &self.run).await?;
            self.run.files_total = Some(totals.files);
            self.run.bytes_total = Some(totals.bytes);
            self.shared.publish_run(&self.run);
        }
        self.source = hunts::fetch_version(db, self.run.version_id)
            .await?
            .ok_or(Halt::Gone)?
            .source;
        // Ahead of the first file, so that broken rules fail an empty run too.
        self.worker = Some(stops.interrupt(self.start_worker()).await?);

        loop {
            let files = hunts::fetch_run_batch(db, &self.run, BATCH).await?;
            if files.is_empty() {
                return Ok(());
            }
            for file in files {
                let verdict = stops.interrupt(self.scan(&file)).await?;
                self.settle(file, verdict).await?;
            }
            self.checkpoint().await?;
        }
    }

    async fn start_worker(&self) -> Result<Worker, Halt> {
        let core = &self.shared.core;
        let sets = vec![RuleSet {
            id: SET,
            source: self.source.clone(),
        }];
        let (worker, loaded) = Worker::start(&core.worker, &core.settings, sets).await?;
        match loaded.iter().find_map(|set| set.check.errors.first()) {
            Some(e) => Err(Halt::Failed(format!(
                "the rules no longer compile: {}",
                e.title
            ))),
            None => Ok(worker),
        }
    }

    /// Finds out what becomes of a file, without recording it.
    async fn scan(&mut self, file: &CandidateFile) -> Result<Verdict, Halt> {
        if is_too_large(file.size_bytes, &self.shared.core.settings) {
            return Ok(Verdict::TOO_LARGE);
        }
        let Some(path) = self.local_path(&file.sha256).await? else {
            return Ok(Verdict::MISSING);
        };
        let mut worker = match self.worker.take() {
            Some(worker) => worker,
            None => self.start_worker().await?,
        };
        let verdict = match worker.scan(&path, &[SET]).await {
            ScanReply::Unreadable(error) => Verdict::unreadable(error),
            ScanReply::Scanned {
                failure: Some(failure),
                ..
            } => return Ok(Verdict::broke_worker(&failure)),
            ScanReply::Scanned {
                mut outcomes,
                failure: None,
            } => outcomes
                .pop()
                .expect("a scan without a failure has an outcome for its set")
                .into(),
        };
        self.worker = Some(worker);
        Ok(verdict)
    }

    /// A local copy of a stored file, `None` when it is not stored anymore.
    async fn local_path(&self, sha256: &str) -> Result<Option<PathBuf>, Halt> {
        let mut pauses = STORAGE_RETRIES.iter();
        loop {
            let e = match self.shared.core.blobs.local_sample_path(sha256).await {
                Ok(path) => return Ok(Some(path)),
                Err(StorageError::NotFound(_)) => return Ok(None),
                Err(e) => e,
            };
            let Some(pause) = pauses.next() else {
                return Err(Halt::Failed(format!("cannot read stored files: {e}")));
            };
            warn!(run = self.run.id, error = %e, "Cannot read a stored file; retrying");
            tokio::time::sleep(*pause).await;
        }
    }

    /// Records the verdict about a file, and stops the run at its limits.
    async fn settle(&mut self, file: CandidateFile, verdict: Verdict) -> Result<(), Halt> {
        let run = &mut self.run;
        match &verdict {
            Verdict::Scanned(matches) => {
                run.files_scanned += 1;
                run.bytes_scanned += file.size_bytes;
                run.matches += i64::try_from(matches.len()).unwrap_or(i64::MAX);
            }
            Verdict::Skipped { .. } => run.files_skipped += 1,
        }
        let mut give_up = None;
        if let Some(problem) = verdict.scan_problem() {
            self.failures_in_a_row += 1;
            if self.failures_in_a_row >= MAX_FAILURES_IN_A_ROW {
                give_up = Some(format!(
                    "stopped after {MAX_FAILURES_IN_A_ROW} files in a row could not be scanned: \
                     {problem}"
                ));
            }
        } else {
            self.failures_in_a_row = 0;
        }
        let (matches, skip) = verdict.into_rows(&file.sha256);
        run.cursor_sha256 = Some(file.sha256);
        self.matches.extend(matches);
        self.skips.extend(skip);

        let truncated =
            self.run.matches >= i64::from(self.shared.core.settings.max_matches_per_run);
        if truncated
            || give_up.is_some()
            || self.matches.len() >= MAX_PENDING_MATCHES
            || self.checkpointed.elapsed() >= CHECKPOINT_INTERVAL
        {
            self.checkpoint().await?;
        }
        if let Some(message) = give_up {
            return Err(Halt::Failed(message));
        }
        if truncated {
            return Err(Halt::Truncated);
        }
        Ok(())
    }

    /// Stores everything settled so far.
    async fn checkpoint(&mut self) -> Result<(), Halt> {
        let stored =
            hunts::checkpoint_run(&self.shared.core.db, &self.run, &self.matches, &self.skips)
                .await?;
        if !stored {
            return Err(Halt::Gone);
        }
        self.matches.clear();
        self.skips.clear();
        self.checkpointed = Instant::now();
        self.shared
            .publish(HuntEvent::HuntRun(HuntRunChanged::from(&self.run)));
        Ok(())
    }
}
