//! Live analysis events for UI subscribers.
//!
//! Task, artifact and job state changes are published right after the
//! database write that made them, so a client that refetches on an event sees
//! the new state. Plugin progress is throttled per job and plugin, and the latest
//! update of every plugin of a running job is kept in memory for clients that
//! connect mid-run.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use malbox_database::repositories::artifacts::TaskArtifact;
use malbox_database::repositories::jobs::Job;
use malbox_database::repositories::tasks::TaskState;
use malbox_plugin_manager::manager::handle::{ProgressSink, TaskProgress};
use serde::Serialize;
use tokio::sync::{Notify, broadcast};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Events buffered per subscriber before it lags and must resync.
const CHANNEL_CAPACITY: usize = 1024;
/// Minimum spacing of progress events of one plugin of a job (at most 4 per second).
pub(crate) const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);
/// Longest progress message kept, in bytes; longer ones are cut on a char boundary.
pub(crate) const MAX_PROGRESS_MESSAGE: usize = 512;

/// A task's status changed: it started, finished, or was reopened by a rescan.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct TaskChanged {
    /// Task id.
    pub task_id: i32,
    /// New task status: `pending`, `running`, `completed`, `failed` or `canceled`.
    pub status: String,
}

/// An artifact's state changed.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct ArtifactChanged {
    /// Task the artifact belongs to.
    pub task_id: i32,
    /// Artifact id.
    pub artifact_id: i64,
    /// New artifact state: `stored`, `dropped`, `pending`, `running`, `done` or `canceled`.
    pub state: String,
    /// Which limit prevented analysis (`too_large`, `max_depth`, `max_artifacts`
    /// or `max_total_bytes`), or `discarded` (blob not stored because an
    /// artifact rule discards it); `null` when no limit applied.
    pub drop_reason: Option<String>,
    /// What canceled the artifact (`user`, `parent_canceled`, `task_canceled`,
    /// `task_deadline` or `artifact_deadline`); `null` unless it was canceled.
    pub canceled_by: Option<String>,
}

/// A job's state changed, including a retry moving it back to `ready`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct JobChanged {
    /// Task the job belongs to.
    pub task_id: i32,
    /// Job id.
    pub job_id: i64,
    /// Artifact the job analyses.
    pub artifact_id: i64,
    /// Plugin (analyzer) that runs the job.
    pub plugin: String,
    /// New job state: `blocked`, `ready`, `running`, `completed`, `failed`,
    /// `skipped`, `cached` or `canceled`.
    pub state: String,
    /// Attempts started so far.
    pub attempt: i16,
    /// Failure category (`recoverable`, `nonrecoverable`, `timeout` or
    /// `machine_lost`) when the job failed or is retrying after a failure;
    /// `null` otherwise.
    pub error_class: Option<String>,
}

/// Progress a plugin reported for a running job.
#[derive(Debug, Clone, Serialize, PartialEq, utoipa::ToSchema)]
pub struct JobProgress {
    /// Task the job belongs to.
    pub task_id: i32,
    /// Job id.
    pub job_id: i64,
    /// Plugin that reported the progress; for detonations, the guest plugin.
    pub plugin: String,
    /// Completion fraction from `0.0` to `1.0`.
    #[schema(minimum = 0.0, maximum = 1.0)]
    pub progress: f64,
    /// Status message the plugin attached, at most 512 bytes.
    pub message: String,
}

/// An indicator seen in a task got a worse verdict after the task's analysis.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct IndicatorChanged {
    /// A task the indicator was seen in.
    pub task_id: i32,
    /// Indicator id.
    pub indicator_id: i64,
    /// Indicator kind wire name, e.g. `network.domain`.
    pub indicator_kind: String,
    /// Indicator value.
    pub value: String,
    /// Previous verdict: `clean`, `unknown`, `suspicious` or `malicious`;
    /// `null` when it had none.
    pub from: Option<String>,
    /// New verdict: `suspicious` or `malicious`.
    pub to: String,
}

/// One live event. Serialized with its kind in a `kind` field.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum LiveEvent {
    /// A task's status changed.
    Task(TaskChanged),
    /// An artifact's state changed.
    Artifact(ArtifactChanged),
    /// A job's state changed.
    Job(JobChanged),
    /// A running job reported progress.
    Progress(JobProgress),
    /// An indicator seen in a task got a worse verdict.
    Indicator(IndicatorChanged),
}

impl LiveEvent {
    /// The event kind, as serialized in `kind`: `task`, `artifact`, `job`,
    /// `progress` or `indicator`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Task(_) => "task",
            Self::Artifact(_) => "artifact",
            Self::Job(_) => "job",
            Self::Progress(_) => "progress",
            Self::Indicator(_) => "indicator",
        }
    }

    /// Task the event belongs to.
    pub fn task_id(&self) -> i32 {
        match self {
            Self::Task(e) => e.task_id,
            Self::Artifact(e) => e.task_id,
            Self::Job(e) => e.task_id,
            Self::Progress(e) => e.task_id,
            Self::Indicator(e) => e.task_id,
        }
    }

    /// Whether the event describes a whole task (as opposed to one of its
    /// artifacts or jobs).
    pub fn is_task_level(&self) -> bool {
        matches!(self, Self::Task(_))
    }

    pub(crate) fn task(task_id: i32, status: TaskState) -> Self {
        Self::Task(TaskChanged {
            task_id,
            status: status.as_str().to_string(),
        })
    }

    pub(crate) fn artifact(a: &TaskArtifact) -> Self {
        Self::Artifact(ArtifactChanged {
            task_id: a.task_id,
            artifact_id: a.id,
            state: a.state.clone(),
            drop_reason: a.drop_reason.clone(),
            canceled_by: a.canceled_by.clone(),
        })
    }

    /// A job event for the state in `job`.
    pub(crate) fn job(job: &Job) -> Self {
        Self::job_state(job, &job.state, job.error_class.as_deref())
    }

    /// A job event for `job` moved to `state`.
    pub(crate) fn job_state(job: &Job, state: &str, error_class: Option<&str>) -> Self {
        Self::Job(JobChanged {
            task_id: job.task_id,
            job_id: job.id,
            artifact_id: job.artifact_id,
            plugin: job.analyzer.clone(),
            state: state.to_string(),
            attempt: job.attempts,
            error_class: error_class.map(str::to_string),
        })
    }
}

struct ProgressEntry {
    latest: JobProgress,
    sent_at: Instant,
    /// `latest` was throttled and still has to be sent.
    pending: bool,
}

/// Progress of one running job, per reporting plugin.
struct JobSlot {
    task_id: i32,
    plugins: HashMap<String, ProgressEntry>,
}

/// Latest progress per running job and plugin plus the per-plugin throttle.
/// Only jobs announced with [`track`](Self::track) accept updates.
#[derive(Default)]
struct ProgressTable {
    jobs: HashMap<i64, JobSlot>,
}

impl ProgressTable {
    /// Start accepting progress of a job that entered `running`.
    fn track(&mut self, task_id: i32, job_id: i64) {
        self.jobs.entry(job_id).or_insert_with(|| JobSlot {
            task_id,
            plugins: HashMap::new(),
        });
    }

    /// Record an update; returns it when it should be sent now. A throttled
    /// update is kept and sent by [`take_due`](Self::take_due) once the
    /// interval has passed, unless a newer one replaces it first. The final
    /// update (`1.0`) is never throttled. Updates of untracked jobs are dropped.
    fn offer(&mut self, p: JobProgress, now: Instant) -> Option<JobProgress> {
        let slot = self.jobs.get_mut(&p.job_id)?;
        if let Some(e) = slot.plugins.get_mut(&p.plugin) {
            let send =
                p.progress >= 1.0 || now.saturating_duration_since(e.sent_at) >= PROGRESS_INTERVAL;
            e.latest = p;
            e.pending = !send;
            if send {
                e.sent_at = now;
                Some(e.latest.clone())
            } else {
                None
            }
        } else {
            slot.plugins.insert(
                p.plugin.clone(),
                ProgressEntry {
                    latest: p.clone(),
                    sent_at: now,
                    pending: false,
                },
            );
            Some(p)
        }
    }

    fn entries(&self) -> impl Iterator<Item = &ProgressEntry> {
        self.jobs.values().flat_map(|s| s.plugins.values())
    }

    /// When the earliest throttled update becomes due.
    fn next_due(&self) -> Option<Instant> {
        self.entries()
            .filter(|e| e.pending)
            .map(|e| e.sent_at + PROGRESS_INTERVAL)
            .min()
    }

    /// Throttled updates whose interval has passed, marked sent.
    fn take_due(&mut self, now: Instant) -> Vec<JobProgress> {
        self.jobs
            .values_mut()
            .flat_map(|s| s.plugins.values_mut())
            .filter(|e| e.pending && e.sent_at + PROGRESS_INTERVAL <= now)
            .map(|e| {
                e.pending = false;
                e.sent_at = now;
                e.latest.clone()
            })
            .collect()
    }

    /// Drop a job and the progress of all its plugins.
    fn remove(&mut self, job_id: i64) {
        self.jobs.remove(&job_id);
    }

    /// Latest progress of each job of a task, sorted by plugin. Jobs without
    /// any update are absent.
    fn for_task(&self, task_id: i32) -> HashMap<i64, Vec<JobProgress>> {
        self.jobs
            .iter()
            .filter(|(_, s)| s.task_id == task_id && !s.plugins.is_empty())
            .map(|(id, s)| {
                let mut list: Vec<JobProgress> =
                    s.plugins.values().map(|e| e.latest.clone()).collect();
                list.sort_by(|a, b| a.plugin.cmp(&b.plugin));
                (*id, list)
            })
            .collect()
    }
}

/// `message` cut to at most [`MAX_PROGRESS_MESSAGE`] bytes on a char boundary.
fn truncate_message(mut message: String) -> String {
    if message.len() > MAX_PROGRESS_MESSAGE {
        let mut end = MAX_PROGRESS_MESSAGE;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
    }
    message
}

/// The orchestrator's live event bus.
pub(crate) struct LiveEvents {
    tx: broadcast::Sender<LiveEvent>,
    progress: Mutex<ProgressTable>,
    /// Wakes the flusher when an update was throttled.
    flush: Notify,
}

impl LiveEvents {
    pub(crate) fn new() -> Self {
        Self {
            tx: broadcast::Sender::new(CHANNEL_CAPACITY),
            progress: Mutex::default(),
            flush: Notify::new(),
        }
    }

    fn table(&self) -> MutexGuard<'_, ProgressTable> {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<LiveEvent> {
        self.tx.subscribe()
    }

    /// Publish a state change. Call only after the change is persisted.
    /// A job entering `running` starts accepting progress; leaving it drops
    /// its in-memory progress.
    pub(crate) fn publish(&self, event: LiveEvent) {
        let mut table = self.table();
        if let LiveEvent::Job(j) = &event {
            if j.state == "running" {
                table.track(j.task_id, j.job_id);
            } else {
                table.remove(j.job_id);
            }
        }
        // Sent under the table lock so progress never follows the job's
        // terminal event. Fails only when nobody is subscribed.
        let _ = self.tx.send(event);
    }

    /// Stop accepting progress of a job whose run ended, whether or not its
    /// final state could be published.
    pub(crate) fn forget_job(&self, job_id: i64) {
        self.table().remove(job_id);
    }

    /// Record a running job's progress and publish it, throttled per job and
    /// plugin. Updates of jobs not running are dropped. Safe to call from any
    /// thread, including non-runtime ones.
    pub(crate) fn report_progress(&self, p: JobProgress) {
        let mut table = self.table();
        match table.offer(p, Instant::now()) {
            Some(p) => {
                let _ = self.tx.send(LiveEvent::Progress(p));
            }
            None => self.flush.notify_one(),
        }
    }

    /// Latest progress of each running job of a task, by job id, one entry
    /// per plugin sorted by plugin name.
    pub(crate) fn task_progress(&self, task_id: i32) -> HashMap<i64, Vec<JobProgress>> {
        self.table().for_task(task_id)
    }

    /// Send throttled progress updates once their interval passes, until `token` fires.
    pub(crate) async fn run_flusher(self: Arc<Self>, token: CancellationToken) {
        loop {
            let next = self.table().next_due();
            let due = async {
                match next {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = token.cancelled() => return,
                () = self.flush.notified() => {}
                () = due => {}
            }
            let mut table = self.table();
            for p in table.take_due(Instant::now()) {
                let _ = self.tx.send(LiveEvent::Progress(p));
            }
        }
    }
}

/// Forwards a running job's plugin progress to live subscribers, throttled
/// per job. Handed to job runners in their requests.
#[derive(Clone)]
pub struct ProgressReporter {
    live: Arc<LiveEvents>,
    task_id: i32,
    job_id: i64,
}

impl std::fmt::Debug for ProgressReporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProgressReporter")
            .field("task_id", &self.task_id)
            .field("job_id", &self.job_id)
            .finish_non_exhaustive()
    }
}

impl ProgressReporter {
    pub(crate) fn new(live: Arc<LiveEvents>, task_id: i32, job_id: i64) -> Self {
        Self {
            live,
            task_id,
            job_id,
        }
    }

    /// Report progress `plugin` made on this job. Non-finite fractions are
    /// dropped, others clamped to `[0.0, 1.0]`; the message is cut to
    /// [`MAX_PROGRESS_MESSAGE`] bytes.
    pub fn report(&self, plugin: &str, progress: TaskProgress) {
        if !progress.progress.is_finite() {
            return;
        }
        self.live.report_progress(JobProgress {
            task_id: self.task_id,
            job_id: self.job_id,
            plugin: plugin.to_string(),
            progress: progress.progress.clamp(0.0, 1.0),
            message: truncate_message(progress.message),
        });
    }

    /// A plugin manager progress sink reporting as `plugin`.
    pub fn sink(&self, plugin: &str) -> ProgressSink {
        let reporter = self.clone();
        let plugin = plugin.to_string();
        Arc::new(move |p| reporter.report(&plugin, p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update(job_id: i64, progress: f64) -> JobProgress {
        JobProgress {
            task_id: 1,
            job_id,
            plugin: "pe".into(),
            progress,
            message: format!("at {progress}"),
        }
    }

    fn job_event(job_id: i64, state: &str) -> LiveEvent {
        LiveEvent::Job(JobChanged {
            task_id: 1,
            job_id,
            artifact_id: 10,
            plugin: "pe".into(),
            state: state.into(),
            attempt: 1,
            error_class: None,
        })
    }

    fn tracked(jobs: &[i64]) -> ProgressTable {
        let mut t = ProgressTable::default();
        for &job in jobs {
            t.track(1, job);
        }
        t
    }

    #[test]
    fn throttle_keeps_latest_and_flushes_it_after_the_interval() {
        let mut t = tracked(&[1]);
        let start = Instant::now();
        assert_eq!(t.offer(update(1, 0.1), start), Some(update(1, 0.1)));
        assert_eq!(t.offer(update(1, 0.2), start), None);
        assert_eq!(t.offer(update(1, 0.3), start), None);
        assert_eq!(t.next_due(), Some(start + PROGRESS_INTERVAL));
        assert_eq!(t.take_due(start), Vec::new());
        assert_eq!(t.take_due(start + PROGRESS_INTERVAL), vec![update(1, 0.3)]);
        assert_eq!(t.next_due(), None);
        assert_eq!(t.for_task(1)[&1], vec![update(1, 0.3)]);
    }

    #[test]
    fn throttle_always_delivers_the_final_update() {
        let mut t = tracked(&[1]);
        let start = Instant::now();
        t.offer(update(1, 0.5), start);
        assert_eq!(t.offer(update(1, 0.9), start), None);
        assert_eq!(t.offer(update(1, 1.0), start), Some(update(1, 1.0)));
        assert_eq!(
            t.next_due(),
            None,
            "the final update replaced the pending one"
        );
    }

    #[test]
    fn throttle_is_per_job() {
        let mut t = tracked(&[1, 2]);
        let start = Instant::now();
        assert!(t.offer(update(1, 0.1), start).is_some());
        assert!(t.offer(update(2, 0.1), start).is_some());
        let later = start + PROGRESS_INTERVAL;
        assert!(t.offer(update(1, 0.2), later).is_some());
    }

    #[test]
    fn plugins_of_one_job_keep_separate_slots() {
        let mut t = tracked(&[1]);
        let start = Instant::now();
        let guest = |progress| JobProgress {
            plugin: "cuckoo".into(),
            ..update(1, progress)
        };
        assert!(t.offer(update(1, 0.1), start).is_some());
        assert!(t.offer(guest(0.5), start).is_some(), "throttled per plugin");
        assert_eq!(t.for_task(1)[&1], vec![guest(0.5), update(1, 0.1)]);
        t.remove(1);
        assert!(t.for_task(1).is_empty(), "removal drops every plugin");
    }

    #[test]
    fn offers_for_unknown_jobs_are_ignored() {
        let mut t = tracked(&[]);
        assert_eq!(t.offer(update(1, 0.1), Instant::now()), None);
        assert_eq!(t.next_due(), None);
        assert!(t.for_task(1).is_empty());
    }

    #[tokio::test]
    async fn leaving_running_drops_progress() {
        let live = LiveEvents::new();
        let mut rx = live.subscribe();
        live.report_progress(update(1, 0.2));
        assert!(live.task_progress(1).is_empty(), "job not running yet");
        live.publish(job_event(1, "running"));
        live.report_progress(update(1, 0.4));
        assert_eq!(live.task_progress(1).len(), 1);
        live.publish(job_event(1, "completed"));
        assert!(live.task_progress(1).is_empty());
        live.report_progress(update(1, 0.6));
        assert!(live.task_progress(1).is_empty(), "late update is dropped");
        assert_eq!(rx.recv().await.unwrap(), job_event(1, "running"));
        assert_eq!(
            rx.recv().await.unwrap(),
            LiveEvent::Progress(update(1, 0.4))
        );
        assert_eq!(rx.recv().await.unwrap(), job_event(1, "completed"));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn forget_job_stops_accepting_progress() {
        let live = LiveEvents::new();
        live.publish(job_event(1, "running"));
        live.forget_job(1);
        live.report_progress(update(1, 0.4));
        assert!(live.task_progress(1).is_empty());
    }

    #[tokio::test]
    async fn reporter_drops_non_finite_and_clamps() {
        let live = Arc::new(LiveEvents::new());
        live.publish(job_event(1, "running"));
        let reporter = ProgressReporter::new(Arc::clone(&live), 1, 1);
        for progress in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            reporter.report(
                "pe",
                TaskProgress {
                    progress,
                    message: String::new(),
                },
            );
        }
        assert!(live.task_progress(1).is_empty());
        reporter.report(
            "pe",
            TaskProgress {
                progress: 1.5,
                message: String::new(),
            },
        );
        assert!((live.task_progress(1)[&1][0].progress - 1.0).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn reporter_truncates_long_messages_on_a_char_boundary() {
        let live = Arc::new(LiveEvents::new());
        live.publish(job_event(1, "running"));
        let reporter = ProgressReporter::new(Arc::clone(&live), 1, 1);
        // "é" is two bytes and straddles the limit.
        let message = format!("{}é tail", "a".repeat(MAX_PROGRESS_MESSAGE - 1));
        reporter.report(
            "pe",
            TaskProgress {
                progress: 0.5,
                message,
            },
        );
        let kept = &live.task_progress(1)[&1][0].message;
        assert_eq!(kept.len(), MAX_PROGRESS_MESSAGE - 1);
        assert!(kept.bytes().all(|b| b == b'a'));
    }

    #[tokio::test(start_paused = true)]
    async fn flusher_sends_throttled_updates() {
        let live = Arc::new(LiveEvents::new());
        live.publish(job_event(1, "running"));
        let mut rx = live.subscribe();
        let token = CancellationToken::new();
        let flusher = tokio::spawn(Arc::clone(&live).run_flusher(token.clone()));
        let reporter = ProgressReporter::new(Arc::clone(&live), 1, 1);
        let sink = reporter.sink("pe");
        for progress in [0.1, 0.2, 0.3] {
            sink(TaskProgress {
                progress,
                message: format!("at {progress}"),
            });
        }
        assert_eq!(
            rx.recv().await.unwrap(),
            LiveEvent::Progress(update(1, 0.1))
        );
        // Paused time auto-advances to the flush deadline.
        assert_eq!(
            rx.recv().await.unwrap(),
            LiveEvent::Progress(update(1, 0.3))
        );
        token.cancel();
        flusher.await.unwrap();
    }

    #[test]
    fn events_serialize_with_their_kind() {
        let json = serde_json::to_value(LiveEvent::Progress(update(3, 0.5))).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "kind": "progress",
                "task_id": 1,
                "job_id": 3,
                "plugin": "pe",
                "progress": 0.5,
                "message": "at 0.5",
            })
        );
        assert_eq!(LiveEvent::Progress(update(3, 0.5)).kind(), "progress");
        assert!(!job_event(1, "ready").is_task_level());
    }

    #[test]
    fn indicator_events_name_the_kind_apart_from_the_tag() {
        let event = LiveEvent::Indicator(IndicatorChanged {
            task_id: 4,
            indicator_id: 9,
            indicator_kind: "network.domain".into(),
            value: "evil.example".into(),
            from: Some("clean".into()),
            to: "malicious".into(),
        });
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            serde_json::json!({
                "kind": "indicator",
                "task_id": 4,
                "indicator_id": 9,
                "indicator_kind": "network.domain",
                "value": "evil.example",
                "from": "clean",
                "to": "malicious",
            })
        );
        assert_eq!(event.kind(), "indicator");
        assert_eq!(event.task_id(), 4);
        assert!(!event.is_task_level());
    }
}
