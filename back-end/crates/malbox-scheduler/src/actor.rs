//! One actor per active task. It is the only component that changes
//! artifact state, task state, and job states other than claim / retry /
//! finish (which executors write).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use malbox_database::PgConnection;
use malbox_database::outcome::{CancelCause, DropReason, ErrorCode, SkipReason};
use malbox_database::repositories::artifacts::{self, ArtifactEdge, TaskArtifact};
use malbox_database::repositories::jobs::{self, Job, JobEnd, NewJob};
use malbox_database::repositories::plugin_reports::{self, PluginReport};
use malbox_database::repositories::result_cache;
use malbox_database::repositories::tasks::{self, Task, TaskFinalization, TaskState};
use malbox_plugin_core::manifest::Stage;
use malbox_plugin_transport::messages::events::Event;
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, error, info, warn};

use crate::admission::{Admission, AdmissionInput, admit};
use crate::cache::{host_job_key, is_cacheable};
use crate::config::{EffectiveLimits, secs_from_now};
use crate::coordinator::Command;
use crate::error::{Result, SchedulerError};
use crate::gaps::task_gaps;
use crate::ingest::{Blob, IngestSummary, NewChild, discard_reports, record_child};
use crate::interest::{Candidate, interest_class, order_candidates};
use crate::live::LiveEvent;
use crate::params::{ArtifactRule, ChildDetonate, SubmissionParams};
use crate::plan::{JobKindPlan, PlanInput, SUBMISSION_PROFILE, TaskSelection, plan_artifact};
use crate::policy::{ArtifactFacts, ArtifactPolicy, Disposition};
use crate::recursion::{DYNAMIC, ParentContext, RecursionOverrides, forbidden_for_child};
use crate::rescan::{RescanPlan, plan_rescan};
use crate::routing::AnalyzerSpec;
use crate::running::CancelRequest;
use crate::submission::{ensure_sample_for_artifact, explicit_detonation, task_params};
use crate::verdict::{recompute_sample_verdict, task_verdict};
use crate::{CacheUse, ControlError, DescendantPolicy, OrchestratorCore, PriorityScope, Shared};

const TICK: Duration = Duration::from_secs(5);
/// Back-off before retrying a task whose state could not be loaded.
const LOAD_RETRY: Duration = Duration::from_secs(5);
/// The user canceled one job on its own.
const JOB_CANCELED: CancelRequest = CancelRequest {
    cause: CancelCause::User,
    message: "job canceled by user",
};
/// Artifact types of archives, whose detonation goes to their extracted members.
const ARCHIVE_PREFIX: &str = "archive/";

/// The cancel of an artifact's jobs with their artifact, for `cause`.
fn with_artifact(cause: CancelCause) -> CancelRequest {
    let message = match cause {
        CancelCause::User => "artifact canceled by user",
        CancelCause::TaskCanceled => "task canceled by user",
        CancelCause::ParentCanceled => "parent artifact canceled",
        CancelCause::TaskDeadline => "task deadline reached",
        CancelCause::ArtifactDeadline => "artifact deadline reached (max_artifact_time_secs)",
    };
    CancelRequest { cause, message }
}

/// Message of a job skipped for `reason`, when there is no detail to give.
pub(crate) fn skip_message(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::DroppedByPlugin => "a plugin asked to stop the analysis",
        SkipReason::MembersDetonated => "archive members are detonated instead",
        SkipReason::DetonationBudget => "detonation budget reached",
        SkipReason::NotEnoughTime => "not enough task time left to detonate",
        SkipReason::TaskIncomplete => "skipped: task did not complete",
        SkipReason::NoIndicators => "skipped: no matching indicators",
    }
}

pub(crate) enum ActorEvent {
    JobFinished(JobFinished),
    JobRetrying {
        job_id: i64,
    },
    /// A detonation claimed its machine.
    JobStarted {
        job_id: i64,
    },
    Control(ControlCmd, oneshot::Sender<Result<(), ControlError>>),
    Tick,
}

pub(crate) struct JobFinished {
    pub job_id: i64,
    pub outcome: JobOutcome,
}

pub(crate) enum JobOutcome {
    /// Outputs were ingested. The job is `completed`, `failed` when the
    /// report was invalid or the sample could not be launched, or `canceled`
    /// when a cancel ended a detonation's observation.
    Completed(IngestSummary),
    Failed {
        code: ErrorCode,
        message: String,
    },
    Canceled,
    /// Closed without running.
    Skipped,
}

pub(crate) enum ControlCmd {
    CancelTask,
    CancelArtifact {
        artifact_id: i64,
        descendants: DescendantPolicy,
    },
    CancelJob {
        job_id: i64,
    },
    Rescan {
        artifact_id: i64,
        plugins: Vec<String>,
        cache: CacheUse,
    },
    SetPriority {
        artifact_id: i64,
        priority: i64,
        scope: PriorityScope,
    },
}

fn stage_of(job: &Job) -> Stage {
    Stage::ALL
        .into_iter()
        .find(|s| s.as_str() == job.stage)
        .unwrap_or(Stage::Review)
}

/// A task connector's job: it runs on the closed root artifact once the rest
/// of the task is quiet, driven by [`TaskActor::try_finish`] only.
pub(crate) fn is_final(job: &Job) -> bool {
    stage_of(job) == Stage::Final
}

fn internal(e: SchedulerError) -> ControlError {
    ControlError::Internal(e)
}

fn is_open_state(state: &str) -> bool {
    matches!(state, "pending" | "running")
}

/// Stored, asked for analysis, admission not decided yet.
fn awaiting_admission(a: &TaskArtifact) -> bool {
    a.analyze_requested && !a.analyze && a.state == "stored"
}

struct TaskActor {
    shared: Arc<Shared>,
    task: Task,
    params: SubmissionParams,
    /// Compiled `params.artifact_rules`.
    policy: ArtifactPolicy,
    limits: EffectiveLimits,
    artifacts: BTreeMap<i64, TaskArtifact>,
    /// child → incoming edges, oldest first.
    incoming: HashMap<i64, Vec<ArtifactEdge>>,
    /// parent → children.
    outgoing: HashMap<i64, BTreeSet<i64>>,
    jobs: BTreeMap<i64, Job>,
    by_artifact: HashMap<i64, BTreeSet<i64>>,
    detonations_used: i64,
    candidates: Vec<(i64, Instant)>,
    last_event: Instant,
    user_canceled: bool,
    deadline_hit: bool,
    dirty: BTreeSet<i64>,
    admissions: VecDeque<(i64, i32)>,
}

pub(crate) async fn run_actor(
    shared: Arc<Shared>,
    task_id: i32,
    generation: u64,
    mut rx: mpsc::UnboundedReceiver<ActorEvent>,
) {
    let mut actor = loop {
        match TaskActor::load(Arc::clone(&shared), task_id).await {
            Ok(Some(a)) => break a,
            Ok(None) => {
                warn!(task_id, "task disappeared, actor exiting");
                exit(&shared, task_id, generation, rx);
                return;
            }
            Err(e) => {
                error!(task_id, error = %e, "failed to load task state, retrying");
                tokio::select! {
                    () = shared.token.cancelled() => return,
                    () = tokio::time::sleep(LOAD_RETRY) => {}
                }
            }
        }
    };
    if let Err(e) = actor.start().await {
        error!(task_id, error = %e, "task start failed");
        actor.recover().await;
    }

    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let event = tokio::select! {
            biased;
            () = shared.token.cancelled() => return,
            ev = rx.recv() => match ev {
                Some(ev) => ev,
                None => return,
            },
            _ = tick.tick() => ActorEvent::Tick,
        };
        if let Err(e) = actor.handle(event).await {
            error!(task_id, error = %e, "task event failed, reloading state");
            actor.recover().await;
        }
        match actor.try_finish().await {
            Ok(true) => break,
            Ok(false) => {}
            Err(e) => error!(task_id, error = %e, "task finalization failed"),
        }
    }
    exit(&shared, task_id, generation, rx);
}

/// Hand undelivered events back to the coordinator and deregister.
fn exit(
    shared: &Shared,
    task_id: i32,
    generation: u64,
    mut rx: mpsc::UnboundedReceiver<ActorEvent>,
) {
    rx.close();
    let mut leftover = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        leftover.push(ev);
    }
    let _ = shared.commands.send(Command::ActorExited {
        task_id,
        generation,
        leftover,
    });
}

impl TaskActor {
    async fn load(shared: Arc<Shared>, task_id: i32) -> Result<Option<Self>> {
        let db = &shared.core.db;
        let Some(task) = tasks::fetch_task(db, task_id).await? else {
            return Ok(None);
        };
        let params = task_params(&task);
        let limits = EffectiveLimits::resolve(&shared.core.settings, &params);
        let mut actor = Self {
            shared,
            task,
            policy: params.artifact_policy(),
            params,
            limits,
            artifacts: BTreeMap::new(),
            incoming: HashMap::new(),
            outgoing: HashMap::new(),
            jobs: BTreeMap::new(),
            by_artifact: HashMap::new(),
            detonations_used: 0,
            candidates: Vec::new(),
            last_event: Instant::now(),
            user_canceled: false,
            deadline_hit: false,
            dirty: BTreeSet::new(),
            admissions: VecDeque::new(),
        };
        actor.reload().await?;
        // The cancel flag only lives in memory; after a restart, derive it
        // from the artifacts the cancel closed.
        actor.user_canceled = actor
            .artifacts
            .values()
            .any(|a| a.canceled_by == Some(CancelCause::TaskCanceled));
        Ok(Some(actor))
    }

    /// Replace the in-memory view with the database's.
    async fn reload(&mut self) -> Result<()> {
        let db = &self.shared.core.db;
        let id = self.task.id;
        let task = tasks::fetch_task(db, id)
            .await?
            .ok_or_else(|| SchedulerError::Internal(format!("task {id} disappeared")))?;
        let all_artifacts = artifacts::fetch_task_artifacts_untraced(db, id).await?;
        let edges = artifacts::fetch_task_edges(db, id).await?;
        let all_jobs = jobs::fetch_task_jobs(db, id).await?;

        self.task = task;
        self.artifacts = all_artifacts.into_iter().map(|a| (a.id, a)).collect();
        self.incoming.clear();
        self.outgoing.clear();
        for e in edges {
            self.add_edge(e);
        }
        self.jobs.clear();
        self.by_artifact.clear();
        for j in all_jobs {
            self.put_job(j);
        }
        let detonations = self
            .jobs
            .values()
            .filter(|j| {
                j.kind == "detonation" && !matches!(j.state.as_str(), "blocked" | "skipped")
            })
            .count();
        self.detonations_used = i64::try_from(detonations).unwrap_or(i64::MAX);
        self.candidates.clear();
        self.dirty.clear();
        self.admissions.clear();
        Ok(())
    }

    /// After a failed event: reload and resume from the database's state.
    async fn recover(&mut self) {
        let task_id = self.task.id;
        if let Err(e) = self.reload().await {
            error!(task_id, error = %e, "failed to reload task state");
            return;
        }
        if let Err(e) = self.resume().await {
            error!(task_id, error = %e, "failed to progress task after reload");
        }
    }

    fn emit(&self, event: Event) {
        if let Err(e) = self.shared.core.events.emit(event) {
            warn!(task_id = self.task.id, error = %e, "failed to emit task event");
        }
    }

    /// Publish a persisted change to live subscribers.
    fn publish(&self, event: LiveEvent) {
        self.shared.live.publish(event);
    }

    /// Publish the in-memory state of a job.
    fn publish_job(&self, id: i64) {
        if let Some(j) = self.jobs.get(&id) {
            self.publish(LiveEvent::job(j));
        }
    }

    /// Publish the in-memory state of an artifact.
    fn publish_artifact(&self, id: i64) {
        if let Some(a) = self.artifacts.get(&id) {
            self.publish(LiveEvent::artifact(a));
        }
    }

    async fn start(&mut self) -> Result<()> {
        let task_id = self.task.id;
        self.emit(Event::TaskStarting { task_id });
        tasks::set_task_running(&self.shared.core.db, task_id).await?;
        self.publish(LiveEvent::task(task_id, TaskState::Running));
        self.resume().await
    }

    /// Rebuild the work derived from persisted state, which `reload` drops:
    /// plan analysed artifacts that have no jobs yet (`pending`), queue the
    /// ones still awaiting admission, then progress everything.
    async fn resume(&mut self) -> Result<()> {
        let pending: Vec<i64> = self
            .artifacts
            .values()
            .filter(|a| a.analyze && a.state == "pending")
            .map(|a| a.id)
            .collect();
        for id in pending {
            self.plan_jobs(id, None).await?;
        }
        let waiting: Vec<(i64, i32)> = self
            .artifacts
            .values()
            .filter(|a| awaiting_admission(a))
            .map(|a| (a.id, (a.depth - 1).max(0)))
            .collect();
        self.admissions.extend(waiting);
        // Startup recovery requeues jobs left running by a stopped daemon,
        // including those of artifacts canceled meanwhile.
        let mut stale: BTreeMap<CancelCause, Vec<i64>> = BTreeMap::new();
        for j in self.jobs.values().filter(|j| !j.is_terminal()) {
            let Some(a) = self
                .artifacts
                .get(&j.artifact_id)
                .filter(|a| a.state == "canceled")
            else {
                continue;
            };
            // Rows from before causes were recorded have none.
            let cause = a.canceled_by.unwrap_or(CancelCause::User);
            stale.entry(cause).or_default().push(j.id);
        }
        for (cause, ids) in stale {
            self.cancel_jobs(&ids, with_artifact(cause)).await?;
        }
        self.progress_all().await
    }

    // ----- in-memory bookkeeping -------------------------------------------

    fn add_edge(&mut self, e: ArtifactEdge) {
        let list = self.incoming.entry(e.child_artifact_id).or_default();
        let exists = list
            .iter()
            .any(|x| x.parent_artifact_id == e.parent_artifact_id && x.relation == e.relation);
        if !exists {
            self.outgoing
                .entry(e.parent_artifact_id)
                .or_default()
                .insert(e.child_artifact_id);
            list.push(e);
            list.sort_by_key(|x| x.created_on);
        }
    }

    fn put_job(&mut self, j: Job) {
        self.by_artifact
            .entry(j.artifact_id)
            .or_default()
            .insert(j.id);
        self.jobs.insert(j.id, j);
    }

    fn jobs_of(&self, artifact_id: i64) -> impl Iterator<Item = &Job> {
        self.by_artifact
            .get(&artifact_id)
            .into_iter()
            .flatten()
            .filter_map(|id| self.jobs.get(id))
    }

    /// Distinct parents, self-loops excluded.
    fn parents_of(&self, id: i64) -> BTreeSet<i64> {
        self.incoming
            .get(&id)
            .into_iter()
            .flatten()
            .map(|e| e.parent_artifact_id)
            .filter(|p| *p != id)
            .collect()
    }

    fn children_of(&self, id: i64) -> Vec<i64> {
        self.outgoing
            .get(&id)
            .into_iter()
            .flatten()
            .copied()
            .filter(|c| *c != id)
            .collect()
    }

    async fn refresh_job(&mut self, job_id: i64) -> Result<Option<i64>> {
        match jobs::fetch_job(&self.shared.core.db, job_id).await? {
            Some(j) if j.task_id == self.task.id => {
                let artifact_id = j.artifact_id;
                self.put_job(j);
                Ok(Some(artifact_id))
            }
            _ => Ok(None),
        }
    }

    /// [`refresh_job`](Self::refresh_job) unless the job has ended: until
    /// [`ActorEvent::JobFinished`] brings its files, the task must not look
    /// finished.
    async fn refresh_open_job(&mut self, job_id: i64) -> Result<Option<i64>> {
        match jobs::fetch_job(&self.shared.core.db, job_id).await? {
            Some(j) if j.task_id == self.task.id && !j.is_terminal() => {
                let artifact_id = j.artifact_id;
                self.put_job(j);
                Ok(Some(artifact_id))
            }
            _ => Ok(None),
        }
    }

    /// Pull a job's edges and their child artifacts into memory.
    async fn absorb_job_edges(&mut self, job_id: i64) -> Result<()> {
        for (edge, mut child) in
            artifacts::fetch_edges_from_job(&self.shared.core.db, job_id).await?
        {
            if child.task_id == self.task.id {
                // The in-memory view never shows traces; keep it as lean as
                // the one `reload` builds.
                child.identification = None;
                self.artifacts.insert(child.id, child);
                self.add_edge(edge);
            }
        }
        Ok(())
    }

    async fn set_artifact_state(
        &mut self,
        id: i64,
        state: &str,
        drop_reason: Option<DropReason>,
        canceled_by: Option<CancelCause>,
    ) -> Result<()> {
        artifacts::update_artifact_state(&self.shared.core.db, id, state, drop_reason, canceled_by)
            .await?;
        if let Some(a) = self.artifacts.get_mut(&id) {
            a.state = state.to_string();
            a.drop_reason = drop_reason;
            a.canceled_by = canceled_by;
        }
        self.publish_artifact(id);
        Ok(())
    }

    fn artifact_deadline(&self) -> OffsetDateTime {
        secs_from_now(self.limits.max_artifact_time_secs)
    }

    async fn set_deadline(&mut self, id: i64, deadline: Option<OffsetDateTime>) -> Result<()> {
        artifacts::set_artifact_deadline(&self.shared.core.db, id, deadline).await?;
        if let Some(a) = self.artifacts.get_mut(&id) {
            a.deadline = deadline;
        }
        self.publish_artifact(id);
        Ok(())
    }

    /// Whether a detonation waiting for a machine holds up the artifact:
    /// every open job of its current stage is a released detonation.
    fn awaits_machine(&self, id: i64) -> bool {
        let open = || {
            self.jobs_of(id)
                .filter(|j| !is_final(j) && !j.is_terminal())
        };
        let Some(current) = open().map(stage_of).min() else {
            return false;
        };
        open()
            .filter(|j| stage_of(j) == current)
            .all(|j| j.kind == "detonation" && j.state == "ready")
    }

    /// Time waiting for a detonation machine does not count against the
    /// artifact's budget: clear the deadline of a running artifact while
    /// [`awaits_machine`](Self::awaits_machine), and give it a fresh one once
    /// the wait ends without the detonation starting (a started detonation
    /// renews it on [`ActorEvent::JobStarted`]). The task deadline still
    /// applies throughout.
    async fn sync_deadline(&mut self, id: i64) -> Result<()> {
        let Some(art) = self.artifacts.get(&id) else {
            return Ok(());
        };
        if art.state != "running" {
            return Ok(());
        }
        let deadline = match (self.awaits_machine(id), art.deadline) {
            (true, Some(_)) => None,
            (false, None) => Some(self.artifact_deadline()),
            _ => return Ok(()),
        };
        self.set_deadline(id, deadline).await
    }

    /// Re-open a finished artifact (rerun / rescan) with a fresh deadline.
    async fn reopen_artifact(&mut self, id: i64) -> Result<()> {
        let deadline = self.artifact_deadline();
        artifacts::set_artifact_deadline(&self.shared.core.db, id, Some(deadline)).await?;
        if let Some(a) = self.artifacts.get_mut(&id) {
            a.deadline = Some(deadline);
        }
        self.set_artifact_state(id, "running", None, None).await
    }

    async fn release(&mut self, ids: &[i64], kind: JobKindPlan) -> Result<()> {
        jobs::release_jobs(&self.shared.core.db, ids).await?;
        for id in ids {
            if let Some(j) = self.jobs.get_mut(id) {
                j.state = "ready".to_string();
            }
            self.publish_job(*id);
        }
        self.shared.executors.notify(kind);
        Ok(())
    }

    /// Close a job without running it; `detail` replaces the reason's usual
    /// message.
    async fn skip_job(&mut self, id: i64, reason: SkipReason, detail: Option<&str>) -> Result<()> {
        let end = JobEnd::Skipped(reason);
        let message = detail.unwrap_or_else(|| skip_message(reason));
        jobs::end_job(&self.shared.core.db, id, end, Some(message)).await?;
        if let Some(j) = self.jobs.get_mut(&id) {
            j.state = end.state().to_string();
            j.error_code = None;
            j.skip_reason = Some(reason);
            j.error_message = Some(message.to_string());
        }
        self.publish_job(id);
        Ok(())
    }

    async fn finish_artifact(&mut self, id: i64) -> Result<()> {
        self.set_artifact_state(id, "done", None, None).await?;
        if let Some(sample_id) = self.artifacts.get(&id).and_then(|a| a.sample_id) {
            recompute_sample_verdict(&self.shared.core, sample_id, self.task.id).await;
        }
        Ok(())
    }

    /// A `detonate = submission` rule replaces the root's detonation, but
    /// what the task yields is unknown at submission: log when a finished
    /// task has no artifact such a rule matched, so the operator can tell
    /// why nothing was detonated.
    fn warn_unmatched_submission_rules(&self) {
        if self.policy.picks() && !self.artifacts.keys().any(|c| self.is_picked(*c)) {
            warn!(
                task_id = self.task.id,
                "an artifact rule has detonate = submission but no artifact matched it; \
                 the submitted sample was not detonated"
            );
        }
    }

    // ----- recursion prevention ---------------------------------------------

    fn prevention_from_jobs(&self, parent: i64) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let hands_off = self.hands_off(parent);
        for j in self.jobs_of(parent) {
            if j.kind == "detonation" {
                if j.state != "skipped" && !hands_off {
                    out.insert(DYNAMIC.to_string());
                }
            } else if let Some(spec) = self.shared.routing.load().analyzer(&j.analyzer) {
                out.extend(spec.recursion_prevention.iter().cloned());
            }
        }
        out
    }

    fn forbidden_for(
        &self,
        id: i64,
        memo: &mut HashMap<i64, BTreeSet<String>>,
        visiting: &mut HashSet<i64>,
    ) -> BTreeSet<String> {
        if let Some(f) = memo.get(&id) {
            return f.clone();
        }
        let Some(art) = self.artifacts.get(&id) else {
            return BTreeSet::new();
        };
        if art.depth == 0 || !visiting.insert(id) {
            return BTreeSet::new();
        }
        let parents: Vec<ParentContext> = self
            .parents_of(id)
            .into_iter()
            .map(|p| ParentContext {
                forbidden: self.forbidden_for(p, memo, visiting),
                prevention_from_jobs: self.prevention_from_jobs(p),
            })
            .collect();
        let f = if parents.is_empty() {
            BTreeSet::new()
        } else {
            forbidden_for_child(
                &parents,
                self.child_detonate(id),
                RecursionOverrides {
                    ignore_prevention: self.params.ignore_recursion_prevention,
                    dynamic_bypass: art.dynamic_recursion_bypass,
                },
            )
        };
        visiting.remove(&id);
        memo.insert(id, f.clone());
        f
    }

    fn source_analyzers(&self, id: i64) -> BTreeSet<String> {
        self.incoming
            .get(&id)
            .into_iter()
            .flatten()
            .filter(|e| e.parent_artifact_id != id)
            .filter_map(|e| match e.source_job_id.and_then(|j| self.jobs.get(&j)) {
                Some(job) if job.kind == "host" => Some(job.analyzer.clone()),
                _ => e.source_plugin.clone(),
            })
            .collect()
    }

    // ----- planning, admission, progression ---------------------------------

    /// Insert the planned jobs of an analysed artifact (skipping analyzers
    /// that already have one) and mark it running, or done without jobs.
    async fn plan_jobs(&mut self, id: i64, selected: Option<Vec<String>>) -> Result<()> {
        let Some(art) = self.artifacts.get(&id).cloned() else {
            return Ok(());
        };
        let is_root = art.depth == 0;
        let forbidden = self.forbidden_for(id, &mut HashMap::new(), &mut HashSet::new());
        let sources = self.source_analyzers(id);
        let selection = self.plugin_selection(id, selected);
        let detonate = self.child_detonate(id);
        let routing = self.shared.routing.load_full();
        let inherits = !is_root && self.inherits_submission(id);
        let explicit = if (is_root && !self.policy.picks()) || inherits {
            explicit_detonation(&self.task, &self.params, &routing)
        } else {
            None
        };
        let planned = plan_artifact(&PlanInput {
            artifact_type: &art.artifact_type,
            depth: u32::try_from(art.depth).unwrap_or(0),
            is_root,
            task: &selection,
            params: &self.params,
            forbidden: &forbidden,
            source_analyzers: &sources,
            routing: &routing,
            explicit: explicit.as_ref(),
            inherits,
            detonate,
            picks: self.policy.picks(),
        });
        let existing: HashSet<String> = self.jobs_of(id).map(|j| j.analyzer.clone()).collect();
        let settings = &self.shared.core.settings;
        let max_attempts = i16::try_from(settings.max_attempts).unwrap_or(i16::MAX);

        let mut tx = self.shared.core.db.begin().await?;
        let mut inserted = Vec::new();
        for p in planned.iter().filter(|p| !existing.contains(&p.analyzer)) {
            let key = self.job_cache_key(&art.sha256, p.kind, routing.analyzer(&p.analyzer));
            let detonation = p
                .detonation
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(|e| {
                    SchedulerError::Internal(format!("failed to encode detonation: {e}"))
                })?;
            let job = jobs::insert_job(
                &mut *tx,
                &NewJob {
                    task_id: self.task.id,
                    artifact_id: id,
                    kind: p.kind.as_str(),
                    analyzer: &p.analyzer,
                    stage: p.stage.as_str(),
                    priority: art.priority,
                    state: "blocked",
                    max_attempts,
                    ignore_cache: self.params.ignore_cache,
                    cache_key: key.as_deref(),
                    snapshot_id: p.detonation.as_ref().and_then(|d| d.snapshot_id),
                    guest_plugins: None,
                    detonation,
                },
            )
            .await?;
            inserted.push(job);
        }
        let has_jobs = !existing.is_empty() || !inserted.is_empty();
        let state = if has_jobs { "running" } else { "done" };
        let deadline = self.artifact_deadline();
        artifacts::set_artifact_deadline(&mut *tx, id, Some(deadline)).await?;
        artifacts::update_artifact_state(&mut *tx, id, state, None, None).await?;
        tx.commit().await?;

        debug!(
            task_id = self.task.id,
            artifact_id = id,
            jobs = inserted.len(),
            "planned artifact"
        );
        for j in inserted {
            self.publish(LiveEvent::job(&j));
            self.put_job(j);
        }
        if let Some(a) = self.artifacts.get_mut(&id) {
            a.state = state.to_string();
            a.deadline = Some(deadline);
            a.drop_reason = None;
            a.canceled_by = None;
        }
        self.publish_artifact(id);
        if has_jobs {
            self.dirty.insert(id);
        } else if let Some(sample_id) = art.sample_id {
            recompute_sample_verdict(&self.shared.core, sample_id, self.task.id).await;
        }
        Ok(())
    }

    /// Result-cache key for a planned job, or `None` when its result must not be cached.
    fn job_cache_key(
        &self,
        sha256: &str,
        kind: JobKindPlan,
        spec: Option<&AnalyzerSpec>,
    ) -> Option<String> {
        match (kind, spec) {
            (JobKindPlan::Host, Some(spec)) if is_cacheable(spec, &self.params) => {
                Some(host_job_key(sha256, spec, &self.params))
            }
            _ => None,
        }
    }

    async fn admit_artifact(&mut self, id: i64, parent_depth: i32) -> Result<()> {
        let Some(art) = self.artifacts.get(&id).cloned() else {
            return Ok(());
        };
        if !awaiting_admission(&art) {
            return Ok(());
        }
        let parents = self.parents_of(id);
        if !parents.is_empty()
            && parents
                .iter()
                .all(|p| self.artifacts.get(p).is_some_and(|a| a.state == "canceled"))
        {
            return self
                .set_artifact_state(id, "canceled", None, Some(CancelCause::ParentCanceled))
                .await;
        }
        let analysed = self.artifacts.values().filter(|a| a.analyze).count();
        let decision = admit(&AdmissionInput {
            size_bytes: art.size_bytes,
            parent_depth,
            analysed_count: i32::try_from(analysed).unwrap_or(i32::MAX),
            max_depth: self.task.max_depth,
            max_artifacts: self.task.max_artifacts,
            max_file_size: self.shared.core.settings.max_file_size,
            ignore_size: self.params.ignore_size,
        });
        match decision {
            Admission::Drop(reason) => {
                artifacts::set_artifact_admission_dropped(&self.shared.core.db, id, reason).await?;
                if let Some(a) = self.artifacts.get_mut(&id) {
                    a.state = "dropped".to_string();
                    a.drop_reason = Some(reason);
                }
                self.publish_artifact(id);
                Ok(())
            }
            Admission::Analyse { depth } => {
                let sample = ensure_sample_for_artifact(&self.shared.core, &art).await?;
                self.upgrade(id, sample.id, depth).await?;
                self.plan_jobs(id, None).await
            }
        }
    }

    async fn upgrade(&mut self, id: i64, sample_id: i64, depth: i32) -> Result<()> {
        artifacts::upgrade_artifact_to_analysed(&self.shared.core.db, id, sample_id, depth).await?;
        if let Some(a) = self.artifacts.get_mut(&id) {
            a.analyze = true;
            a.sample_id = Some(sample_id);
            a.state = "pending".to_string();
            a.drop_reason = None;
            a.depth = a.depth.min(depth);
        }
        self.publish_artifact(id);
        Ok(())
    }

    /// Bookkeeping after a job's outputs were ingested (by an executor or a
    /// cache replay): queue admissions and monitored-key re-runs.
    async fn after_outputs(
        &mut self,
        job_id: i64,
        new_artifacts: &[i64],
        changed_keys: &[String],
    ) -> Result<()> {
        let Some(job) = self.jobs.get(&job_id).cloned() else {
            return Ok(());
        };
        let parent_depth = self.artifacts.get(&job.artifact_id).map_or(0, |a| a.depth);
        for id in new_artifacts {
            if self.artifacts.get(id).is_some_and(awaiting_admission) {
                self.admissions.push_back((*id, parent_depth));
            }
        }

        if !changed_keys.is_empty() {
            let max_reruns =
                i16::try_from(self.shared.core.settings.max_reruns).unwrap_or(i16::MAX);
            let rerun: Vec<Job> = self
                .jobs
                .values()
                .filter(|j| j.id != job_id && j.kind == "host")
                .filter(|j| {
                    matches!(j.state.as_str(), "completed" | "failed") && j.reruns < max_reruns
                })
                .filter(|j| {
                    self.shared
                        .routing
                        .load()
                        .analyzer(&j.analyzer)
                        .is_some_and(|s| s.monitored_keys.iter().any(|k| changed_keys.contains(k)))
                })
                .filter(|j| {
                    self.artifacts
                        .get(&j.artifact_id)
                        .is_some_and(|a| a.state != "canceled")
                })
                .cloned()
                .collect();
            for j in rerun {
                info!(task_id = self.task.id, job_id = j.id, analyzer = %j.analyzer, "monitored key changed, re-running");
                jobs::reset_job_for_rerun(&self.shared.core.db, j.id, true).await?;
                self.refresh_job(j.id).await?;
                self.publish_job(j.id);
                if self
                    .artifacts
                    .get(&j.artifact_id)
                    .is_some_and(|a| a.state == "done")
                {
                    self.reopen_artifact(j.artifact_id).await?;
                }
                self.shared.executors.notify(JobKindPlan::Host);
            }
        }
        self.dirty.insert(job.artifact_id);
        Ok(())
    }

    /// The job whose complete result is cached under `key`, other than `job`.
    async fn cached_source(&self, job: &Job, key: &str) -> Result<Option<Job>> {
        let db = &self.shared.core.db;
        let Some((source_id, _empty)) = result_cache::lookup(db, key).await? else {
            return Ok(None);
        };
        if source_id == job.id {
            return Ok(None);
        }
        // A rescan of the source may have replaced the run that was cached.
        Ok(jobs::fetch_job(db, source_id)
            .await?
            .filter(|source| source.state == "completed" && source.gaps.is_empty()))
    }

    /// Replay a cached host job. `Ok(false)` when there is no usable entry.
    async fn try_replay(&mut self, job: &Job, key: &str) -> Result<bool> {
        let core = Arc::clone(&self.shared.core);
        let db = &core.db;
        let Some(source) = self.cached_source(job, key).await? else {
            return Ok(false);
        };
        let report = plugin_reports::fetch_plugin_report(db, source.artifact_id, &source.analyzer)
            .await?
            .filter(|r| r.job_id == Some(source.id));
        if let Some(r) = &report
            && !Self::replay_report_exists(&core, job.id, &r.report_path).await
        {
            return Ok(false);
        }
        let children = artifacts::fetch_edges_from_job(db, source.id).await?;
        let Some(new_bytes) = self.replay_new_bytes(&core, &children).await? else {
            return Ok(false);
        };
        let Some(art) = self.artifacts.get(&job.artifact_id).cloned() else {
            return Ok(false);
        };

        let mut tx = db.begin().await?;
        if new_bytes > 0 {
            // Locked like ingest, so concurrent executor ingests can't race it.
            let used = artifacts::lock_task_artifact_bytes(&mut tx, self.task.id).await?;
            if used.saturating_add(new_bytes) > self.task.max_total_bytes {
                // Run the job instead: ingest applies this task's budget.
                return Ok(false);
            }
        }
        let Some(outdated) =
            Self::replay_report(&mut tx, report.as_ref(), source.id, &art, job).await?
        else {
            return Ok(false);
        };
        let mut replayed = Vec::new();
        for (edge, child) in &children {
            let decision = self.policy.decide(&ArtifactFacts {
                relation: &edge.relation,
                source: edge.source_plugin.as_deref(),
                name: edge.name.as_deref(),
                artifact_type: &child.artifact_type,
                depth: art.depth + 1,
                size_bytes: child.size_bytes,
                requested: edge.plugin_analyze,
            });
            let discard = decision.disposition == Disposition::Discard;
            let revisit = record_child(
                &mut tx,
                &NewChild {
                    parent: &art,
                    sha256: &child.sha256,
                    size_bytes: child.size_bytes,
                    // A blobless source child was over its task's budget;
                    // `replay_new_bytes` refuses those, so this stays exact.
                    blob: if discard {
                        Blob::Missing(DropReason::Discarded)
                    } else {
                        child
                            .storage_path
                            .as_deref()
                            .map_or(Blob::Missing(DropReason::MaxTotalBytes), Blob::Stored)
                    },
                    artifact_type: &child.artifact_type,
                    mime: &child.mime,
                    identification: child.identification.as_ref(),
                    decision,
                    bypass: child.dynamic_recursion_bypass,
                    relation: &edge.relation,
                    source_job_id: job.id,
                    source_plugin: edge.source_plugin.as_deref(),
                    name: edge.name.as_deref(),
                    plugin_analyze: edge.plugin_analyze,
                },
            )
            .await?;
            if let Some(id) = revisit
                && !replayed.contains(&id)
            {
                replayed.push(id);
            }
        }
        jobs::mark_cached(&mut *tx, job.id, source.id).await?;
        tx.commit().await?;
        discard_reports(&core, outdated).await;

        info!(
            task_id = self.task.id,
            job_id = job.id,
            source_job_id = source.id,
            "cache hit"
        );
        self.refresh_job(job.id).await?;
        self.publish_job(job.id);
        self.absorb_job_edges(job.id).await?;
        for id in &replayed {
            self.publish_artifact(*id);
        }
        self.after_outputs(job.id, &replayed, &[]).await?;
        Ok(true)
    }

    /// Give `job` on `art` the cached `report` of job `source_id`, or none
    /// when that job wrote none. Returns the paths of the reports this
    /// replaces, or `None` when a rescan replaced the cached one meanwhile.
    async fn replay_report(
        tx: &mut PgConnection,
        report: Option<&PluginReport>,
        source_id: i64,
        art: &TaskArtifact,
        job: &Job,
    ) -> Result<Option<Vec<String>>> {
        let Some(report) = report else {
            // What this job wrote before it was rescanned.
            let outdated = plugin_reports::delete_outdated_reports(tx, job.id, &[]).await?;
            return Ok(Some(outdated));
        };
        let replaced = plugin_reports::lock_report_path(tx, art.id, &report.plugin_name).await?;
        let copied =
            crate::enrichment::replay_report(tx, source_id, art, job.id, job.task_id).await?;
        Ok((copied.as_ref() == Some(&report.report_path)).then(|| replaced.into_iter().collect()))
    }

    /// Whether the cached report blob at `key` exists; a backend failure is
    /// logged and treated as missing so the job runs instead of replaying.
    async fn replay_report_exists(core: &OrchestratorCore, job_id: i64, key: &str) -> bool {
        core.blobs.report_exists(key).await.unwrap_or_else(|e| {
            warn!(job_id, key, error = %e, "cannot check cached report blob; skipping cache replay");
            false
        })
    }

    /// Bytes a cache replay would add to this task, or `None` when a child blob is missing
    /// (the source run was cut short, so its result does not apply).
    async fn replay_new_bytes(
        &self,
        core: &OrchestratorCore,
        children: &[(ArtifactEdge, TaskArtifact)],
    ) -> Result<Option<i64>> {
        let mut new_bytes: i64 = 0;
        for (_, child) in children {
            // A blobless child means the source run was cut short by its
            // task's byte budget; its result does not apply to this task.
            if child.storage_path.is_none()
                || !core
                    .blobs
                    .sample_exists(&child.sha256)
                    .await
                    .unwrap_or_else(|e| {
                        warn!(sha256 = %child.sha256, error = %e,
                            "cannot check cached child blob; skipping cache replay");
                        false
                    })
            {
                return Ok(None);
            }
            // A row kept without its blob gets the source's blob attached,
            // so it costs bytes too (also when this task's rules discard it:
            // overcounting only makes the replay fall back to a run).
            let stored_here = self
                .artifacts
                .values()
                .any(|a| a.sha256 == child.sha256 && a.storage_path.is_some());
            if !stored_here {
                new_bytes = new_bytes.saturating_add(child.size_bytes);
            }
        }
        Ok(Some(new_bytes))
    }

    /// Release the next stage of an artifact once the previous one is done.
    async fn progress_one(&mut self, id: i64) -> Result<()> {
        loop {
            let Some(art) = self.artifacts.get(&id) else {
                return Ok(());
            };
            if !is_open_state(&art.state) {
                return Ok(());
            }
            let (state, depth) = (art.state.clone(), art.depth);
            // Final jobs are invisible to the artifact's progression.
            let all: Vec<Job> = self.jobs_of(id).filter(|j| !is_final(j)).cloned().collect();
            let open: Vec<&Job> = all.iter().filter(|j| !j.is_terminal()).collect();
            if open.is_empty() {
                if all.is_empty() && state == "pending" {
                    // Not planned yet; planning will progress it.
                    return Ok(());
                }
                return self.finish_artifact(id).await;
            }
            let current = open
                .iter()
                .map(|j| stage_of(j))
                .min()
                .unwrap_or(Stage::Review);
            let stage_jobs: Vec<&Job> = open
                .iter()
                .copied()
                .filter(|j| stage_of(j) == current)
                .collect();
            if stage_jobs.iter().any(|j| j.state != "blocked") {
                return Ok(());
            }

            if !self.params.ignore_filtering
                && let Some(dropper) = all.iter().find(|j| j.is_terminal() && j.drop_requested)
            {
                let message = format!("skipped: dropped by {}", dropper.analyzer);
                for j in open.iter().filter(|j| j.state == "blocked") {
                    self.skip_job(j.id, SkipReason::DroppedByPlugin, Some(&message))
                        .await?;
                }
                continue;
            }

            if current == Stage::Dynamic {
                if self.handed_to_members(id) {
                    for j in &stage_jobs {
                        self.skip_job(j.id, SkipReason::MembersDetonated, None)
                            .await?;
                    }
                    continue;
                }
                if depth > 0 {
                    if !self.candidates.iter().any(|(c, _)| *c == id) {
                        self.candidates.push((id, Instant::now()));
                    }
                    return Ok(());
                }
                let mut released = false;
                for j in &stage_jobs {
                    if self.detonations_used < i64::from(self.task.max_detonations) {
                        self.release(&[j.id], JobKindPlan::Detonation).await?;
                        self.detonations_used += 1;
                        released = true;
                    } else {
                        self.skip_job(j.id, SkipReason::DetonationBudget, None)
                            .await?;
                    }
                }
                if released {
                    return Ok(());
                }
                continue;
            }

            let mut to_release = Vec::new();
            for j in &stage_jobs {
                if !j.ignore_cache
                    && let Some(key) = &j.cache_key
                    && self.try_replay(j, key).await?
                {
                    continue;
                }
                to_release.push(j.id);
            }
            if to_release.is_empty() {
                continue;
            }
            return self.release(&to_release, JobKindPlan::Host).await;
        }
    }

    /// Run queued admissions and progressions until nothing is left.
    async fn drain(&mut self) -> Result<()> {
        loop {
            if let Some((id, parent_depth)) = self.admissions.pop_front() {
                self.admit_artifact(id, parent_depth).await?;
                continue;
            }
            if let Some(id) = self.dirty.pop_first() {
                self.progress_one(id).await?;
                self.sync_deadline(id).await?;
                continue;
            }
            return Ok(());
        }
    }

    async fn progress_all(&mut self) -> Result<()> {
        let open: Vec<i64> = self
            .artifacts
            .values()
            .filter(|a| is_open_state(&a.state))
            .map(|a| a.id)
            .collect();
        self.dirty.extend(open);
        self.drain().await?;
        self.decide_detonations().await
    }

    /// Plugins for `id`: a rescan's explicit `selected` list, else its
    /// artifact rule's `plugins`, else the task's; excluded are the task's
    /// exclusions plus the rule's.
    fn plugin_selection(&self, id: i64, selected: Option<Vec<String>>) -> TaskSelection {
        let rule = self.child_rule(id);
        TaskSelection {
            selected: selected
                .or_else(|| rule.and_then(|r| r.plugins.clone()))
                .unwrap_or_else(|| self.task.plugins.clone()),
            excluded: self
                .task
                .excluded_plugins
                .iter()
                .chain(rule.map_or(&[][..], |r| r.excluded_plugins.as_slice()))
                .cloned()
                .collect(),
        }
    }

    /// The artifact rule recorded for non-root `id`, if any.
    fn child_rule(&self, id: i64) -> Option<&ArtifactRule> {
        let art = self.artifacts.get(&id).filter(|a| a.depth > 0)?;
        self.params
            .artifact_rules
            .get(usize::try_from(art.artifact_rule?).ok()?)
    }

    /// How `id` may be detonated: its rule's choice, `auto` without one
    /// (and always for the root).
    fn child_detonate(&self, id: i64) -> ChildDetonate {
        self.child_rule(id)
            .map_or(ChildDetonate::Auto, |r| r.detonate)
    }

    /// Whether `id` is detonated with the submission's settings because its
    /// artifact rule says `detonate = submission`.
    fn is_picked(&self, id: i64) -> bool {
        self.child_detonate(id) == ChildDetonate::Submission
    }

    /// The earliest edge into `id` from another artifact.
    fn first_parent_edge(&self, id: i64) -> Option<&ArtifactEdge> {
        self.incoming
            .get(&id)?
            .iter()
            .find(|e| e.parent_artifact_id != id)
    }

    /// Whether non-root `id` is detonated with the submission's settings: its
    /// rule says `detonate = submission`, or it takes over its archive's
    /// detonation.
    fn inherits_submission(&self, id: i64) -> bool {
        self.is_picked(id)
            || self
                .archive_member_of(id)
                .is_some_and(|p| self.hands_off(p))
    }

    /// The parent `id` was extracted from, when `id` could take over that
    /// parent's detonation: no rule detonates with the submission's
    /// settings, `id` is a file worth running (see [`interest_class`]) or
    /// another archive, and its earliest parent edge is `extracted`.
    fn archive_member_of(&self, id: i64) -> Option<i64> {
        if self.policy.picks() {
            return None;
        }
        let art = self.artifacts.get(&id)?;
        if art.depth == 0
            || (interest_class(&art.artifact_type) == 0
                && !art.artifact_type.starts_with(ARCHIVE_PREFIX))
        {
            return None;
        }
        let edge = self.first_parent_edge(id)?;
        let parent = self.artifacts.get(&edge.parent_artifact_id)?;
        (edge.relation == "extracted" && parent.depth < art.depth).then_some(parent.id)
    }

    /// Whether archive `id` passes its detonation to its extracted members:
    /// no rule detonates with the submission's settings, `id` is the root or
    /// inherits the submission's settings itself, and its detonation is the
    /// one the submission chose
    /// (machine, platform, snapshot or `detonation.profile`) rather than a
    /// detonation profile matching its type.
    fn hands_off(&self, id: i64) -> bool {
        let Some(art) = self.artifacts.get(&id) else {
            return false;
        };
        !self.policy.picks()
            && art.artifact_type.starts_with(ARCHIVE_PREFIX)
            && (art.depth == 0 || self.inherits_submission(id))
            && self.jobs_of(id).any(|j| {
                j.kind == "detonation"
                    && (j.analyzer == SUBMISSION_PROFILE
                        || self.params.detonation.profile.as_deref() == Some(&j.analyzer))
            })
    }

    /// Whether archive `id` is not detonated because an extracted member
    /// has a detonation in its place. An archive that extracted none is
    /// detonated itself.
    fn handed_to_members(&self, id: i64) -> bool {
        self.hands_off(id)
            && self.children_of(id).into_iter().any(|c| {
                self.archive_member_of(c) == Some(id)
                    && self.jobs_of(c).any(|j| j.kind == "detonation")
            })
    }

    fn blocked_detonations(&self, artifact_id: i64) -> Vec<i64> {
        self.jobs_of(artifact_id)
            .filter(|j| j.kind == "detonation" && j.state == "blocked")
            .map(|j| j.id)
            .collect()
    }

    /// Spend the detonation budget on the most interesting waiting children
    /// once static analysis settled or the decision window elapsed.
    async fn decide_detonations(&mut self) -> Result<()> {
        loop {
            let candidates = std::mem::take(&mut self.candidates);
            self.candidates = candidates
                .into_iter()
                .filter(|(id, _)| {
                    self.artifacts
                        .get(id)
                        .is_some_and(|a| is_open_state(&a.state))
                        && !self.blocked_detonations(*id).is_empty()
                })
                .collect();
            let Some(oldest) = self.candidates.iter().map(|(_, t)| *t).min() else {
                return Ok(());
            };
            let settled = !self.artifacts.values().any(|a| {
                a.analyze
                    && self
                        .jobs_of(a.id)
                        .any(|j| !j.is_terminal() && stage_of(j) < Stage::Dynamic)
            });
            let window =
                Duration::from_secs(self.shared.core.settings.detonation_decision_window_secs);
            if !settled && oldest.elapsed() < window {
                return Ok(());
            }

            let mut list = Vec::with_capacity(self.candidates.len());
            for (id, _) in std::mem::take(&mut self.candidates) {
                let Some(a) = self.artifacts.get(&id) else {
                    continue;
                };
                let (artifact_type, depth) = (a.artifact_type.clone(), a.depth);
                let max_score =
                    plugin_reports::fetch_plugin_reports_for_artifact(&self.shared.core.db, id)
                        .await?
                        .iter()
                        .filter_map(|r| r.score)
                        .max();
                list.push(Candidate {
                    artifact_id: id,
                    artifact_type,
                    max_score,
                    depth,
                });
            }
            order_candidates(&mut list);
            if self.policy.picks() {
                // Stable: picked artifacts first, each group still ordered.
                list.sort_by_key(|c| !self.is_picked(c.artifact_id));
            }
            for c in list {
                for job_id in self.blocked_detonations(c.artifact_id) {
                    if self.detonations_used < i64::from(self.task.max_detonations) {
                        self.release(&[job_id], JobKindPlan::Detonation).await?;
                        self.detonations_used += 1;
                    } else {
                        self.skip_job(job_id, SkipReason::DetonationBudget, None)
                            .await?;
                    }
                }
                self.dirty.insert(c.artifact_id);
            }
            self.drain().await?;
        }
    }

    // ----- events ------------------------------------------------------------

    async fn handle(&mut self, event: ActorEvent) -> Result<()> {
        match event {
            ActorEvent::JobFinished(f) => {
                self.last_event = Instant::now();
                self.job_finished(f).await?;
                self.drain().await?;
                self.decide_detonations().await
            }
            ActorEvent::JobRetrying { job_id } => {
                debug!(task_id = self.task.id, job_id, "job retrying");
                self.last_event = Instant::now();
                // A retried detonation waits for a machine again.
                match self.refresh_open_job(job_id).await? {
                    Some(artifact_id) => self.sync_deadline(artifact_id).await,
                    None => Ok(()),
                }
            }
            ActorEvent::JobStarted { job_id } => {
                self.last_event = Instant::now();
                let Some(artifact_id) = self.refresh_open_job(job_id).await? else {
                    return Ok(());
                };
                // The artifact's budget restarts with its detonation.
                if self
                    .artifacts
                    .get(&artifact_id)
                    .is_some_and(|a| a.state == "running")
                {
                    let deadline = self.artifact_deadline();
                    self.set_deadline(artifact_id, Some(deadline)).await?;
                }
                Ok(())
            }
            ActorEvent::Control(cmd, reply) => {
                self.last_event = Instant::now();
                let result = self.control(cmd).await;
                if matches!(result, Err(ControlError::Internal(_))) {
                    // The command may have stopped half-way: rebuild the
                    // in-memory view from the database before replying.
                    self.recover().await;
                    let _ = reply.send(result);
                    return Ok(());
                }
                let progressed = async {
                    self.drain().await?;
                    self.decide_detonations().await
                }
                .await;
                let _ = reply.send(result);
                progressed
            }
            ActorEvent::Tick => self.tick().await,
        }
    }

    async fn job_finished(&mut self, f: JobFinished) -> Result<()> {
        // The job is done: drop a cancel that raced its completion, so a
        // later rescan or rerun of the same job id doesn't start canceled.
        self.shared.running.remove(f.job_id);
        let Some(artifact_id) = self.refresh_job(f.job_id).await? else {
            debug!(
                task_id = self.task.id,
                job_id = f.job_id,
                "finished job not in task"
            );
            return Ok(());
        };
        match f.outcome {
            JobOutcome::Completed(summary) => {
                self.absorb_job_edges(f.job_id).await?;
                if !summary.changed_shared_keys.is_empty()
                    && let Some(task) =
                        tasks::fetch_task(&self.shared.core.db, self.task.id).await?
                {
                    self.task.shared_data = task.shared_data;
                }
                self.after_outputs(
                    f.job_id,
                    &summary.new_artifacts,
                    &summary.changed_shared_keys,
                )
                .await?;
            }
            JobOutcome::Failed { code, message } => {
                debug!(task_id = self.task.id, job_id = f.job_id, %code, %message, "job failed");
                self.dirty.insert(artifact_id);
            }
            JobOutcome::Canceled | JobOutcome::Skipped => {
                self.dirty.insert(artifact_id);
            }
        }
        Ok(())
    }

    async fn tick(&mut self) -> Result<()> {
        let now = OffsetDateTime::now_utc();
        if !self.deadline_hit && now >= self.task.deadline {
            warn!(
                task_id = self.task.id,
                "task deadline reached, canceling remaining work"
            );
            self.deadline_hit = true;
            self.cancel_all(CancelCause::TaskDeadline).await?;
        }
        let expired: Vec<i64> = self
            .artifacts
            .values()
            .filter(|a| is_open_state(&a.state) && a.deadline.is_some_and(|d| d <= now))
            .map(|a| a.id)
            .collect();
        for id in expired {
            warn!(
                task_id = self.task.id,
                artifact_id = id,
                "artifact deadline reached"
            );
            self.cancel_artifact(id, DescendantPolicy::Keep, CancelCause::ArtifactDeadline)
                .await?;
        }

        let stall = Duration::from_secs(self.shared.core.settings.stall_check_secs);
        if self.last_event.elapsed() > stall && self.jobs.values().any(|j| !j.is_terminal()) {
            warn!("task {}: stall check reloaded state", self.task.id);
            self.last_event = Instant::now();
            self.reload().await?;
            self.dirty.extend(
                self.artifacts
                    .values()
                    .filter(|a| is_open_state(&a.state))
                    .map(|a| a.id),
            );
        }
        self.drain().await?;
        self.decide_detonations().await
    }

    // ----- control -------------------------------------------------------------

    async fn control(&mut self, cmd: ControlCmd) -> Result<(), ControlError> {
        match cmd {
            ControlCmd::CancelTask => {
                self.user_canceled = true;
                self.cancel_all(CancelCause::TaskCanceled)
                    .await
                    .map_err(internal)
            }
            ControlCmd::CancelArtifact {
                artifact_id,
                descendants,
            } => {
                let art = self
                    .artifacts
                    .get(&artifact_id)
                    .ok_or(ControlError::ArtifactNotFound)?;
                if !is_open_state(&art.state) {
                    return Err(ControlError::Conflict("artifact already finished".into()));
                }
                self.cancel_artifact(artifact_id, descendants, CancelCause::User)
                    .await
                    .map_err(internal)
            }
            ControlCmd::CancelJob { job_id } => self.cancel_job(job_id).await,
            ControlCmd::Rescan {
                artifact_id,
                plugins,
                cache,
            } => self.rescan(artifact_id, plugins, cache).await,
            ControlCmd::SetPriority {
                artifact_id,
                priority,
                scope,
            } => self.set_priority(artifact_id, priority, scope).await,
        }
    }

    /// Cancel an artifact's unfinished jobs and mark it canceled; with
    /// [`DescendantPolicy::Cancel`], recurse into children whose every
    /// parent is canceled.
    ///
    /// Jobs are canceled before the artifact is closed: a closed artifact is
    /// never progressed again, so a failure in between must leave it open
    /// for the retry (recovery or the next deadline sweep).
    async fn cancel_artifact(
        &mut self,
        id: i64,
        policy: DescendantPolicy,
        by: CancelCause,
    ) -> Result<()> {
        let mut stack = vec![(id, by)];
        while let Some((id, by)) = stack.pop() {
            let Some(art) = self.artifacts.get(&id) else {
                continue;
            };
            if !(is_open_state(&art.state) || awaiting_admission(art)) {
                continue;
            }
            let drop_reason = art.drop_reason;
            let open: Vec<i64> = self
                .jobs_of(id)
                .filter(|j| !j.is_terminal())
                .map(|j| j.id)
                .collect();
            self.cancel_jobs(&open, with_artifact(by)).await?;
            self.set_artifact_state(id, "canceled", drop_reason, Some(by))
                .await?;
            self.candidates.retain(|(c, _)| *c != id);

            if policy == DescendantPolicy::Cancel {
                for child in self.children_of(id) {
                    let all_parents_canceled = self
                        .parents_of(child)
                        .iter()
                        .all(|p| self.artifacts.get(p).is_some_and(|a| a.state == "canceled"));
                    if all_parents_canceled {
                        stack.push((child, CancelCause::ParentCanceled));
                    }
                }
            }
        }
        Ok(())
    }

    /// Cancel unstarted jobs directly; running ones through their tokens
    /// (their executors report `Canceled`). Either way the job records the
    /// cause and message of `request`.
    async fn cancel_jobs(&mut self, ids: &[i64], request: CancelRequest) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let CancelRequest { cause, message } = request;
        let canceled =
            jobs::cancel_unstarted_jobs(&self.shared.core.db, ids, cause, message).await?;
        for id in ids {
            if canceled.contains(id) {
                if let Some(j) = self.jobs.get_mut(id) {
                    j.state = "canceled".to_string();
                    j.canceled_by = Some(cause);
                    j.error_code = None;
                    j.error_message = Some(message.to_string());
                }
                self.publish_job(*id);
            } else {
                self.shared.running.cancel(*id, request);
            }
        }
        Ok(())
    }

    async fn cancel_all(&mut self, by: CancelCause) -> Result<()> {
        let root = self.artifacts.values().find(|a| a.depth == 0).map(|a| a.id);
        if let Some(root) = root {
            self.cancel_artifact(root, DescendantPolicy::Cancel, by)
                .await?;
        }
        let rest: Vec<i64> = self
            .artifacts
            .values()
            .filter(|a| is_open_state(&a.state) || awaiting_admission(a))
            .map(|a| a.id)
            .collect();
        for id in rest {
            self.cancel_artifact(id, DescendantPolicy::Cancel, by)
                .await?;
        }
        // Final jobs run on the closed root artifact, which canceling it skips.
        let finals: Vec<i64> = self
            .jobs
            .values()
            .filter(|j| is_final(j) && !j.is_terminal())
            .map(|j| j.id)
            .collect();
        self.cancel_jobs(&finals, with_artifact(by)).await
    }

    async fn cancel_job(&mut self, job_id: i64) -> Result<(), ControlError> {
        if !self.jobs.contains_key(&job_id) {
            self.refresh_job(job_id).await.map_err(internal)?;
        }
        let job = self.jobs.get(&job_id).ok_or(ControlError::JobNotFound)?;
        if job.is_terminal() {
            return Err(ControlError::Conflict("job already finished".into()));
        }
        let artifact_id = job.artifact_id;
        self.cancel_jobs(&[job_id], JOB_CANCELED)
            .await
            .map_err(internal)?;
        self.dirty.insert(artifact_id);
        Ok(())
    }

    async fn rescan(
        &mut self,
        id: i64,
        plugins: Vec<String>,
        cache: CacheUse,
    ) -> Result<(), ControlError> {
        let art = self
            .artifacts
            .get(&id)
            .cloned()
            .ok_or(ControlError::ArtifactNotFound)?;
        let targets = match plan_rescan(&art, self.jobs_of(id), &plugins)? {
            RescanPlan::Rerun(targets) => targets,
            RescanPlan::Analyze => {
                self.user_canceled = false;
                self.reset_final_jobs().await.map_err(internal)?;
                let sample = ensure_sample_for_artifact(&self.shared.core, &art)
                    .await
                    .map_err(internal)?;
                self.upgrade(id, sample.id, art.depth)
                    .await
                    .map_err(internal)?;
                let selected = (!plugins.is_empty()).then_some(plugins);
                return self.plan_jobs(id, selected).await.map_err(internal);
            }
        };
        let db = self.shared.core.db.clone();

        // Rescanning reopens the task; it no longer counts as canceled, and
        // its task connectors push again once it completes.
        self.user_canceled = false;
        self.reset_final_jobs().await.map_err(internal)?;
        if targets.is_empty() {
            return Ok(());
        }
        // Reopen first: if a reset below fails, the artifact is open and
        // progression (or recovery) still handles the reset jobs.
        self.reopen_artifact(id).await.map_err(internal)?;
        for j in &targets {
            jobs::reset_job_for_rescan(&db, j.id, cache == CacheUse::Bypass)
                .await
                .map_err(|e| internal(e.into()))?;
            if j.kind == "detonation" && !matches!(j.state.as_str(), "blocked" | "skipped") {
                self.detonations_used = (self.detonations_used - 1).max(0);
            }
            self.refresh_job(j.id).await.map_err(internal)?;
            self.publish_job(j.id);
        }
        self.dirty.insert(id);
        Ok(())
    }

    /// Put every finished final job back to `blocked`, for
    /// [`try_finish`](Self::try_finish) to release once the task is quiet.
    async fn reset_final_jobs(&mut self) -> Result<()> {
        let finished: Vec<i64> = self
            .jobs
            .values()
            .filter(|j| is_final(j) && j.is_terminal())
            .map(|j| j.id)
            .collect();
        for id in finished {
            jobs::reset_job_for_rescan(&self.shared.core.db, id, true).await?;
            self.refresh_job(id).await?;
            self.publish_job(id);
        }
        Ok(())
    }

    async fn set_priority(
        &mut self,
        id: i64,
        priority: i64,
        scope: PriorityScope,
    ) -> Result<(), ControlError> {
        if !self.artifacts.contains_key(&id) {
            return Err(ControlError::ArtifactNotFound);
        }
        let mut ids = vec![id];
        if scope == PriorityScope::Subtree {
            let mut seen = HashSet::from([id]);
            let mut i = 0;
            while i < ids.len() {
                for c in self.children_of(ids[i]) {
                    if seen.insert(c) {
                        ids.push(c);
                    }
                }
                i += 1;
            }
        }
        let db = self.shared.core.db.clone();
        for a in ids {
            artifacts::set_artifact_priority(&db, a, priority)
                .await
                .map_err(|e| internal(e.into()))?;
            jobs::set_job_priority_for_artifact(&db, a, priority)
                .await
                .map_err(|e| internal(e.into()))?;
            if let Some(art) = self.artifacts.get_mut(&a) {
                art.priority = priority;
            }
            let job_ids: Vec<i64> = self
                .by_artifact
                .get(&a)
                .into_iter()
                .flatten()
                .copied()
                .collect();
            for j in job_ids {
                if let Some(job) = self.jobs.get_mut(&j)
                    && matches!(job.state.as_str(), "blocked" | "ready")
                {
                    job.priority = priority;
                }
            }
        }
        Ok(())
    }

    // ----- completion -----------------------------------------------------------

    /// Finalize the task when no work is left. Returns `true` when finished.
    ///
    /// Once everything else is quiet, the task connectors run (when the task
    /// completed) and the task finalizes after them.
    async fn try_finish(&mut self) -> Result<bool> {
        let busy = self
            .jobs
            .values()
            .any(|j| !is_final(j) && matches!(j.state.as_str(), "blocked" | "ready" | "running"));
        if busy || !self.candidates.is_empty() || self.artifacts.values().any(awaiting_admission) {
            return Ok(false);
        }

        let status = self.final_status();
        self.release_final_jobs(status).await?;
        if self
            .jobs
            .values()
            .any(|j| is_final(j) && matches!(j.state.as_str(), "ready" | "running"))
        {
            return Ok(false);
        }

        let task_id = self.task.id;
        // Like the status, the error count leaves task connectors out.
        let error_count = self
            .jobs
            .values()
            .filter(|j| !is_final(j) && j.state == "failed")
            .count();
        let artifact_count = self.artifacts.values().filter(|a| a.analyze).count();
        // What the task deadline cut off is there as canceled artifacts. When
        // it only stopped task connectors, nothing is missing.
        let partial = !task_gaps(self.artifacts.values(), self.jobs.values()).is_empty();
        let reports =
            plugin_reports::fetch_plugin_reports_for_task(&self.shared.core.db, task_id).await?;
        let verdict = task_verdict(&reports);

        tasks::finalize_task(
            &self.shared.core.db,
            task_id,
            &TaskFinalization {
                status,
                error_count: i32::try_from(error_count).unwrap_or(i32::MAX),
                artifact_count: i32::try_from(artifact_count).unwrap_or(i32::MAX),
                partial,
                verdict_classification: verdict.and_then(|r| r.classification),
                verdict_score: verdict.and_then(|r| r.score),
                verdict_artifact_id: verdict.map(|r| r.artifact_id),
            },
        )
        .await?;
        self.publish(LiveEvent::task(task_id, status));
        info!(
            task_id,
            status = status.as_str(),
            error_count,
            artifact_count,
            partial,
            "task finished"
        );
        self.warn_unmatched_submission_rules();
        self.emit(match status {
            TaskState::Canceled => Event::TaskCanceled { task_id },
            TaskState::Failed => Event::TaskFailed { task_id },
            _ => Event::TaskCompleted { task_id },
        });
        Ok(true)
    }

    /// The state the task finalizes in. Final jobs do not count: a failing
    /// task connector never fails the task.
    fn final_status(&self) -> TaskState {
        let root_jobs: Vec<&Job> = self
            .artifacts
            .values()
            .find(|a| a.depth == 0)
            .map(|root| self.jobs_of(root.id).filter(|j| !is_final(j)).collect())
            .unwrap_or_default();
        if self.user_canceled {
            TaskState::Canceled
        } else if self.deadline_hit {
            TaskState::Completed
        } else if !root_jobs.is_empty() && root_jobs.iter().all(|j| j.state == "failed") {
            TaskState::Failed
        } else {
            TaskState::Completed
        }
    }

    /// Start the final-stage jobs of a task that completed on its own, or
    /// skip their blocked jobs when it did not.
    async fn release_final_jobs(&mut self, status: TaskState) -> Result<()> {
        let eligible = status == TaskState::Completed && !self.deadline_hit && !self.user_canceled;
        if eligible && let Some(root) = self.artifacts.values().find(|a| a.depth == 0).cloned() {
            let routing = self.shared.routing.load_full();
            let existing: HashSet<String> =
                self.jobs_of(root.id).map(|j| j.analyzer.clone()).collect();
            let max_attempts =
                i16::try_from(self.shared.core.settings.max_attempts).unwrap_or(i16::MAX);
            // The task's plugin selection does not gate final-stage jobs.
            let missing: Vec<String> = routing
                .final_analyzers()
                .filter(|c| !self.task.excluded_plugins.contains(&c.name))
                .filter(|c| !existing.contains(&c.name))
                .map(|c| c.name.clone())
                .collect();
            for name in missing {
                let job = jobs::insert_job(
                    &self.shared.core.db,
                    &NewJob {
                        task_id: self.task.id,
                        artifact_id: root.id,
                        kind: JobKindPlan::Host.as_str(),
                        analyzer: &name,
                        stage: Stage::Final.as_str(),
                        priority: root.priority,
                        state: "blocked",
                        max_attempts,
                        ignore_cache: true,
                        cache_key: None,
                        snapshot_id: None,
                        guest_plugins: None,
                        detonation: None,
                    },
                )
                .await?;
                self.publish(LiveEvent::job(&job));
                self.put_job(job);
            }
        }
        let blocked: Vec<i64> = self
            .jobs
            .values()
            .filter(|j| is_final(j) && j.state == "blocked")
            .map(|j| j.id)
            .collect();
        if blocked.is_empty() {
            return Ok(());
        }
        if eligible {
            self.release(&blocked, JobKindPlan::Host).await
        } else {
            for id in blocked {
                self.skip_job(id, SkipReason::TaskIncomplete, None).await?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
