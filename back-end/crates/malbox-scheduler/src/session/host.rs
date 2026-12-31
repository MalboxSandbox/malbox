//! Host plugins in a detonation: their seats in the session, the requests
//! they send, and the handler that carries those requests from the plugin
//! manager into the session loop.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use malbox_database::outcome::StopReason;
use malbox_guest::launch::LaunchSpec;
use malbox_plugin_manager::discovery::types::PluginId;
use malbox_plugin_manager::manager::handle::SessionHandler;
use malbox_plugin_transport::session::{SessionEvent, SessionRequest, SessionResponse};
use serde_json::json;
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::io::{ExecOut, FileMode, PushError, Run};
use super::reboot::RebootError;
use super::{EventSender, Flow, Incoming, Launched, Phase, Session, bus, sleep_until};
use crate::capabilities::Controlled;
use crate::package;

/// Events a participant has not picked up yet, at most; beyond that the
/// oldest are dropped.
const QUEUE_CAPACITY: usize = 1024;
/// Bytes of a command's stdout, and of its stderr, returned to the plugin
/// running the detonation.
const OUTPUT_LIMIT: usize = 262_144;
/// How long a host process creator may take to answer a launch or resume
/// request.
pub(crate) const HOST_LAUNCH_TIMEOUT: Duration = Duration::from_mins(1);
/// How long host plugins get to return once the session has stopped.
pub(crate) const PARTICIPANT_GRACE: Duration = Duration::from_secs(30);

/// Asks a host process creator to create the sample: `{spec}`. Answered
/// with `Launched` or `LaunchFailed` naming the event's `seq`.
pub(crate) const LAUNCH_REQUEST: &str = "launch.request";
/// Asks a host process creator to resume the sample: `{pid}`. Answered with
/// `Ack`.
pub(crate) const RESUME_REQUEST: &str = "resume.request";

/// Where the answer to one request goes.
pub(crate) type Reply = oneshot::Sender<SessionResponse>;

/// A host plugin taking part in the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Participant {
    pub(crate) name: String,
    /// The plugin runs the detonation.
    pub(crate) runs_detonation: bool,
    /// The plugin creates the sample process.
    pub(crate) creates_process: bool,
}

/// The refusal of a report request: a detonation never serves reports.
fn report_refusal(request: &SessionRequest) -> Option<SessionResponse> {
    matches!(
        request,
        SessionRequest::ReportIndex | SessionRequest::Report { .. }
    )
    .then(|| {
        refusal(
            "unsupported",
            "reports are only available to final-stage plugins",
        )
    })
}

/// An error answer.
pub(crate) fn refusal(code: &str, message: impl Into<String>) -> SessionResponse {
    SessionResponse::Err {
        code: code.to_string(),
        message: message.into(),
    }
}

fn stopped() -> SessionResponse {
    refusal("stopped", "the detonation has ended")
}

/// Whether a wait for `kinds` takes `event`: any kind when `kinds` is
/// empty, and the session's own `stop` always.
fn wanted(kinds: &[String], event: &SessionEvent) -> bool {
    kinds.is_empty()
        || (event.kind == bus::STOP && event.source == bus::SESSION_SOURCE)
        || kinds.contains(&event.kind)
}

/// A `Wait` that found no event and is held until one arrives.
struct Parked {
    kinds: Vec<String>,
    deadline: Instant,
    reply: Reply,
}

/// One participant's state in the session.
#[expect(
    clippy::struct_excessive_bools,
    reason = "two granted jobs and two lifecycle states, each independent"
)]
pub(crate) struct Seat {
    pub(crate) name: String,
    /// The plugin runs the detonation.
    pub(crate) runs_detonation: bool,
    /// The plugin creates the sample process.
    pub(crate) creates_process: bool,
    /// The plugin sent `Ready`.
    pub(crate) ready: bool,
    /// The plugin's task has ended.
    pub(crate) done: bool,
    /// Events the plugin has not picked up yet.
    queue: VecDeque<SessionEvent>,
    parked: Option<Parked>,
}

impl Seat {
    pub(crate) fn new(participant: Participant) -> Self {
        Self {
            name: participant.name,
            runs_detonation: participant.runs_detonation,
            creates_process: participant.creates_process,
            ready: false,
            done: false,
            queue: VecDeque::new(),
            parked: None,
        }
    }

    /// Why the seat may not send `request`; `None` when it may. Every seat
    /// observes; the plugin creating the process answers launch requests;
    /// the plugin running the detonation sends the rest.
    fn refuses(&self, request: &SessionRequest) -> Option<&'static str> {
        let observing = matches!(
            request,
            SessionRequest::Ready
                | SessionRequest::Wait { .. }
                | SessionRequest::Ack { .. }
                | SessionRequest::Emit { .. }
                | SessionRequest::Note { .. }
                | SessionRequest::Remaining
        );
        let answering = matches!(
            request,
            SessionRequest::Launched { .. } | SessionRequest::LaunchFailed { .. }
        );
        if observing {
            None
        } else if answering {
            (!self.creates_process).then_some(
                "only the plugin that creates the sample process may answer launch requests",
            )
        } else {
            (!self.runs_detonation)
                .then_some("only the plugin that runs the detonation may send this request")
        }
    }

    /// Hand `event` to the plugin: to its parked wait when that takes it,
    /// else onto its queue.
    pub(crate) fn deliver(&mut self, event: &SessionEvent) {
        if self.done {
            return;
        }
        if let Some(parked) = self.parked.take_if(|p| wanted(&p.kinds, event)) {
            // The plugin gave up on the request: nobody to tell.
            let _ = parked.reply.send(SessionResponse::Event {
                event: Some(event.clone()),
            });
            return;
        }
        if self.queue.len() == QUEUE_CAPACITY {
            self.queue.pop_front();
        }
        self.queue.push_back(event.clone());
    }

    /// Answer a `Wait`: the first queued event it takes, else hold it for
    /// up to `timeout`.
    fn wait(&mut self, kinds: Vec<String>, timeout: Duration, reply: Reply) {
        let found = self
            .queue
            .iter()
            .position(|event| wanted(&kinds, event))
            .and_then(|at| self.queue.remove(at));
        if found.is_some() || timeout.is_zero() {
            let _ = reply.send(SessionResponse::Event { event: found });
            return;
        }
        // The SDK keeps one wait in flight per plugin, so an earlier parked
        // wait was abandoned by it.
        self.parked = Some(Parked {
            kinds,
            deadline: Instant::now() + timeout,
            reply,
        });
    }

    /// Answer a parked wait whose time is up with no event.
    fn expire(&mut self, now: Instant) {
        if let Some(parked) = self.parked.take_if(|p| p.deadline <= now) {
            let _ = parked.reply.send(SessionResponse::Event { event: None });
        }
    }

    /// The plugin's task ended: nothing more is delivered to it.
    pub(crate) fn finish(&mut self) {
        self.done = true;
        self.parked = None;
        self.queue.clear();
    }
}

/// Carries the session requests of the detonation's host plugins from the
/// plugin manager into the session loop.
pub(crate) struct Handler {
    inbox: EventSender,
    /// Seat index by plugin name.
    seats: BTreeMap<String, usize>,
}

impl Handler {
    pub(crate) fn new(inbox: EventSender, participants: &[Participant]) -> Self {
        Self {
            inbox,
            seats: participants
                .iter()
                .enumerate()
                .map(|(index, p)| (p.name.clone(), index))
                .collect(),
        }
    }
}

impl SessionHandler for Handler {
    fn handle(
        &self,
        plugin: PluginId,
        request: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Vec<u8>> + Send>> {
        let inbox = self.inbox.clone();
        let seat = self.seats.get(plugin.as_str()).copied();
        Box::pin(async move {
            let response = match (seat, serde_json::from_slice::<SessionRequest>(&request)) {
                (None, _) => refusal("invalid", "the plugin is not part of this detonation"),
                (_, Err(e)) => refusal("invalid", format!("undecodable request: {e}")),
                (Some(participant), Ok(request)) => {
                    let (reply, answer) = oneshot::channel();
                    let forwarded = inbox.send(Incoming::Request {
                        participant,
                        request,
                        reply,
                    });
                    match forwarded {
                        // A dropped reply means the session ended meanwhile.
                        Ok(()) => answer.await.unwrap_or_else(|_| stopped()),
                        Err(_) => stopped(),
                    }
                }
            };
            // Responses hold strings, numbers and JSON values only.
            serde_json::to_vec(&response).unwrap_or_default()
        })
    }
}

/// Lossy text of at most [`OUTPUT_LIMIT`] bytes of `bytes`, and whether
/// anything was cut.
fn capped(bytes: &[u8]) -> (String, bool) {
    let cut = bytes.len() > OUTPUT_LIMIT;
    let kept = &bytes[..bytes.len().min(OUTPUT_LIMIT)];
    (String::from_utf8_lossy(kept).into_owned(), cut)
}

impl Session<'_> {
    /// Hand `event` to every host plugin.
    pub(super) fn deliver(&mut self, event: &SessionEvent) {
        for seat in &mut self.seats {
            seat.deliver(event);
        }
    }

    /// Answer the parked waits whose time is up.
    pub(super) fn expire_waits(&mut self, now: Instant) {
        for seat in &mut self.seats {
            seat.expire(now);
        }
    }

    /// When the next parked wait runs out.
    pub(super) fn next_expiry(&self) -> Option<Instant> {
        self.seats
            .iter()
            .filter_map(|seat| seat.parked.as_ref().map(|p| p.deadline))
            .min()
    }

    /// Run `work` to its end while answering what arrives in the inbox.
    /// `work` must not need the session itself.
    pub(super) async fn serve_while<T>(&mut self, work: impl Future<Output = T>) -> T {
        tokio::pin!(work);
        loop {
            let expiry = self.next_expiry();
            tokio::select! {
                done = &mut work => return done,
                Some(incoming) = self.rx.recv() => self.handle(incoming),
                () = sleep_until(expiry) => self.expire_waits(Instant::now()),
            }
        }
    }

    /// Run a command in the guest while answering the inbox.
    pub(super) async fn guest_exec(
        &mut self,
        argv: &[String],
        cwd: Option<&str>,
        env: &BTreeMap<String, String>,
        run: Run,
    ) -> Result<ExecOut, String> {
        let channel = Arc::clone(&self.channel);
        self.serve_while(channel.exec(argv, cwd, env, run)).await
    }

    /// Copy host file `host` to `guest` while answering the inbox.
    pub(super) async fn guest_push(
        &mut self,
        host: &Path,
        guest: &str,
        mode: FileMode,
    ) -> Result<(), PushError> {
        let channel = Arc::clone(&self.channel);
        self.serve_while(channel.push(host, guest, mode)).await
    }

    /// Wait `duration`, or until the job is canceled, while answering the
    /// inbox.
    pub(super) async fn pause(&mut self, duration: Duration) {
        let cancel = self.cancel;
        self.serve_while(async {
            tokio::select! {
                () = tokio::time::sleep(duration) => {}
                () = cancel.cancelled() => {}
            }
        })
        .await;
    }

    /// Wait for process creator plugin `name` to answer `call`, up to
    /// [`HOST_LAUNCH_TIMEOUT`] and no longer than the job runs, while
    /// answering the inbox.
    pub(super) async fn creator_answer<T>(
        &mut self,
        name: &str,
        call: impl Future<Output = Result<T, String>>,
    ) -> Result<T, String> {
        self.answer_within(call, || format!("process creator '{name}' did not answer"))
            .await
    }

    /// Wait for the guest agent to answer `call`, up to
    /// [`HOST_LAUNCH_TIMEOUT`] and no longer than the job runs, while
    /// answering the inbox.
    pub(super) async fn agent_answer<T>(
        &mut self,
        call: impl Future<Output = Result<T, String>>,
    ) -> Result<T, String> {
        self.answer_within(call, || {
            format!(
                "the guest agent did not answer within {} s",
                HOST_LAUNCH_TIMEOUT.as_secs()
            )
        })
        .await
    }

    /// Run `call` up to [`HOST_LAUNCH_TIMEOUT`] and no longer than the job
    /// runs, while answering the inbox; `silent` says why when it runs out.
    async fn answer_within<T>(
        &mut self,
        call: impl Future<Output = Result<T, String>>,
        silent: impl FnOnce() -> String,
    ) -> Result<T, String> {
        let cancel = self.cancel;
        self.serve_while(async {
            tokio::select! {
                answer = tokio::time::timeout(HOST_LAUNCH_TIMEOUT, call) => {
                    answer.unwrap_or_else(|_| Err(silent()))
                }
                () = cancel.cancelled() => Err("the detonation was canceled".to_string()),
            }
        })
        .await
    }

    /// Serve the inbox until `done` holds. `false` when `deadline` passed
    /// or the job was canceled first.
    pub(super) async fn pump_until(
        &mut self,
        deadline: Instant,
        done: impl Fn(&Self) -> bool,
    ) -> bool {
        let cancel = self.cancel;
        loop {
            self.drain_inbox();
            if done(self) {
                return true;
            }
            let now = Instant::now();
            if now >= deadline || cancel.is_cancelled() {
                return false;
            }
            self.expire_waits(now);
            let wake = self.next_expiry().map_or(deadline, |at| at.min(deadline));
            tokio::select! {
                () = tokio::time::sleep_until(wake) => {}
                () = cancel.cancelled() => {}
                Some(incoming) = self.rx.recv() => self.handle(incoming),
            }
        }
    }

    /// The READY gate for host plugins: wait until every one sent `Ready`
    /// (or ended), then answer what was held back.
    pub(super) async fn open_gate(&mut self, deadline: Instant) {
        self.pump_until(deadline, |s| {
            s.seats.iter().all(|seat| seat.ready || seat.done)
        })
        .await;
        for seat in &self.seats {
            if seat.ready {
                self.timeline.push("ready", seat.name.clone());
            } else {
                self.timeline
                    .error("ready", format!("{} not ready", seat.name));
            }
        }
        self.phase = Phase::Running;
        for (who, request, reply) in std::mem::take(&mut self.deferred) {
            self.request(who, request, reply);
        }
    }

    /// Wait until every host plugin still running acknowledged event
    /// `seq`; note the ones that did not by `deadline`.
    pub(super) async fn await_acks(&mut self, seq: u64, deadline: Instant) {
        let waiting: Vec<usize> = self
            .seats
            .iter()
            .enumerate()
            .filter(|(_, seat)| !seat.done)
            .map(|(index, _)| index)
            .collect();
        if waiting.is_empty() {
            return;
        }
        let acked = |s: &Self, index: usize| s.acks.contains(&(index, seq)) || s.seats[index].done;
        self.pump_until(deadline, |s| waiting.iter().all(|index| acked(s, *index)))
            .await;
        for index in waiting {
            if !acked(self, index) {
                let name = self.seats[index].name.clone();
                self.timeline.error(
                    bus::SAMPLE_CREATED,
                    format!("{name} did not acknowledge in time"),
                );
            }
        }
    }

    /// Have host process creator `index` create the sample.
    pub(super) async fn host_launch(
        &mut self,
        index: usize,
        spec: &LaunchSpec,
    ) -> Result<Launched, String> {
        let event = self
            .bus
            .number(bus::SESSION_SOURCE, LAUNCH_REQUEST, json!({ "spec": spec }));
        let seq = event.seq;
        let Some(seat) = self.seats.get_mut(index) else {
            return Err("the process creator is not part of this detonation".into());
        };
        seat.deliver(&event);
        let name = seat.name.clone();
        self.pump_until(Instant::now() + HOST_LAUNCH_TIMEOUT, |s| {
            s.launch_answers.contains_key(&seq) || s.seats[index].done
        })
        .await;
        self.launch_answers
            .remove(&seq)
            .unwrap_or_else(|| Err(format!("process creator '{name}' did not answer")))
    }

    /// Have host process creator `index` resume the sample it created
    /// suspended.
    pub(super) async fn host_resume(&mut self, index: usize, pid: u32) -> Result<(), String> {
        let event = self
            .bus
            .number(bus::SESSION_SOURCE, RESUME_REQUEST, json!({ "pid": pid }));
        let seq = event.seq;
        let Some(seat) = self.seats.get_mut(index) else {
            return Err("the process creator is not part of this detonation".into());
        };
        seat.deliver(&event);
        let name = seat.name.clone();
        let acked = self
            .pump_until(Instant::now() + HOST_LAUNCH_TIMEOUT, |s| {
                s.acks.contains(&(index, seq)) || s.seats[index].done
            })
            .await;
        if self.acks.contains(&(index, seq)) {
            Ok(())
        } else if acked {
            Err(format!(
                "process creator '{name}' ended without resuming the sample"
            ))
        } else {
            Err(format!("process creator '{name}' did not answer"))
        }
    }

    /// Answer one request of participant `who`, or queue it: before the
    /// gate opens, and when it is an operation of the runner that takes time.
    pub(super) fn request(&mut self, who: usize, request: SessionRequest, reply: Reply) {
        let Some(seat) = self.seats.get_mut(who) else {
            let _ = reply.send(refusal("invalid", "unknown participant"));
            return;
        };
        if let Some(refused) = report_refusal(&request) {
            let _ = reply.send(refused);
            return;
        }
        if let Some(why) = seat.refuses(&request) {
            let _ = reply.send(refusal("forbidden", why));
            return;
        }
        if self.phase == Phase::Stopped && !matches!(request, SessionRequest::Wait { .. }) {
            let _ = reply.send(stopped());
            return;
        }
        // A `Wait` is answered too: parked waits expire while the gate is
        // closed, so a ready plugin's call never outlives its own timeout.
        let early = matches!(
            request,
            SessionRequest::Ready
                | SessionRequest::Wait { .. }
                | SessionRequest::Plan
                | SessionRequest::Remaining
                | SessionRequest::Note { .. }
                | SessionRequest::Emit { .. }
        );
        if self.phase == Phase::Gathering && !early {
            self.deferred.push_back((who, request, reply));
            return;
        }
        let response = match request {
            SessionRequest::Ready => {
                seat.ready = true;
                SessionResponse::Ok
            }
            SessionRequest::Wait { kinds, timeout_ms } => {
                seat.wait(kinds, Duration::from_millis(timeout_ms), reply);
                return;
            }
            SessionRequest::Plan => match (&self.plan, &self.plan_error) {
                (Some(plan), _) => SessionResponse::Plan {
                    package: plan.package.clone(),
                    spec: plan.spec.clone(),
                },
                (None, error) => refusal(
                    "failed",
                    error.clone().unwrap_or_else(|| "no launch plan".into()),
                ),
            },
            SessionRequest::Remaining => SessionResponse::Remaining {
                millis: u64::try_from(self.remaining().as_millis()).unwrap_or(u64::MAX),
            },
            SessionRequest::Note { text } => {
                let line = format!("{}: {text}", seat.name);
                self.timeline.push("note", line);
                SessionResponse::Ok
            }
            SessionRequest::Emit { kind, data } => {
                let source = seat.name.clone();
                self.timeline.plugin_event(&source, &kind);
                self.publish(&source, &kind, data);
                SessionResponse::Ok
            }
            SessionRequest::Ack { seq } => {
                self.acks.insert((who, seq));
                SessionResponse::Ok
            }
            SessionRequest::Launched {
                request,
                pid,
                suspended,
            } => {
                self.launch_answers.insert(
                    request,
                    Ok(Launched {
                        pid: Some(pid),
                        suspended,
                    }),
                );
                SessionResponse::Ok
            }
            SessionRequest::LaunchFailed { request, message } => {
                self.launch_answers.insert(request, Err(message));
                SessionResponse::Ok
            }
            SessionRequest::Input { .. } | SessionRequest::Screenshot => {
                refusal("unsupported", "GUI input is not implemented")
            }
            SessionRequest::Launch { .. }
            | SessionRequest::RunPackage
            | SessionRequest::Exec { .. }
            | SessionRequest::PushFile { .. }
            | SessionRequest::Kill { .. }
            | SessionRequest::Reboot
            | SessionRequest::Stop => {
                self.deferred.push_back((who, request, reply));
                return;
            }
            _ => refusal("invalid", "unknown request"),
        };
        let _ = reply.send(response);
    }

    /// The plan's launch spec, after its prepare steps ran (once). The
    /// process creator is resolved first, so one that cannot start the
    /// package is refused before the steps change the guest.
    async fn planned_spec(&mut self) -> Result<LaunchSpec, String> {
        if let Some(e) = &self.plan_error {
            return Err(e.clone());
        }
        if !self.prepared {
            self.creator()?;
            if !self.prepare().await? {
                return Err("the detonation was canceled".into());
            }
            self.prepared = true;
        }
        self.plan
            .as_ref()
            .map(|plan| plan.spec.clone())
            .ok_or_else(|| "no launch plan".to_string())
    }

    /// Carry out an operation of the runner that takes time.
    pub(super) async fn execute(
        &mut self,
        who: usize,
        request: SessionRequest,
    ) -> (SessionResponse, Flow) {
        let name = self
            .seats
            .get(who)
            .map(|seat| seat.name.clone())
            .unwrap_or_default();
        let response = match request {
            SessionRequest::Launch { spec } => {
                let spec = match spec {
                    Some(spec) => Ok(spec),
                    None => self.planned_spec().await,
                };
                let launched = match spec {
                    Ok(spec) => self.launch(spec).await,
                    Err(e) => Err(e),
                };
                match launched {
                    Ok(sample) => SessionResponse::Process {
                        // 0 when the channel reports no PID.
                        pid: sample.pid,
                        image: sample.image,
                        suspended: sample.suspended,
                    },
                    Err(e) => {
                        self.timeline.error("launch", e.clone());
                        self.launch_failure = Some(e.clone());
                        refusal("failed", e)
                    }
                }
            }
            SessionRequest::RunPackage => self.run_package().await,
            SessionRequest::Exec { argv, timeout_ms } => {
                self.runner_exec(&name, &argv, timeout_ms).await
            }
            SessionRequest::PushFile {
                host_path,
                guest_name,
            } => self.runner_push(&name, &host_path, &guest_name).await,
            SessionRequest::Kill { pid } => self.runner_kill(&name, pid).await,
            SessionRequest::Reboot => match self.reboot().await {
                Ok(()) => SessionResponse::Ok,
                Err(RebootError::Refused(why)) => refusal("unsupported", why),
                Err(RebootError::Failed(e)) => {
                    let message = e.to_string();
                    self.fatal = Some(e);
                    return (
                        refusal("failed", message),
                        Flow::Stop(StopReason::RebootFailed),
                    );
                }
            },
            SessionRequest::Stop => {
                return (SessionResponse::Ok, Flow::Stop(StopReason::RunnerEnded));
            }
            _ => refusal("invalid", "unknown request"),
        };
        (response, Flow::Continue)
    }

    /// Launch the package's spec for the runner and apply its rules from now
    /// on.
    async fn run_package(&mut self) -> SessionResponse {
        if self.launched_at.is_some() {
            return refusal("invalid", "the sample was already launched");
        }
        let launched = match self.planned_spec().await {
            Ok(spec) => match self.rule_need_unmet() {
                Some(refused) => Err(refused),
                None => self.launch(spec).await,
            },
            Err(e) => Err(e),
        };
        match launched {
            Ok(sample) => {
                self.rules_active = true;
                SessionResponse::Process {
                    pid: sample.pid,
                    image: sample.image,
                    suspended: sample.suspended,
                }
            }
            Err(e) => {
                self.timeline.error("launch", e.clone());
                self.launch_failure = Some(e.clone());
                refusal("failed", e)
            }
        }
    }

    /// Why the process creator cannot serve the package's rules, which
    /// apply once the runner runs the package. Its needs without rules were
    /// checked when it was resolved.
    fn rule_need_unmet(&self) -> Option<String> {
        let name = self.summary.process_creator.as_deref()?;
        self.unmet_need(name, Controlled::No)
    }

    /// Run the runner's command in the guest and return its capped output.
    async fn runner_exec(
        &mut self,
        name: &str,
        argv: &[String],
        timeout_ms: u64,
    ) -> SessionResponse {
        let run = Run::Wait(Duration::from_millis(timeout_ms));
        match self.guest_exec(argv, None, &BTreeMap::new(), run).await {
            Ok(out) => {
                self.timeline.push(
                    "exec",
                    format!(
                        "{name}: {} ended with {}",
                        argv.join(" "),
                        out.exit_code
                            .map_or_else(|| "a timeout".to_string(), |c| format!("code {c}"))
                    ),
                );
                let (stdout, cut_stdout) = capped(&out.stdout);
                let (stderr, cut_stderr) = capped(&out.stderr);
                SessionResponse::Exec {
                    exit_code: out.exit_code,
                    stdout,
                    stderr,
                    truncated: cut_stdout || cut_stderr,
                }
            }
            Err(e) => refusal("failed", e),
        }
    }

    /// Copy the runner's host file into the guest sample dir under the
    /// sanitised `guest_name`.
    async fn runner_push(
        &mut self,
        name: &str,
        host_path: &str,
        guest_name: &str,
    ) -> SessionResponse {
        let guest = package::sanitize_file_name(guest_name);
        if guest.is_empty() {
            return refusal(
                "invalid",
                format!("unusable guest file name {guest_name:?}"),
            );
        }
        match self
            .guest_push(Path::new(host_path), &guest, FileMode::Regular)
            .await
        {
            Ok(()) => {
                self.timeline
                    .push("push", format!("{name}: {host_path} as {guest}"));
                SessionResponse::Ok
            }
            Err(e) => refusal("failed", e.to_string()),
        }
    }

    /// Kill a process tree for the runner, through the guest agent.
    async fn runner_kill(&mut self, name: &str, pid: u32) -> SessionResponse {
        let agent = Arc::clone(&self.agent);
        match self.agent_answer(agent.kill_process(pid)).await {
            Ok(()) => {
                self.running_root.take_if(|root| *root == pid);
                self.timeline.push("kill", format!("{name}: pid {pid}"));
                SessionResponse::Ok
            }
            Err(e) => refusal("failed", e),
        }
    }
}
