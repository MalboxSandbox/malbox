//! A host plugin's part in one detonation.
//!
//! Three threads share the work:
//!
//! - the **pump** (the runtime thread) owns the session client, whose
//!   iceoryx2 ports are not thread-safe: it sends every queued request and
//!   hands each response back to its caller;
//! - the **dispatcher** turns session events into `on_event` calls, sends
//!   READY and acknowledgements, and serves launch and resume requests when
//!   the plugin creates the sample process;
//! - the **runner**, when the plugin runs the detonation, calls
//!   [`RunDetonation::run_detonation`](crate::plugin::host::RunDetonation::run_detonation)
//!   and stops the detonation when it returns.

use std::collections::VecDeque;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::thread::{Scope, ScopedJoinHandle};
use std::time::Duration;

use malbox_plugin_transport::ipc::{PendingSessionCall, SessionClient};
use malbox_plugin_transport::session::{SessionRequest, SessionResponse};
use tracing::warn;

use crate::context::Context;
use crate::detonation::{CALL_SLACK, Detonation, decode_response, unexpected};
use crate::error::{Result, SdkError, SessionErrorCode};
use crate::event::{DetonationStop, Event, SessionMapped, from_session};
use crate::plugin::host::{HostJobs, HostPlugin};

/// How long the dispatcher's parked wait lasts on the daemon side.
const WAIT_MILLIS: u64 = 500;
/// Requests in flight at once; the session service admits four per client.
const MAX_IN_FLIGHT: usize = 3;
/// Pump loops without progress before it polls less often.
const FAST_LOOPS: u32 = 50;
const FAST_POLL: Duration = Duration::from_millis(2);
const SLOW_POLL: Duration = Duration::from_millis(20);

/// One request for the pump to send.
struct Call {
    request: Vec<u8>,
    timeout: Duration,
    reply: SyncSender<Result<Vec<u8>>>,
}

/// A handle that sends session requests through the pump; usable from any
/// thread while the detonation runs.
#[derive(Debug, Clone)]
pub(crate) struct SessionLink {
    tx: Sender<Call>,
}

impl std::fmt::Debug for Call {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Call")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

fn ended() -> SdkError {
    SdkError::Channel("the detonation has ended".into())
}

impl SessionLink {
    /// Send an encoded request and block for the encoded response.
    fn raw(&self, request: Vec<u8>, timeout: Duration) -> Result<Vec<u8>> {
        let (reply, answer) = mpsc::sync_channel(1);
        self.tx
            .send(Call {
                request,
                timeout,
                reply,
            })
            .map_err(|_| ended())?;
        answer.recv().map_err(|_| ended())?
    }

    /// Send `request` and decode the answer, turning an error response
    /// into [`SdkError::Session`].
    pub(crate) fn call(
        &self,
        request: &SessionRequest,
        timeout: Duration,
    ) -> Result<SessionResponse> {
        decode_response(&self.raw(serde_json::to_vec(request)?, timeout)?)
    }

    /// Send a quick request whose only successful answer is `Ok`.
    pub(crate) fn command(&self, request: &SessionRequest) -> Result<()> {
        match self.call(request, CALL_SLACK)? {
            SessionResponse::Ok => Ok(()),
            _ => Err(unexpected()),
        }
    }

    /// End the detonation; one that has ended already is fine, any other
    /// failure is only logged.
    fn stop(&self) {
        match self.call(&SessionRequest::Stop, CALL_SLACK) {
            Ok(_) => {}
            Err(e) if is_stopped(&e) => {}
            Err(e) => warn!(error = %e, "failed to stop the detonation"),
        }
    }

    /// Add `text` to the timeline; a failure is only logged.
    fn note(&self, text: String) {
        if let Err(e) = self.command(&SessionRequest::Note { text }) {
            warn!(error = %e, "failed to add a note to the detonation timeline");
        }
    }
}

/// The detonation jobs the daemon granted this plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Granted {
    /// The plugin runs the detonation.
    pub(crate) run: bool,
    /// The plugin creates the sample process.
    pub(crate) create: bool,
}

fn is_stopped(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Session {
            code: SessionErrorCode::Stopped,
            ..
        }
    )
}

/// Take part in one detonation; returns once it has ended. `notify` wakes
/// the daemon after each sent request.
pub(crate) fn run<P: HostPlugin>(
    plugin: &P,
    jobs: &HostJobs<P>,
    ctx: &Context,
    granted: Granted,
    client: &SessionClient,
    notify: &dyn Fn(),
) -> Result<()> {
    let (tx, rx) = mpsc::channel();
    let link = SessionLink { tx };
    ctx.set_link(link.clone());
    let result = std::thread::scope(|scope| {
        let link = &link;
        let dispatcher = scope.spawn(move || dispatch(scope, plugin, jobs, ctx, granted, link));
        pump(&rx, client, notify, || dispatcher.is_finished());
        dispatcher
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    });
    ctx.clear_link();
    result
}

/// Send the requests arriving on `rx` and answer them, until `finished`
/// holds and nothing is left in flight.
fn pump(
    rx: &Receiver<Call>,
    client: &SessionClient,
    notify: &dyn Fn(),
    finished: impl Fn() -> bool,
) {
    let mut queued: VecDeque<Call> = VecDeque::new();
    let mut in_flight: Vec<(PendingSessionCall, SyncSender<Result<Vec<u8>>>)> = Vec::new();
    let mut idle = 0_u32;
    loop {
        // Read before draining: a dispatcher that finished has no call
        // outstanding, so what is drained after this is all there is.
        let done = finished();
        let mut progressed = false;
        queued.extend(rx.try_iter());
        while in_flight.len() < MAX_IN_FLIGHT
            && let Some(call) = queued.pop_front()
        {
            progressed = true;
            match client.send(&call.request, call.timeout) {
                Ok(pending) => {
                    notify();
                    in_flight.push((pending, call.reply));
                }
                Err(e) => {
                    let _ = call.reply.send(Err(e.into()));
                }
            }
        }
        in_flight.retain(|(pending, reply)| {
            let answer = match pending.try_receive() {
                Ok(None) => return true,
                Ok(Some(response)) => Ok(response),
                Err(e) => Err(e.into()),
            };
            progressed = true;
            // The caller may have given up; nobody to tell then.
            let _ = reply.send(answer);
            false
        });
        if done && queued.is_empty() && in_flight.is_empty() {
            return;
        }
        idle = if progressed {
            0
        } else {
            idle.saturating_add(1)
        };
        std::thread::sleep(if idle < FAST_LOOPS {
            FAST_POLL
        } else {
            SLOW_POLL
        });
    }
}

/// Deliver detonation events to the plugin until the detonation stops.
fn dispatch<'scope, P: HostPlugin>(
    scope: &'scope Scope<'scope, '_>,
    plugin: &'scope P,
    jobs: &'scope HostJobs<P>,
    ctx: &'scope Context,
    granted: Granted,
    link: &'scope SessionLink,
) -> Result<()> {
    let deliver = |event: &Event| {
        if let Err(e) = plugin.on_event(ctx, event) {
            link.note(format!("{} handler failed: {e}", event.name()));
        }
    };

    deliver(&Event::DetonationStarted);
    if let Err(e) = link.command(&SessionRequest::Ready) {
        // A stopped session shows up again in the first wait.
        warn!(error = %e, "failed to tell the detonation this plugin is ready");
    }

    let (events, runner) = match jobs.runner().filter(|_| granted.run) {
        Some(run) => {
            let (events, queue) = mpsc::channel();
            (
                Some(events),
                Some(spawn_runner(scope, plugin, ctx, link, run, queue)),
            )
        }
        None => (None, None),
    };
    let forward = |event: Event| {
        if let Some(events) = &events {
            // The runner may have returned already.
            let _ = events.send(event);
        }
    };
    let creator = jobs.creator().filter(|_| granted.create);
    // The plugin and the runner see the end however the loop ends.
    let stop = |reason: &str| {
        let stop = Event::DetonationStopped(DetonationStop::new(reason));
        deliver(&stop);
        forward(stop);
    };

    let wait = SessionRequest::Wait {
        kinds: Vec::new(),
        timeout_ms: WAIT_MILLIS,
    };
    let wait_budget = Duration::from_millis(WAIT_MILLIS).saturating_add(CALL_SLACK);
    // A panicking callback must not strand the runner: once this thread
    // finishes the pump stops, and the runner's next request never returns.
    let observed = panic::catch_unwind(AssertUnwindSafe(|| {
        loop {
            let event = match link.call(&wait, wait_budget) {
                Ok(SessionResponse::Event { event: None }) => continue,
                Ok(SessionResponse::Event { event: Some(event) }) => event,
                Ok(_) => {
                    stop("error");
                    break Err(unexpected());
                }
                Err(e) if is_stopped(&e) => {
                    stop("stopped");
                    break Ok(());
                }
                Err(e) => {
                    stop("error");
                    break Err(e);
                }
            };
            match from_session(&event) {
                SessionMapped::SampleCreated { seq, sample } => {
                    let event = Event::SampleCreated(sample);
                    deliver(&event);
                    if let Err(e) = link.command(&SessionRequest::Ack { seq }) {
                        warn!(error = %e, "failed to acknowledge the sample");
                    }
                    forward(event);
                }
                request @ (SessionMapped::Launch { .. } | SessionMapped::Resume { .. }) => {
                    if let Some(creator) = creator {
                        create(plugin, ctx, link, creator, request);
                    }
                }
                SessionMapped::Event(event) => {
                    deliver(&event);
                    let stopped = matches!(event, Event::DetonationStopped(_));
                    forward(event);
                    if stopped {
                        break Ok(());
                    }
                }
            }
        }
    }));

    drop(events);
    let outcome = match observed {
        Ok(outcome) => outcome,
        Err(payload) => {
            if let Some(runner) = runner {
                // End the detonation so the runner's pending requests fail
                // and it returns; its own outcome is moot after the panic.
                link.stop();
                let _ = runner.join();
            }
            panic::resume_unwind(payload);
        }
    };
    let ran = runner.map_or(Ok(()), |runner| {
        runner
            .join()
            .unwrap_or_else(|payload| panic::resume_unwind(payload))
    });
    outcome?;
    match ran {
        Err(e) if is_stopped(&e) => Ok(()),
        ran => ran,
    }
}

type CreatorFns<P> = (
    fn(&P, &Context, &malbox_launch::LaunchSpec) -> Result<malbox_launch::LaunchOutcome>,
    fn(&P, &Context, u32) -> Result<()>,
);

/// Answer a launch or resume request through the plugin's process creator.
fn create<P: HostPlugin>(
    plugin: &P,
    ctx: &Context,
    link: &SessionLink,
    (create, resume): CreatorFns<P>,
    request: SessionMapped,
) {
    match request {
        SessionMapped::Launch { seq, spec } => {
            let answer = match create(plugin, ctx, &spec) {
                Ok(outcome) => SessionRequest::Launched {
                    request: seq,
                    pid: outcome.pid,
                    suspended: outcome.suspended,
                },
                Err(e) => SessionRequest::LaunchFailed {
                    request: seq,
                    message: e.to_string(),
                },
            };
            if let Err(e) = link.command(&answer) {
                warn!(error = %e, "failed to answer the launch request");
            }
        }
        SessionMapped::Resume { seq, pid } => match resume(plugin, ctx, pid) {
            Ok(()) => {
                if let Err(e) = link.command(&SessionRequest::Ack { seq }) {
                    warn!(error = %e, "failed to acknowledge the resume request");
                }
            }
            // Without the acknowledgement the daemon reports that the
            // plugin did not resume the sample.
            Err(e) => link.note(format!("resume_process failed: {e}")),
        },
        SessionMapped::SampleCreated { .. } | SessionMapped::Event(_) => {}
    }
}

/// Start the runner thread: run the detonation, then stop it.
fn spawn_runner<'scope, P: HostPlugin>(
    scope: &'scope Scope<'scope, '_>,
    plugin: &'scope P,
    ctx: &'scope Context,
    link: &'scope SessionLink,
    run: for<'a> fn(&P, &Context, &Detonation<'a>) -> Result<()>,
    queue: Receiver<Event>,
) -> ScopedJoinHandle<'scope, Result<()>> {
    scope.spawn(move || {
        let events = Mutex::new(queue);
        let call = |request: &[u8], timeout: Duration| link.raw(request.to_vec(), timeout);
        // A panic still stops the detonation, so the dispatcher sees the end
        // and re-raises it instead of observing until the daemon's timeout.
        let ran = panic::catch_unwind(AssertUnwindSafe(|| {
            run(plugin, ctx, &Detonation::new(&call, &events))
        }));
        match &ran {
            Ok(Err(e)) if !is_stopped(e) => link.note(format!("run_detonation failed: {e}")),
            Ok(_) => {}
            Err(_) => link.note("run_detonation panicked".to_owned()),
        }
        link.stop();
        ran.unwrap_or_else(|payload| panic::resume_unwind(payload))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin::host::{CreateProcess, HostJobs, LaunchOutcome, LaunchSpec, RunDetonation};
    use malbox_plugin_transport::session::SessionEvent;
    use serde_json::json;
    use std::sync::Arc;

    type Reply = SyncSender<Result<Vec<u8>>>;

    /// A request the script leaves for later.
    enum Answer {
        Now(SessionResponse),
        Later,
    }

    /// The daemon's side of the session, answering in place of the pump.
    /// Like the daemon, it answers requests it holds with `stopped` once the
    /// detonation ends.
    #[derive(Default)]
    struct Daemon {
        requests: Vec<SessionRequest>,
        events: VecDeque<SessionEvent>,
        parked_wait: Option<Reply>,
        held: Vec<(SessionRequest, Reply)>,
        seq: u64,
        stopped: bool,
        /// Answer waits with a response of the wrong kind.
        garbled_waits: bool,
    }

    fn encode(response: &SessionResponse) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(response)?)
    }

    fn stopped() -> SessionResponse {
        SessionResponse::Err {
            code: "stopped".into(),
            message: "the detonation has ended".into(),
        }
    }

    impl Daemon {
        fn publish(&mut self, kind: &str, data: serde_json::Value) {
            self.seq += 1;
            self.events
                .push_back(SessionEvent::new(self.seq, kind, "malbox", data));
        }

        /// Answer the first held request `which` accepts.
        fn release(&mut self, which: impl Fn(&SessionRequest) -> bool, response: &SessionResponse) {
            if let Some(i) = self.held.iter().position(|(r, _)| which(r)) {
                let (_, reply) = self.held.remove(i);
                let _ = reply.send(encode(response));
            }
        }

        fn end(&mut self, reason: &str) {
            if self.stopped {
                return;
            }
            self.stopped = true;
            self.publish("stop", json!({ "reason": reason }));
            for (_, reply) in self.held.drain(..) {
                let _ = reply.send(encode(&stopped()));
            }
        }

        fn handle(
            &mut self,
            request: SessionRequest,
            reply: Reply,
            script: &mut impl FnMut(&mut Self, &SessionRequest) -> Answer,
        ) {
            self.requests.push(request.clone());
            match request {
                SessionRequest::Wait { .. } if self.garbled_waits => {
                    let _ = reply.send(encode(&SessionResponse::Ok));
                }
                SessionRequest::Wait { .. } => {
                    if self.events.is_empty() && self.stopped {
                        let _ = reply.send(encode(&stopped()));
                    } else {
                        self.parked_wait = Some(reply);
                    }
                }
                SessionRequest::Stop if self.stopped => {
                    let _ = reply.send(encode(&stopped()));
                }
                SessionRequest::Stop => {
                    self.end("run_detonation");
                    let _ = reply.send(encode(&SessionResponse::Ok));
                }
                request => match script(self, &request) {
                    Answer::Now(response) => {
                        let _ = reply.send(encode(&response));
                    }
                    Answer::Later if self.stopped => {
                        let _ = reply.send(encode(&stopped()));
                    }
                    Answer::Later => self.held.push((request, reply)),
                },
            }
            if !self.events.is_empty()
                && let Some(wait) = self.parked_wait.take()
            {
                let event = self.events.pop_front();
                let _ = wait.send(encode(&SessionResponse::Event { event }));
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Mode {
        /// Launch the sample through the plugin's own creator.
        LaunchOwn,
        RunFails,
        RunPanics,
        CreatePanics,
        /// Wait for the end of the detonation.
        WaitForEnd,
    }

    struct Plugin {
        mode: Mode,
        log: Mutex<Vec<String>>,
    }

    impl Plugin {
        fn log(&self, entry: String) {
            self.log.lock().expect("log").push(entry);
        }
    }

    impl HostPlugin for Plugin {
        fn on_event(&self, _: &Context, event: &Event) -> Result<()> {
            self.log(format!("event {}", event.name()));
            Ok(())
        }

        fn jobs(&self) -> HostJobs<Self> {
            HostJobs::new().run_detonation().create_process()
        }
    }

    impl RunDetonation for Plugin {
        fn run_detonation(&self, _: &Context, detonation: &Detonation<'_>) -> Result<()> {
            match self.mode {
                Mode::LaunchOwn | Mode::CreatePanics => {
                    let process = detonation.launch(None)?;
                    self.log(format!("launched {} {}", process.pid, process.suspended));
                    let created = detonation
                        .wait(Duration::from_secs(5), |e| {
                            matches!(e, Event::SampleCreated(_))
                        })?
                        .map(|e| e.name());
                    self.log(format!("waited {created:?}"));
                    Ok(())
                }
                Mode::RunFails => Err(SdkError::Channel("boom".into())),
                Mode::RunPanics => panic::panic_any("run_detonation exploded"),
                Mode::WaitForEnd => {
                    let end = detonation.wait(Duration::from_secs(60), |_| false)?;
                    self.log(format!("waited {end:?}"));
                    Ok(())
                }
            }
        }
    }

    impl CreateProcess for Plugin {
        fn create_process(&self, _: &Context, spec: &LaunchSpec) -> Result<LaunchOutcome> {
            if self.mode == Mode::CreatePanics {
                panic::panic_any("create_process exploded");
            }
            self.log(format!("create {}", spec.argv.join(" ")));
            Ok(LaunchOutcome::new(42, true))
        }

        fn resume_process(&self, _: &Context, pid: u32) -> Result<()> {
            self.log(format!("resume {pid}"));
            Ok(())
        }
    }

    struct Outcome {
        dispatched: std::thread::Result<Result<()>>,
        requests: Vec<SessionRequest>,
        log: Vec<String>,
    }

    /// Run the dispatcher against a scripted daemon; fails instead of
    /// hanging when the detonation never finishes.
    fn drive(
        mode: Mode,
        granted: Granted,
        mut script: impl FnMut(&mut Daemon, &SessionRequest) -> Answer + Send + 'static,
    ) -> Outcome {
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let (tx, rx) = mpsc::channel::<Call>();
            let daemon = std::thread::spawn(move || {
                let mut daemon = Daemon::default();
                for call in rx {
                    let request = serde_json::from_slice(&call.request).expect("request");
                    daemon.handle(request, call.reply, &mut script);
                }
                daemon.requests
            });
            let plugin = Plugin {
                mode,
                log: Mutex::new(Vec::new()),
            };
            let jobs = plugin.jobs();
            let ctx = Context::test_new(Arc::new(()));
            let link = SessionLink { tx };
            let dispatched = panic::catch_unwind(AssertUnwindSafe(|| {
                std::thread::scope(|scope| dispatch(scope, &plugin, &jobs, &ctx, granted, &link))
            }));
            drop(link);
            let requests = daemon.join().expect("daemon thread");
            let log = plugin.log.into_inner().expect("log");
            let _ = done_tx.send(Outcome {
                dispatched,
                requests,
                log,
            });
        });
        done_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the detonation did not finish")
    }

    const BOTH: Granted = Granted {
        run: true,
        create: true,
    };

    /// Ask the plugin's own creator to launch, then resume, then answer the
    /// runner's launch.
    fn launch_through_creator(daemon: &mut Daemon, request: &SessionRequest) -> Answer {
        match request {
            SessionRequest::Launch { .. } => {
                let spec = LaunchSpec::new(vec!["a.exe".into()]);
                daemon.publish("launch.request", json!({ "spec": spec }));
                return Answer::Later;
            }
            SessionRequest::Launched { pid, suspended, .. } => {
                daemon.publish(
                    "sample.created",
                    json!({"pid": pid, "image": "a.exe", "suspended": suspended}),
                );
            }
            SessionRequest::Ack { seq: 2 } => daemon.publish("resume.request", json!({"pid": 42})),
            SessionRequest::Ack { seq: 3 } => daemon.release(
                |r| matches!(r, SessionRequest::Launch { .. }),
                &SessionResponse::Process {
                    pid: 42,
                    image: "a.exe".into(),
                    suspended: false,
                },
            ),
            _ => {}
        }
        Answer::Now(SessionResponse::Ok)
    }

    fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
        payload
            .downcast_ref::<&str>()
            .map(ToString::to_string)
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default()
    }

    fn without_waits(requests: &[SessionRequest]) -> Vec<&SessionRequest> {
        requests
            .iter()
            .filter(|r| !matches!(r, SessionRequest::Wait { .. }))
            .collect()
    }

    #[test]
    fn a_runner_launches_through_its_own_creator() {
        let out = drive(Mode::LaunchOwn, BOTH, launch_through_creator);
        out.dispatched.expect("no panic").expect("detonation ran");
        assert_eq!(
            without_waits(&out.requests),
            [
                &SessionRequest::Ready,
                &SessionRequest::Launch { spec: None },
                &SessionRequest::Launched {
                    request: 1,
                    pid: 42,
                    suspended: true,
                },
                &SessionRequest::Ack { seq: 2 },
                &SessionRequest::Ack { seq: 3 },
                &SessionRequest::Stop,
            ]
        );
        let log = out.log;
        assert_eq!(
            log.first().map(String::as_str),
            Some("event DetonationStarted")
        );
        assert_eq!(
            log.last().map(String::as_str),
            Some("event DetonationStopped")
        );
        for entry in [
            "create a.exe",
            "event SampleCreated",
            "resume 42",
            "launched 42 false",
            "waited Some(\"SampleCreated\")",
        ] {
            assert!(
                log.iter().any(|e| e == entry),
                "{entry} missing from {log:?}"
            );
        }
    }

    #[test]
    fn a_failed_runner_is_noted_and_stops_the_detonation() {
        let out = drive(Mode::RunFails, BOTH, |_, _| {
            Answer::Now(SessionResponse::Ok)
        });
        let err = out
            .dispatched
            .expect("no panic")
            .expect_err("runner failed");
        assert_eq!(
            err.to_string(),
            SdkError::Channel("boom".into()).to_string()
        );
        assert_eq!(
            without_waits(&out.requests),
            [
                &SessionRequest::Ready,
                &SessionRequest::Note {
                    text: format!("run_detonation failed: {err}"),
                },
                &SessionRequest::Stop,
            ]
        );
        assert_eq!(
            out.log.last().map(String::as_str),
            Some("event DetonationStopped")
        );
    }

    #[test]
    fn a_creator_panic_stops_the_detonation_and_reaches_the_caller() {
        let out = drive(Mode::CreatePanics, BOTH, launch_through_creator);
        let payload = out.dispatched.expect_err("panic re-raised");
        assert_eq!(panic_message(&*payload), "create_process exploded");
        assert!(
            out.requests.contains(&SessionRequest::Stop),
            "{:?}",
            out.requests
        );
    }

    #[test]
    fn a_runner_panic_stops_the_detonation_and_reaches_the_caller() {
        let out = drive(Mode::RunPanics, BOTH, |_, _| {
            Answer::Now(SessionResponse::Ok)
        });
        let payload = out.dispatched.expect_err("panic re-raised");
        assert_eq!(panic_message(&*payload), "run_detonation exploded");
        assert_eq!(
            without_waits(&out.requests),
            [
                &SessionRequest::Ready,
                &SessionRequest::Note {
                    text: "run_detonation panicked".into(),
                },
                &SessionRequest::Stop,
            ]
        );
    }

    #[test]
    fn a_dispatcher_error_tells_the_runner_the_detonation_ended() {
        let out = drive(Mode::WaitForEnd, BOTH, |daemon, request| {
            if matches!(request, SessionRequest::Ready) {
                daemon.garbled_waits = true;
            }
            Answer::Now(SessionResponse::Ok)
        });
        let err = out.dispatched.expect("no panic").expect_err("bad answer");
        assert_eq!(err.to_string(), unexpected().to_string());
        let stop = Event::DetonationStopped(DetonationStop::new("error"));
        assert!(
            out.log.contains(&format!("waited {:?}", Some(stop))),
            "{:?}",
            out.log
        );
        assert!(out.log.iter().any(|e| e == "event DetonationStopped"));
        assert_eq!(out.requests.last(), Some(&SessionRequest::Stop));
    }
}
