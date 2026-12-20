//! The [`Detonation`] a host plugin runs through its
//! [`RunDetonation`](crate::plugin::host::RunDetonation) job.
//!
//! Each method sends one request to the daemon's detonation session and
//! blocks until the daemon answers; [`Detonation::wait`] reads the
//! detonation's events, which the SDK also hands to `on_event`.

use std::path::Path;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use malbox_guest::launch::LaunchSpec;

use crate::error::{Result, SdkError, SessionErrorCode};
use crate::event::{DetonationStop, Event, SampleProcess};

pub use malbox_plugin_transport::session::{SessionRequest, SessionResponse};

/// Slack added to an operation's own timeout before the call gives up on
/// the daemon; also the whole budget of quick operations without a timeout.
pub(crate) const CALL_SLACK: Duration = Duration::from_secs(30);
/// Budget of calls whose duration the daemon controls ([`Detonation::launch`]
/// runs operator-defined prepare steps, [`Detonation::reboot`] waits for the
/// guest, [`Detonation::push_file`] copies a file of any size). The daemon
/// answers or drops the request when the detonation ends, so this is only a
/// backstop.
pub(crate) const LONG_CALL_TIMEOUT: Duration = Duration::from_hours(1);

/// Sends one encoded request and blocks for the encoded response, giving up
/// after the given duration.
pub(crate) type SessionCall<'a> = dyn Fn(&[u8], Duration) -> Result<Vec<u8>> + 'a;

/// Result of a command run in the guest with [`Detonation::exec`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExecOutput {
    /// Exit code, when the command exited and reported one.
    pub exit_code: Option<i32>,
    /// Standard output, lossy UTF-8.
    pub stdout: String,
    /// Standard error, lossy UTF-8.
    pub stderr: String,
    /// Whether either stream was cut short.
    pub truncated: bool,
}

/// A host plugin's handle on the detonation it runs.
///
/// The runtime's handle is valid only inside
/// [`RunDetonation::run_detonation`](crate::plugin::host::RunDetonation::run_detonation);
/// tests build one with [`Detonation::from_fn`].
///
/// # Errors
///
/// Every request method returns [`SdkError::Session`] with a
/// [`SessionErrorCode`] when the daemon refuses or fails the request,
/// [`SdkError::Transport`] when the daemon does not answer, and
/// [`SdkError::Serialization`] when a request or response cannot be encoded
/// or decoded.
pub struct Detonation<'a> {
    call: &'a SessionCall<'a>,
    events: Option<&'a Mutex<Receiver<Event>>>,
}

impl std::fmt::Debug for Detonation<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Detonation")
            .field("events", &self.events.is_some())
            .finish_non_exhaustive()
    }
}

/// Error for a response of the wrong kind for its request.
pub(crate) fn unexpected() -> SdkError {
    SdkError::Session {
        code: SessionErrorCode::Invalid,
        message: "unexpected response from the daemon".into(),
    }
}

/// Decode a response, turning an error response into [`SdkError::Session`].
pub(crate) fn decode_response(response: &[u8]) -> Result<SessionResponse> {
    match serde_json::from_slice(response)? {
        SessionResponse::Err { code, message } => Err(SdkError::Session {
            code: code.into(),
            message,
        }),
        response => Ok(response),
    }
}

/// Milliseconds of `timeout` as sent on the wire, saturating.
fn millis(timeout: Duration) -> u64 {
    u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX)
}

impl<'a> Detonation<'a> {
    /// The runtime's handle: requests go through `call`, events arrive on
    /// `events`.
    #[cfg_attr(
        not(any(test, feature = "host")),
        expect(dead_code, reason = "host runtime only")
    )]
    pub(crate) fn new(call: &'a SessionCall<'a>, events: &'a Mutex<Receiver<Event>>) -> Self {
        Self {
            call,
            events: Some(events),
        }
    }

    /// A detonation whose requests go through `call` instead of the daemon
    /// and that receives no events: [`wait`](Self::wait) returns `None`
    /// after its timeout.
    ///
    /// Lets plugin authors drive
    /// [`RunDetonation::run_detonation`](crate::plugin::host::RunDetonation::run_detonation)
    /// in unit tests. `call` receives each JSON-encoded [`SessionRequest`]
    /// and the time the SDK would wait for it, and returns the JSON-encoded
    /// [`SessionResponse`].
    #[cfg(any(test, feature = "testkit"))]
    pub fn from_fn(call: &'a SessionCall<'a>) -> Self {
        Self { call, events: None }
    }
}

impl Detonation<'_> {
    /// Send `request` and decode the daemon's answer, turning an error
    /// response into [`SdkError::Session`].
    fn request(&self, request: &SessionRequest, timeout: Duration) -> Result<SessionResponse> {
        let payload = serde_json::to_vec(request)?;
        decode_response(&(self.call)(&payload, timeout)?)
    }

    /// Send a request whose only successful answer is a bare acknowledgement.
    fn command(&self, request: &SessionRequest, timeout: Duration) -> Result<()> {
        match self.request(request, timeout)? {
            SessionResponse::Ok => Ok(()),
            _ => Err(unexpected()),
        }
    }

    /// The resolved detonation package's name and launch spec.
    ///
    /// # Errors
    ///
    /// See [`Detonation`].
    pub fn plan(&self) -> Result<(String, LaunchSpec)> {
        match self.request(&SessionRequest::Plan, CALL_SLACK)? {
            SessionResponse::Plan { package, spec } => Ok((package, spec)),
            _ => Err(unexpected()),
        }
    }

    /// Run the resolved detonation package the way the daemon does without
    /// a runner: launch its spec, apply its rules, and return once the
    /// detonation has stopped.
    ///
    /// # Errors
    ///
    /// See [`Detonation`]; fails with code `invalid` when the sample was
    /// already launched.
    pub fn run_package(&self) -> Result<()> {
        match self.request(&SessionRequest::RunPackage, LONG_CALL_TIMEOUT)? {
            SessionResponse::Process { .. } => {}
            _ => return Err(unexpected()),
        }
        let Some(events) = self.events else {
            return Ok(());
        };
        let events = events
            .lock()
            .map_err(|_| SdkError::Channel("detonation event queue poisoned".into()))?;
        // The SDK queues a stop before closing the queue, so a queue that
        // closes first means the detonation's events stopped arriving.
        while let Ok(event) = events.recv() {
            if matches!(event, Event::DetonationStopped(_)) {
                return Ok(());
            }
        }
        Err(SdkError::Channel(
            "the detonation's events ended before it stopped".into(),
        ))
    }

    /// Launch a process in the guest: `spec`, or with `None` the resolved
    /// package spec after the package's prepare steps. Returns once every
    /// participant has seen the process and it has been resumed.
    ///
    /// # Errors
    ///
    /// See [`Detonation`].
    pub fn launch(&self, spec: Option<&LaunchSpec>) -> Result<SampleProcess> {
        let request = SessionRequest::Launch {
            spec: spec.cloned(),
        };
        match self.request(&request, LONG_CALL_TIMEOUT)? {
            SessionResponse::Process {
                pid,
                image,
                suspended,
            } => Ok(SampleProcess::new(pid, image, suspended)),
            _ => Err(unexpected()),
        }
    }

    /// Run `argv` in the guest and wait up to `timeout` for it to exit.
    ///
    /// # Errors
    ///
    /// See [`Detonation`].
    pub fn exec(&self, argv: &[String], timeout: Duration) -> Result<ExecOutput> {
        let request = SessionRequest::Exec {
            argv: argv.to_vec(),
            timeout_ms: millis(timeout),
        };
        match self.request(&request, timeout.saturating_add(CALL_SLACK))? {
            SessionResponse::Exec {
                exit_code,
                stdout,
                stderr,
                truncated,
            } => Ok(ExecOutput {
                exit_code,
                stdout,
                stderr,
                truncated,
            }),
            _ => Err(unexpected()),
        }
    }

    /// Copy the host file `host` into the guest's sample directory as
    /// `guest_name`.
    ///
    /// # Errors
    ///
    /// See [`Detonation`]; a `host` path that is not UTF-8 fails with code
    /// `invalid` without reaching the daemon.
    pub fn push_file(&self, host: &Path, guest_name: &str) -> Result<()> {
        let host_path = host.to_str().ok_or_else(|| SdkError::Session {
            code: SessionErrorCode::Invalid,
            message: format!("host path is not UTF-8: {}", host.display()),
        })?;
        self.command(
            &SessionRequest::PushFile {
                host_path: host_path.to_owned(),
                guest_name: guest_name.to_owned(),
            },
            LONG_CALL_TIMEOUT,
        )
    }

    /// The next detonation event `matches` accepts, or `None` after
    /// `timeout`. [`Event::DetonationStopped`] is returned whatever
    /// `matches` says, and again on every call once the detonation has
    /// ended. Events `matches` refuses are dropped here; every event also
    /// reaches `on_event`.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Channel`] if the event queue's mutex is poisoned.
    pub fn wait(
        &self,
        timeout: Duration,
        matches: impl Fn(&Event) -> bool,
    ) -> Result<Option<Event>> {
        let Some(events) = self.events else {
            std::thread::sleep(timeout);
            return Ok(None);
        };
        let events = events
            .lock()
            .map_err(|_| SdkError::Channel("detonation event queue poisoned".into()))?;
        let deadline = Instant::now().checked_add(timeout);
        loop {
            let event = match deadline {
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    events.recv_timeout(left)
                }
                None => events.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match event {
                Ok(event) if matches!(event, Event::DetonationStopped(_)) || matches(&event) => {
                    return Ok(Some(event));
                }
                Ok(_) => {}
                Err(RecvTimeoutError::Timeout) => return Ok(None),
                Err(RecvTimeoutError::Disconnected) => {
                    return Ok(Some(Event::DetonationStopped(DetonationStop::new(
                        "stopped",
                    ))));
                }
            }
        }
    }

    /// How much of the observation window is left.
    ///
    /// # Errors
    ///
    /// See [`Detonation`].
    pub fn remaining(&self) -> Result<Duration> {
        match self.request(&SessionRequest::Remaining, CALL_SLACK)? {
            SessionResponse::Remaining { millis } => Ok(Duration::from_millis(millis)),
            _ => Err(unexpected()),
        }
    }

    /// Kill the process tree rooted at `pid` in the guest.
    ///
    /// # Errors
    ///
    /// See [`Detonation`].
    pub fn kill(&self, pid: u32) -> Result<()> {
        self.command(&SessionRequest::Kill { pid }, CALL_SLACK)
    }

    /// Reboot the guest and wait until its plugins are ready again.
    ///
    /// # Errors
    ///
    /// See [`Detonation`].
    pub fn reboot(&self) -> Result<()> {
        self.command(&SessionRequest::Reboot, LONG_CALL_TIMEOUT)
    }

    /// End the observation window.
    ///
    /// # Errors
    ///
    /// See [`Detonation`].
    pub fn stop(&self) -> Result<()> {
        self.command(&SessionRequest::Stop, CALL_SLACK)
    }

    /// Send GUI input to the guest.
    ///
    /// # Errors
    ///
    /// See [`Detonation`]. The daemon does not implement GUI input yet and
    /// answers with code `unsupported`.
    pub fn input(&self, action: serde_json::Value) -> Result<()> {
        self.command(&SessionRequest::Input { action }, CALL_SLACK)
    }

    /// Capture the guest screen.
    ///
    /// # Errors
    ///
    /// See [`Detonation`]. The daemon does not implement screenshots yet and
    /// answers with code `unsupported`.
    pub fn screenshot(&self) -> Result<Vec<u8>> {
        // The protocol has no response carrying image bytes yet.
        self.request(&SessionRequest::Screenshot, CALL_SLACK)?;
        Err(unexpected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn error_response_becomes_session_error_and_timeouts_follow_the_operation() {
        let seen = RefCell::new(Vec::new());
        let call = |request: &[u8], timeout: Duration| {
            let request: SessionRequest = serde_json::from_slice(request)?;
            let response = match request {
                SessionRequest::Exec { .. } => SessionResponse::Exec {
                    exit_code: Some(0),
                    stdout: "out".into(),
                    stderr: String::new(),
                    truncated: false,
                },
                _ => SessionResponse::Err {
                    code: "unsupported".into(),
                    message: "GUI input is not implemented".into(),
                },
            };
            seen.borrow_mut().push((request, timeout));
            Ok(serde_json::to_vec(&response)?)
        };
        let detonation = Detonation::from_fn(&call);

        let out = detonation
            .exec(&["id".into()], Duration::from_secs(2))
            .expect("exec");
        assert_eq!(out.stdout, "out");
        let err = detonation.screenshot().expect_err("unsupported");
        assert!(matches!(
            &err,
            SdkError::Session {
                code: SessionErrorCode::Unsupported,
                ..
            }
        ));
        assert_eq!(
            err.to_string(),
            "session unsupported: GUI input is not implemented"
        );
        assert_eq!(
            detonation
                .wait(Duration::from_millis(1), |_| true)
                .expect("wait"),
            None,
            "a test detonation receives no events"
        );

        assert_eq!(
            *seen.borrow(),
            [
                (
                    SessionRequest::Exec {
                        argv: vec!["id".into()],
                        timeout_ms: 2000,
                    },
                    Duration::from_secs(32),
                ),
                (SessionRequest::Screenshot, Duration::from_secs(30)),
            ]
        );
    }

    #[test]
    fn from_fn_drives_plan_and_remaining() {
        let call = |request: &[u8], _timeout: Duration| {
            let response = match serde_json::from_slice::<SessionRequest>(request)? {
                SessionRequest::Plan => SessionResponse::Plan {
                    package: "exe".into(),
                    spec: LaunchSpec::new(vec!["a.exe".into()]),
                },
                SessionRequest::Remaining => SessionResponse::Remaining { millis: 1500 },
                _ => SessionResponse::Err {
                    code: "teapot".into(),
                    message: "unscripted".into(),
                },
            };
            Ok(serde_json::to_vec(&response)?)
        };
        let detonation = Detonation::from_fn(&call);

        let (package, spec) = detonation.plan().expect("plan");
        assert_eq!(package, "exe");
        assert_eq!(spec.argv, ["a.exe"]);
        assert_eq!(
            detonation.remaining().expect("remaining"),
            Duration::from_millis(1500)
        );
        let err = detonation.stop().expect_err("unscripted request");
        assert!(matches!(
            err,
            SdkError::Session { code: SessionErrorCode::Other(code), .. } if code == "teapot"
        ));
    }

    #[test]
    fn wait_skips_unmatched_events_but_not_the_stop() {
        let call = |_: &[u8], _: Duration| -> Result<Vec<u8>> { Err(unexpected()) };
        let (tx, rx) = std::sync::mpsc::channel();
        let events = Mutex::new(rx);
        let detonation = Detonation::new(&call, &events);
        let stop = Event::DetonationStopped(crate::event::DetonationStop::new("timeout"));
        for event in [
            Event::ConfigReloaded,
            Event::DetonationStarted,
            stop.clone(),
        ] {
            tx.send(event).expect("queue");
        }
        let started = |e: &Event| matches!(e, Event::DetonationStarted);
        assert_eq!(
            detonation
                .wait(Duration::from_secs(5), started)
                .expect("wait"),
            Some(Event::DetonationStarted)
        );
        assert_eq!(
            detonation
                .wait(Duration::from_secs(5), started)
                .expect("wait"),
            Some(stop)
        );
        assert_eq!(
            detonation
                .wait(Duration::from_millis(1), started)
                .expect("wait"),
            None,
            "an open, empty queue times out"
        );
        drop(tx);
        let ended = Some(Event::DetonationStopped(crate::event::DetonationStop::new(
            "stopped",
        )));
        for _ in 0..2 {
            assert_eq!(
                detonation
                    .wait(Duration::from_secs(5), started)
                    .expect("wait"),
                ended,
                "a closed queue reports the end, not a timeout"
            );
        }
    }

    #[test]
    fn run_package_fails_when_events_end_without_a_stop() {
        let call = |_: &[u8], _: Duration| -> Result<Vec<u8>> {
            Ok(serde_json::to_vec(&SessionResponse::Process {
                pid: 7,
                image: "a.exe".into(),
                suspended: false,
            })?)
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let events = Mutex::new(rx);
        let detonation = Detonation::new(&call, &events);
        tx.send(Event::ConfigReloaded).expect("queue");
        tx.send(Event::DetonationStopped(crate::event::DetonationStop::new(
            "timeout",
        )))
        .expect("queue");
        detonation.run_package().expect("stopped detonation");
        drop(tx);
        assert!(matches!(
            detonation.run_package(),
            Err(SdkError::Channel(_))
        ));
    }
}
