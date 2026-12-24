//! The session link: lets any thread of a job send session requests, while
//! the runtime thread, which owns the session client, pumps them.
//!
//! The session client's iceoryx2 ports are not thread-safe, so every
//! request goes through the **pump** on the runtime thread: it sends each
//! queued request and hands each response back to its caller.

use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TryRecvError};
use std::time::Duration;

use malbox_plugin_transport::ipc::{PendingSessionCall, SessionClient};
use malbox_plugin_transport::session::{SessionRequest, SessionResponse};

use crate::detonation::{CALL_SLACK, decode_response, unexpected};
use crate::error::{Result, SdkError};

/// Requests in flight at once; the session service admits four per client.
const MAX_IN_FLIGHT: usize = 3;
/// Pump loops without progress before it polls less often.
const FAST_LOOPS: u32 = 50;
const FAST_POLL: Duration = Duration::from_millis(2);
const SLOW_POLL: Duration = Duration::from_millis(20);

/// One request for the pump to send.
pub(super) struct Call {
    pub(super) request: Vec<u8>,
    pub(super) timeout: Duration,
    pub(super) reply: SyncSender<Result<Vec<u8>>>,
}

impl std::fmt::Debug for Call {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Call")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// A handle that sends session requests through the pump; usable from any
/// thread while the pump runs.
#[derive(Debug, Clone)]
pub(crate) struct SessionLink {
    tx: Sender<Call>,
}

/// A link and the receiving end its pump drains.
pub(super) fn channel() -> (SessionLink, Receiver<Call>) {
    let (tx, rx) = mpsc::channel();
    (SessionLink { tx }, rx)
}

fn ended() -> SdkError {
    SdkError::Channel("the session link has closed".into())
}

impl SessionLink {
    /// Send an encoded request and block for the encoded response.
    pub(super) fn raw(&self, request: Vec<u8>, timeout: Duration) -> Result<Vec<u8>> {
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
}

/// Run `work` on a scoped worker with a link whose requests this thread
/// pumps through `client`; `notify` wakes the daemon after each sent request.
/// The pump stops once every clone of the link is dropped, so `work` must
/// not leave one behind.
pub(crate) fn serve<R: Send>(
    client: &SessionClient,
    notify: &dyn Fn(),
    work: impl FnOnce(SessionLink) -> R + Send,
) -> R {
    let (link, rx) = channel();
    std::thread::scope(|scope| {
        let worker = scope.spawn(move || work(link));
        pump(&rx, client, notify, Until::Dropped);
        worker
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// When [`pump`] returns, besides having nothing left in flight.
#[derive(Clone, Copy)]
pub(super) enum Until<'a> {
    /// Once the check holds; the pump polls it while idle.
    Finished(&'a dyn Fn() -> bool),
    /// Once every link is dropped; the pump blocks while idle.
    Dropped,
}

/// Send the requests arriving on `rx` and answer them, until `until` and
/// nothing is left queued or in flight.
pub(super) fn pump(
    rx: &Receiver<Call>,
    client: &SessionClient,
    notify: &dyn Fn(),
    until: Until<'_>,
) {
    let mut queued: VecDeque<Call> = VecDeque::new();
    let mut in_flight: Vec<(PendingSessionCall, SyncSender<Result<Vec<u8>>>)> = Vec::new();
    let mut idle = 0_u32;
    loop {
        // Read before draining: a worker that finished has no call
        // outstanding, so what is drained after this is all there is.
        let mut done = match until {
            Until::Finished(finished) => finished(),
            Until::Dropped => false,
        };
        let mut progressed = false;
        loop {
            match rx.try_recv() {
                Ok(call) => queued.push_back(call),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    done = true;
                    break;
                }
            }
        }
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
        let pending = !queued.is_empty() || !in_flight.is_empty();
        if done && !pending {
            return;
        }
        // Nothing to poll: wait for the next request or the last link.
        if !pending && matches!(until, Until::Dropped) {
            match rx.recv() {
                Ok(call) => queued.push_back(call),
                Err(_) => return,
            }
            idle = 0;
            continue;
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
