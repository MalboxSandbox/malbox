//! Live analysis and identification events over Server-Sent Events
//! (`GET /v1/events`).

use std::convert::Infallible;
use std::time::Duration;

use axum::{
    Router,
    extract::{Query, State},
    response::sse::{Event, KeepAlive, Sse},
    routing::get,
};
use futures::{Stream, StreamExt};
use malbox_identify::IdentifyEvent;
use malbox_scheduler::LiveEvent;
use serde::Deserialize;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio_util::sync::CancellationToken;
use tracing::warn;

use super::AppState;

/// Interval of keep-alive comments on idle streams.
const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// Event telling the client it missed events and must refetch.
const RESYNC: &str = "resync";

pub(crate) fn router() -> Router<AppState> {
    Router::new().route("/v1/events", get(events))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventsQuery {
    /// Stream every event of this task; without it, only task-level and
    /// identification events.
    task_id: Option<i32>,
}

/// Which events a stream carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// Every event of one task.
    Task(i32),
    /// Task-level events of all tasks, plus identification events.
    Global,
}

impl Scope {
    fn matches(self, event: &LiveEvent) -> bool {
        match self {
            Self::Task(id) => event.task_id() == id,
            Self::Global => event.is_task_level(),
        }
    }
}

/// What a stream sends next.
#[derive(Debug, PartialEq)]
enum Outgoing {
    Live(LiveEvent),
    /// Identification sources were applied or failed to reload.
    Identify(IdentifyEvent),
    /// The subscriber lagged behind and missed events.
    Resync,
}

async fn events(
    State(state): State<AppState>,
    Query(query): Query<EventsQuery>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let scope = query.task_id.map_or(Scope::Global, Scope::Task);
    let stream = outgoing(
        state.orchestrator.subscribe(),
        state.identifier.subscribe(),
        scope,
        state.shutdown,
    )
    .map(|o| Ok(sse_event(&o)));
    Sse::new(stream).keep_alive(KeepAlive::new().interval(KEEP_ALIVE))
}

/// Events of `scope` from `rx` (and, in global scope, identification events
/// from `identify`), a resync marker after a lag, ending when `shutdown`
/// fires or the orchestrator's bus closes.
fn outgoing(
    rx: broadcast::Receiver<LiveEvent>,
    identify: broadcast::Receiver<IdentifyEvent>,
    scope: Scope,
    shutdown: CancellationToken,
) -> impl Stream<Item = Outgoing> {
    let identify = (scope == Scope::Global).then_some(identify);
    futures::stream::unfold(
        (rx, identify, shutdown),
        move |(mut rx, mut identify, shutdown)| async move {
            loop {
                let out = tokio::select! {
                    () = shutdown.cancelled() => return None,
                    next = rx.recv() => match next {
                        Ok(event) if scope.matches(&event) => Outgoing::Live(event),
                        Ok(_) => continue,
                        Err(RecvError::Lagged(_)) => Outgoing::Resync,
                        Err(RecvError::Closed) => return None,
                    },
                    next = recv_identify(&mut identify), if identify.is_some() => match next {
                        Ok(event) => Outgoing::Identify(event),
                        Err(RecvError::Lagged(_)) => Outgoing::Resync,
                        Err(RecvError::Closed) => {
                            identify = None;
                            continue;
                        }
                    },
                };
                return Some((out, (rx, identify, shutdown)));
            }
        },
    )
}

/// Next identification event; only polled while `rx` is `Some`.
async fn recv_identify(
    rx: &mut Option<broadcast::Receiver<IdentifyEvent>>,
) -> Result<IdentifyEvent, RecvError> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// SSE frame: the event kind as event name, the event as JSON data.
fn sse_event(out: &Outgoing) -> Event {
    let resync = || Event::default().event(RESYNC).data("{}");
    match out {
        Outgoing::Live(event) => Event::default()
            .event(event.kind())
            .json_data(event)
            .unwrap_or_else(|e| {
                warn!(error = %e, "failed to encode live event; asking client to resync");
                resync()
            }),
        Outgoing::Identify(event) => Event::default()
            .event("identify")
            .json_data(event)
            .unwrap_or_else(|e| {
                warn!(error = %e, "failed to encode identify event; asking client to resync");
                resync()
            }),
        Outgoing::Resync => resync(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_scheduler::{JobChanged, JobProgress, TaskChanged};

    fn task(task_id: i32) -> LiveEvent {
        LiveEvent::Task(TaskChanged {
            task_id,
            status: "running".into(),
        })
    }

    fn job(task_id: i32) -> LiveEvent {
        LiveEvent::Job(JobChanged {
            task_id,
            job_id: 7,
            artifact_id: 3,
            plugin: "pe".into(),
            state: "completed".into(),
            attempt: 1,
            error_class: None,
        })
    }

    fn progress(task_id: i32) -> LiveEvent {
        LiveEvent::Progress(JobProgress {
            task_id,
            job_id: 7,
            plugin: "pe".into(),
            progress: 0.5,
            message: "half".into(),
        })
    }

    #[test]
    fn task_scope_carries_every_kind_of_that_task() {
        let scope = Scope::Task(1);
        assert!(scope.matches(&task(1)));
        assert!(scope.matches(&job(1)));
        assert!(scope.matches(&progress(1)));
        assert!(!scope.matches(&task(2)));
        assert!(!scope.matches(&job(2)));
    }

    #[test]
    fn global_scope_carries_only_task_events() {
        assert!(Scope::Global.matches(&task(1)));
        assert!(Scope::Global.matches(&task(2)));
        assert!(!Scope::Global.matches(&job(1)));
        assert!(!Scope::Global.matches(&progress(1)));
    }

    fn identify_event(generation: u64) -> IdentifyEvent {
        IdentifyEvent {
            generation,
            ok: true,
            error: None,
        }
    }

    #[tokio::test]
    async fn stream_filters_and_ends_on_shutdown() {
        let (tx, rx) = broadcast::channel(16);
        let (id_tx, id_rx) = broadcast::channel(16);
        let shutdown = CancellationToken::new();
        let mut stream = Box::pin(outgoing(rx, id_rx, Scope::Task(1), shutdown.clone()));
        let _ = id_tx.send(identify_event(2));
        tx.send(job(2)).unwrap();
        tx.send(job(1)).unwrap();
        assert_eq!(
            stream.next().await,
            Some(Outgoing::Live(job(1))),
            "task scope skips identify events"
        );
        shutdown.cancel();
        assert_eq!(stream.next().await, None);
    }

    #[tokio::test]
    async fn global_scope_delivers_identify_events() {
        let (tx, rx) = broadcast::channel(16);
        let (id_tx, id_rx) = broadcast::channel(16);
        let mut stream = Box::pin(outgoing(rx, id_rx, Scope::Global, CancellationToken::new()));
        id_tx.send(identify_event(3)).unwrap();
        assert_eq!(
            stream.next().await,
            Some(Outgoing::Identify(identify_event(3)))
        );
        drop(id_tx);
        tx.send(task(1)).unwrap();
        assert_eq!(
            stream.next().await,
            Some(Outgoing::Live(task(1))),
            "a closed identify bus leaves live events flowing"
        );
    }

    #[tokio::test]
    async fn lagging_subscriber_gets_resync() {
        let (tx, rx) = broadcast::channel(2);
        let (_id_tx, id_rx) = broadcast::channel(2);
        let mut stream = Box::pin(outgoing(rx, id_rx, Scope::Global, CancellationToken::new()));
        for id in 0..4 {
            tx.send(task(id)).unwrap();
        }
        assert_eq!(stream.next().await, Some(Outgoing::Resync));
        assert_eq!(stream.next().await, Some(Outgoing::Live(task(2))));
        drop(tx);
        assert_eq!(stream.next().await, Some(Outgoing::Live(task(3))));
        assert_eq!(stream.next().await, None);
    }
}
