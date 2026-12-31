//! Live analysis, identification and hunt events over Server-Sent Events
//! (`GET /v1/events`).

use std::collections::HashMap;
use std::convert::Infallible;
use std::time::Duration;

use axum::{
    extract::{Query, State},
    response::sse::{Event, KeepAlive, Sse},
};
use futures::{Stream, StreamExt};
use malbox_auth::Permission;
use malbox_database::repositories::tasks::is_task_visible;
use malbox_database::{PgPool, Viewer};
use malbox_file_identification::IdentifyEvent;
use malbox_hunt::{AlertRaised, HuntEvent, HuntRunChanged};
use malbox_scheduler::{
    ArtifactChanged, IndicatorChanged, JobChanged, JobProgress, LiveEvent, TaskChanged,
};
use serde::Deserialize;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use utoipa::openapi::schema::{AllOfBuilder, ObjectBuilder, OneOfBuilder, Schema, Type};
use utoipa::openapi::{Ref, RefOr};
use utoipa::{PartialSchema, ToSchema};
use uuid::Uuid;

use super::AppState;
use super::auth::principal::Principal;
use super::auth::routes::{Access, Routes};
use super::gaps::JobGapSchema;
use super::{Result, error::Error};

/// Interval of keep-alive comments on idle streams.
const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// A stream ends after this long. `EventSource` then reconnects and
/// authenticates again, which bounds how long a revoked session or a changed
/// task visibility keeps streaming.
const MAX_STREAM_LIFETIME: Duration = Duration::from_mins(15);
/// Remembered visibility answers per stream; the memo is dropped beyond it.
const MAX_REMEMBERED_TASKS: usize = 4096;
/// Event telling the client it missed events and must refetch.
const RESYNC: &str = "resync";

/// OpenAPI operations of this module.
#[derive(utoipa::OpenApi)]
// `item_schema` types are not collected from the path, so register the event.
#[openapi(paths(events), components(schemas(ServerEvent)))]
pub(crate) struct ApiDoc;

pub(crate) fn routes() -> Routes {
    Routes::new().get(
        "/v1/events",
        Access::Permission(Permission::TaskRead),
        events,
    )
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
struct EventsQuery {
    /// Stream every event of this task: `task`, `artifact`, `job`, `progress`,
    /// `indicator` and `resync`. Without it, the stream carries `task` and
    /// `indicator` events of every task you can see, `identify` events,
    /// `hunt_run` events of the hunt runs you started, `alert` events of your
    /// livehunts, and `resync`.
    task_id: Option<i32>,
}

/// One server-sent event of `GET /v1/events`: its name and its JSON data.
// Built by hand: each event name has its own data schema, carried as the
// `contentSchema` of the `data` string, which the derive cannot express.
struct ServerEvent;

/// `(event name, data schema name, when it is sent)` of every event carrying a
/// payload type; the data repeats the name in a `kind` property.
const PAYLOAD_EVENTS: [(&str, &str, &str); 8] = [
    (
        "task",
        "TaskChanged",
        "A task's status changed: it started, finished, or was reopened by a rescan.",
    ),
    (
        "artifact",
        "ArtifactChanged",
        "An artifact's state changed.",
    ),
    (
        "job",
        "JobChanged",
        "A job's state changed, including a retry moving it back to `ready`.",
    ),
    (
        "progress",
        "JobProgress",
        "A running job's plugin reported progress.",
    ),
    (
        "indicator",
        "IndicatorChanged",
        "An indicator seen in a visible task got a worse verdict (global scope and that \
         task's scope).",
    ),
    (
        "identify",
        "IdentifyEvent",
        "Identification sources were applied, or a reload of them failed. Only on \
         streams without `task_id`.",
    ),
    (
        "hunt_run",
        "HuntRunChanged",
        "A hunt run you started made progress or changed its status. Only on streams \
         without `task_id`.",
    ),
    (
        "alert",
        "AlertRaised",
        "One of your livehunts matched a new file. Only on streams without `task_id`.",
    ),
];

/// An event named `name` whose `data` is JSON matching `data`.
fn event_frame(name: &str, description: &str, data: impl Into<RefOr<Schema>>) -> ObjectBuilder {
    ObjectBuilder::new()
        .schema_type(Type::Object)
        .title(Some(name))
        .description(Some(description))
        .property(
            "event",
            ObjectBuilder::new()
                .schema_type(Type::String)
                .enum_values(Some([name])),
        )
        .required("event")
        .property(
            "data",
            ObjectBuilder::new()
                .schema_type(Type::String)
                .content_media_type("application/json")
                .content_schema(Some(data)),
        )
        .required("data")
}

impl PartialSchema for ServerEvent {
    fn schema() -> RefOr<Schema> {
        let mut events = OneOfBuilder::new().description(Some(
            "A server-sent event. `event` is the event name; `data` is a JSON object \
             that repeats it in `kind`, except for `resync`.",
        ));
        for (name, payload, description) in PAYLOAD_EVENTS {
            let kind = ObjectBuilder::new()
                .schema_type(Type::Object)
                .property(
                    "kind",
                    ObjectBuilder::new()
                        .schema_type(Type::String)
                        .enum_values(Some([name])),
                )
                .required("kind");
            let data = AllOfBuilder::new()
                .item(Ref::from_schema_name(payload))
                .item(kind);
            events = events.item(event_frame(name, description, data));
        }
        let resync = ObjectBuilder::new()
            .schema_type(Type::Object)
            .description(Some("Always the empty object `{}`."));
        events
            .item(event_frame(
                RESYNC,
                "The stream fell behind and dropped events. Fetch the current state again.",
                resync,
            ))
            .into()
    }
}

impl ToSchema for ServerEvent {
    fn schemas(schemas: &mut Vec<(String, RefOr<Schema>)>) {
        schemas.extend([
            (TaskChanged::name().into_owned(), TaskChanged::schema()),
            (
                ArtifactChanged::name().into_owned(),
                ArtifactChanged::schema(),
            ),
            (JobChanged::name().into_owned(), JobChanged::schema()),
            (JobGapSchema::name().into_owned(), JobGapSchema::schema()),
            (JobProgress::name().into_owned(), JobProgress::schema()),
            (
                IndicatorChanged::name().into_owned(),
                IndicatorChanged::schema(),
            ),
            (IdentifyEvent::name().into_owned(), IdentifyEvent::schema()),
            (
                HuntRunChanged::name().into_owned(),
                HuntRunChanged::schema(),
            ),
            (AlertRaised::name().into_owned(), AlertRaised::schema()),
        ]);
        // The codes and causes these refer to.
        ArtifactChanged::schemas(schemas);
        JobChanged::schemas(schemas);
        JobGapSchema::schemas(schemas);
    }
}

/// Which events a stream carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// Every event of one task.
    Task(i32),
    /// Task-level and indicator events of all tasks, plus identification events
    /// and the user's hunt events.
    Global,
}

impl Scope {
    fn matches(self, event: &LiveEvent) -> bool {
        match self {
            Self::Task(id) => event.task_id() == id,
            Self::Global => event.is_task_level() || matches!(event, LiveEvent::Indicator(_)),
        }
    }
}

/// What a stream sends next.
#[derive(Debug, PartialEq)]
enum Outgoing {
    Live(LiveEvent),
    /// Identification sources were applied or failed to reload.
    Identify(IdentifyEvent),
    /// A hunt run of the user made progress, or a livehunt raised an alert.
    Hunt(HuntEvent),
    /// The subscriber lagged behind and missed events.
    Resync,
}

/// Whose eyes a stream's live events are filtered with.
enum Audience {
    /// Every event passes: the viewer sees every task, or the stream is
    /// scoped to one task whose visibility was checked when it opened.
    All,
    /// Events of tasks visible to `viewer` pass; `seen` remembers the answers.
    Viewer {
        pool: PgPool,
        viewer: Viewer,
        seen: HashMap<i32, bool>,
    },
}

impl Audience {
    fn of(pool: &PgPool, viewer: Viewer) -> Self {
        match viewer {
            Viewer::All => Self::All,
            viewer => Self::Viewer {
                pool: pool.clone(),
                viewer,
                seen: HashMap::new(),
            },
        }
    }

    /// Whether events of `task_id` may be sent. A failed lookup admits nothing.
    async fn admits(&mut self, task_id: i32) -> bool {
        let Self::Viewer { pool, viewer, seen } = self else {
            return true;
        };
        if let Some(&visible) = seen.get(&task_id) {
            return visible;
        }
        let visible = match is_task_visible(pool, viewer, task_id).await {
            Ok(visible) => visible,
            Err(e) => {
                warn!(task_id, error = %e, "failed to check task visibility for an event stream");
                return false;
            }
        };
        if seen.len() >= MAX_REMEMBERED_TASKS {
            seen.clear();
        }
        seen.insert(task_id, visible);
        visible
    }

    /// Drop the remembered answers: the client refetches after a resync, so
    /// the stream should agree with what it is about to read.
    fn forget(&mut self) {
        if let Self::Viewer { seen, .. } = self {
            seen.clear();
        }
    }
}

/// Stream task events
///
/// Opens a [Server-Sent Events](https://html.spec.whatwg.org/multipage/server-sent-events.html)
/// stream of live changes to the tasks you can see. With `task_id`, the
/// stream carries every event of that task, which must be visible to you
/// when you connect. Without it, it carries the status changes of all tasks
/// visible to you, the indicators of those tasks whose verdict got worse,
/// identification reloads, the progress of the hunt runs you started, and the
/// alerts of your livehunts.
///
/// Delivery:
///
/// - Events are sent after the change is saved, so a request made in
///   response to an event sees the new state.
/// - Events are not replayed. When you connect, when you receive `resync`,
///   and when you reconnect after the connection dropped, fetch the current
///   state (for example `GET /v1/tasks/{id}/tree`) and apply events from there.
/// - `resync` means the stream fell more than 1024 events behind and
///   dropped some.
/// - Progress events are limited to four per second per job and plugin. The
///   latest update is still delivered, and a plugin's final `1.0` is sent at
///   once. Values outside `0.0` to `1.0` are clamped, non-numeric values are
///   dropped, messages are cut to 512 bytes, and progress reported after a job
///   stops running is discarded.
/// - Idle streams carry a keep-alive comment every 15 seconds.
/// - A stream ends after 15 minutes, and when the daemon shuts down.
///   Reconnect to continue: the new connection is authenticated, and task
///   visibility checked, again. `EventSource` clients reconnect on their own.
#[utoipa::path(
    get,
    path = "/v1/events",
    tag = "events",
    operation_id = "stream_events",
    params(EventsQuery),
    responses(
        (
            status = 200,
            description = "The event stream. Each item is one event; see the item schema \
                for every event name and its data.",
            content_type = "text/event-stream",
            item_schema = ServerEvent
        ),
        (
            status = 400,
            description = "`task_id` is not an integer, or the query has another \
                parameter.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 404,
            description = "`task_id` names no task visible to you.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn events(
    State(state): State<AppState>,
    principal: Principal,
    Query(query): Query<EventsQuery>,
) -> Result<Sse<impl Stream<Item = std::result::Result<Event, Infallible>>>> {
    let scope = query.task_id.map_or(Scope::Global, Scope::Task);
    let viewer = principal.viewer();
    let audience = match scope {
        Scope::Task(id) => {
            if !is_task_visible(&state.pool, &viewer, id)
                .await
                .map_err(|e| Error::Internal(e.to_string()))?
            {
                return Err(Error::NotFound);
            }
            Audience::All
        }
        Scope::Global => Audience::of(&state.pool, viewer),
    };
    let stream = outgoing(
        Buses {
            live: state.orchestrator.subscribe(),
            identify: Some(state.identifier.subscribe()),
            hunts: Some(state.hunts.subscribe()),
        },
        scope,
        principal.user_id,
        audience,
        Instant::now() + MAX_STREAM_LIFETIME,
        state.shutdown,
    )
    .map(|o| Ok(sse_event(&o)));
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(KEEP_ALIVE)))
}

/// Where a stream's events come from. A closed optional bus becomes `None`.
struct Buses {
    live: broadcast::Receiver<LiveEvent>,
    identify: Option<broadcast::Receiver<IdentifyEvent>>,
    hunts: Option<broadcast::Receiver<HuntEvent>>,
}

/// Live events of `scope` that `audience` admits, and in global scope also
/// identification events and the hunt events meant for `user`; a resync marker
/// after a lag. Ends at `deadline`, when `shutdown` fires, or when the
/// orchestrator's bus closes.
fn outgoing(
    mut buses: Buses,
    scope: Scope,
    user: Uuid,
    audience: Audience,
    deadline: Instant,
    shutdown: CancellationToken,
) -> impl Stream<Item = Outgoing> {
    if scope != Scope::Global {
        buses.identify = None;
        buses.hunts = None;
    }
    futures::stream::unfold(
        (buses, audience, shutdown),
        move |(mut buses, mut audience, shutdown)| async move {
            loop {
                let out = tokio::select! {
                    () = shutdown.cancelled() => return None,
                    () = tokio::time::sleep_until(deadline) => return None,
                    next = buses.live.recv() => match next {
                        Ok(event) if scope.matches(&event) => {
                            if !audience.admits(event.task_id()).await {
                                continue;
                            }
                            Outgoing::Live(event)
                        }
                        Ok(_) => continue,
                        Err(RecvError::Lagged(_)) => Outgoing::Resync,
                        Err(RecvError::Closed) => return None,
                    },
                    next = recv(&mut buses.identify), if buses.identify.is_some() => match next {
                        Ok(event) => Outgoing::Identify(event),
                        Err(RecvError::Lagged(_)) => Outgoing::Resync,
                        Err(RecvError::Closed) => {
                            buses.identify = None;
                            continue;
                        }
                    },
                    next = recv(&mut buses.hunts), if buses.hunts.is_some() => match next {
                        // Whatever tasks the user sees: a hunt event is
                        // personal, and names no file.
                        Ok(event) if event.user_id() == user => Outgoing::Hunt(event),
                        Ok(_) => continue,
                        Err(RecvError::Lagged(_)) => Outgoing::Resync,
                        Err(RecvError::Closed) => {
                            buses.hunts = None;
                            continue;
                        }
                    },
                };
                if out == Outgoing::Resync {
                    audience.forget();
                }
                return Some((out, (buses, audience, shutdown)));
            }
        },
    )
}

/// Next event of an optional bus; only polled while `rx` is `Some`.
async fn recv<T: Clone>(rx: &mut Option<broadcast::Receiver<T>>) -> Result<T, RecvError> {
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
        Outgoing::Hunt(event) => Event::default()
            .event(event.kind())
            .json_data(event)
            .unwrap_or_else(|e| {
                warn!(error = %e, "failed to encode hunt event; asking client to resync");
                resync()
            }),
        Outgoing::Resync => resync(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::auth::testdb::TestDb;
    use malbox_database::outcome::{ErrorCode, JobGap};
    use malbox_database::repositories::hunts::HuntRunStatus;
    use malbox_database::repositories::users::{self, NewUser};
    use malbox_plugin_core::report::{Gap, GapCode};
    use malbox_scheduler::{JobChanged, JobProgress, TaskChanged};

    /// A deadline no test reaches.
    fn far() -> Instant {
        Instant::now() + Duration::from_secs(3600)
    }

    /// The live and identify buses, without one for hunts.
    fn buses(
        live: broadcast::Receiver<LiveEvent>,
        identify: broadcast::Receiver<IdentifyEvent>,
    ) -> Buses {
        Buses {
            live,
            identify: Some(identify),
            hunts: None,
        }
    }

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
            error_code: None,
            skip_reason: None,
            canceled_by: None,
            error_message: None,
            gaps: Vec::new(),
            detonation_end: None,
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
    fn job_events_carry_typed_outcomes() {
        let LiveEvent::Job(mut event) = job(1) else {
            unreachable!("job() builds a job event");
        };
        event.state = "failed".into();
        event.error_code = Some(ErrorCode::NoMachine);
        event.gaps = vec![JobGap {
            plugin: "sysmon".into(),
            gap: Gap::new(GapCode::MonitorFailed, "the monitor stopped"),
        }];
        let wire = serde_json::to_value(LiveEvent::Job(event)).unwrap();
        assert_eq!(wire["kind"], "job");
        assert_eq!(wire["error_code"], "no_machine");
        assert_eq!(wire["gaps"][0]["plugin"], "sysmon");
        assert_eq!(wire["gaps"][0]["code"], "monitor_failed");
        assert_eq!(wire["detonation_end"], serde_json::Value::Null);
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

    fn indicator(task_id: i32) -> LiveEvent {
        LiveEvent::Indicator(IndicatorChanged {
            task_id,
            indicator_id: 5,
            indicator_kind: "network.domain".into(),
            value: "evil.example".into(),
            from: None,
            to: "malicious".into(),
        })
    }

    #[test]
    fn global_scope_carries_task_and_indicator_events() {
        assert!(Scope::Global.matches(&task(1)));
        assert!(Scope::Global.matches(&task(2)));
        assert!(Scope::Global.matches(&indicator(1)));
        assert!(!Scope::Global.matches(&job(1)));
        assert!(!Scope::Global.matches(&progress(1)));
        assert!(Scope::Task(1).matches(&indicator(1)));
        assert!(!Scope::Task(2).matches(&indicator(1)));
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
        let mut stream = Box::pin(outgoing(
            buses(rx, id_rx),
            Scope::Task(1),
            Uuid::nil(),
            Audience::All,
            far(),
            shutdown.clone(),
        ));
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
        let mut stream = Box::pin(outgoing(
            buses(rx, id_rx),
            Scope::Global,
            Uuid::nil(),
            Audience::All,
            far(),
            CancellationToken::new(),
        ));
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

    fn hunt_run(user_id: Uuid) -> HuntEvent {
        HuntEvent::HuntRun(HuntRunChanged {
            run_id: 1,
            hunt_id: 2,
            status: HuntRunStatus::Running,
            files_total: Some(3),
            files_scanned: 1,
            files_skipped: 0,
            matches: 0,
            user_id,
        })
    }

    fn alert(user_id: Uuid) -> HuntEvent {
        HuntEvent::Alert(AlertRaised {
            alert_id: 1,
            hunt_id: 2,
            hunt_name: "h".into(),
            user_id,
        })
    }

    #[tokio::test]
    async fn hunt_events_reach_only_their_user_in_global_scope() {
        let (alice, bob) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let (tx, _) = broadcast::channel(16);
        let (id_tx, _) = broadcast::channel(16);
        let (hunt_tx, _) = broadcast::channel(16);
        let open = |scope, user| {
            let buses = Buses {
                live: tx.subscribe(),
                identify: Some(id_tx.subscribe()),
                hunts: Some(hunt_tx.subscribe()),
            };
            // `All`: seeing every task does not widen who gets hunt events.
            Box::pin(outgoing(
                buses,
                scope,
                user,
                Audience::All,
                far(),
                CancellationToken::new(),
            ))
        };
        let mut for_alice = open(Scope::Global, alice);
        let mut for_bob = open(Scope::Global, bob);
        let mut of_task = open(Scope::Task(1), alice);

        for event in [hunt_run(alice), alert(alice)] {
            hunt_tx.send(event.clone()).unwrap();
            assert_eq!(for_alice.next().await, Some(Outgoing::Hunt(event)));
        }
        hunt_tx.send(alert(bob)).unwrap();
        assert_eq!(
            for_bob.next().await,
            Some(Outgoing::Hunt(alert(bob))),
            "alice's events are passed over"
        );

        drop(hunt_tx);
        tx.send(task(1)).unwrap();
        for stream in [&mut for_bob, &mut for_alice, &mut of_task] {
            assert_eq!(
                stream.next().await,
                Some(Outgoing::Live(task(1))),
                "no hunt event of others, none in task scope, and a closed bus is ignored"
            );
        }
    }

    #[tokio::test]
    async fn lagging_subscriber_gets_resync() {
        let (tx, rx) = broadcast::channel(2);
        let (_id_tx, id_rx) = broadcast::channel(2);
        let mut stream = Box::pin(outgoing(
            buses(rx, id_rx),
            Scope::Global,
            Uuid::nil(),
            Audience::All,
            far(),
            CancellationToken::new(),
        ));
        for id in 0..4 {
            tx.send(task(id)).unwrap();
        }
        assert_eq!(stream.next().await, Some(Outgoing::Resync));
        assert_eq!(stream.next().await, Some(Outgoing::Live(task(2))));
        drop(tx);
        assert_eq!(stream.next().await, Some(Outgoing::Live(task(3))));
        assert_eq!(stream.next().await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn stream_ends_at_the_deadline() {
        let (tx, rx) = broadcast::channel(16);
        let (_id_tx, id_rx) = broadcast::channel(16);
        let opened = Instant::now();
        let mut stream = Box::pin(outgoing(
            buses(rx, id_rx),
            Scope::Global,
            Uuid::nil(),
            Audience::All,
            opened + MAX_STREAM_LIFETIME,
            CancellationToken::new(),
        ));
        tx.send(task(1)).unwrap();
        assert_eq!(stream.next().await, Some(Outgoing::Live(task(1))));
        assert_eq!(
            stream.next().await,
            None,
            "an idle stream ends although its bus is open"
        );
        assert_eq!(opened.elapsed(), MAX_STREAM_LIFETIME);
    }

    #[tokio::test]
    async fn audience_admits_only_tasks_visible_to_its_viewer() {
        let Some(db) = TestDb::create().await else {
            return;
        };
        let pool = db.pool.clone();
        let mut ids = Vec::new();
        let mut conn = pool.acquire().await.unwrap();
        for username in ["alice", "bob"] {
            let user = users::insert_user(
                &mut conn,
                &NewUser {
                    username,
                    display_name: None,
                    password_hash: "not-a-real-hash",
                    password_change_required: false,
                    roles: &[],
                },
            )
            .await
            .unwrap();
            ids.push(user.id);
        }
        drop(conn);
        let (alice, bob) = (ids[0], ids[1]);
        let mut tasks = Vec::new();
        for visibility in ["private", "instance"] {
            let id: i32 = sqlx::query_scalar(
                "insert into tasks (target, max_depth, max_artifacts, max_detonations, \
                 max_total_bytes, created_on, deadline, owner_id, visibility) \
                 values ('t', 1, 1, 1, 1, now(), now(), $1, $2::text::task_visibility) \
                 returning id",
            )
            .bind(alice)
            .bind(visibility)
            .fetch_one(&pool)
            .await
            .unwrap();
            tasks.push(id);
        }
        let (private, shared) = (tasks[0], tasks[1]);

        let mut for_bob = Audience::of(&pool, Viewer::User(bob));
        assert!(
            !for_bob.admits(private).await,
            "another user's private task"
        );
        assert!(for_bob.admits(shared).await);
        assert!(
            !for_bob.admits(i32::MAX).await,
            "a task that does not exist"
        );
        let mut for_alice = Audience::of(&pool, Viewer::User(alice));
        assert!(for_alice.admits(private).await, "the owner's private task");
        assert!(Audience::of(&pool, Viewer::All).admits(private).await);

        // The answer is remembered until a resync drops it.
        sqlx::query("update tasks set visibility = 'instance' where id = $1")
            .bind(private)
            .execute(&pool)
            .await
            .unwrap();
        assert!(!for_bob.admits(private).await, "remembered");
        for_bob.forget();
        assert!(for_bob.admits(private).await, "re-read after a resync");

        // A filtered stream forwards only the admitted task's events.
        let (tx, rx) = broadcast::channel(16);
        let (_id_tx, id_rx) = broadcast::channel(16);
        sqlx::query("update tasks set visibility = 'private' where id = $1")
            .bind(private)
            .execute(&pool)
            .await
            .unwrap();
        let mut stream = Box::pin(outgoing(
            buses(rx, id_rx),
            Scope::Global,
            Uuid::nil(),
            Audience::of(&pool, Viewer::User(bob)),
            far(),
            CancellationToken::new(),
        ));
        tx.send(task(private)).unwrap();
        tx.send(task(shared)).unwrap();
        assert_eq!(stream.next().await, Some(Outgoing::Live(task(shared))));
        tx.send(indicator(private)).unwrap();
        tx.send(indicator(shared)).unwrap();
        assert_eq!(
            stream.next().await,
            Some(Outgoing::Live(indicator(shared))),
            "indicator events follow the visibility of their task"
        );

        drop(stream);
        db.drop().await;
    }
}
