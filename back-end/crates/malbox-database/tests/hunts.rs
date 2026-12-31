//! Hunts, their runs, livehunts and alerts, against a real Postgres.
//! Gated on `MALBOX_TEST_DATABASE_URL`.

mod common;

use common::TestDb;
use malbox_database::Viewer;
use malbox_database::repositories::artifacts::{self, NewArtifact};
use malbox_database::repositories::hunts::{
    self, AlertFilter, AlertState, FileTotals, HuntLive, HuntRun, HuntRunStatus, HuntScope,
    HuntSkipReason, HuntUpdate, HuntVersion, LiveFile, LiveResult, LiveStop, MatchFilter, NewHunt,
    NewMatch, NewRun, NewSkip, RunEnd, RunFilter,
};
use malbox_database::repositories::tasks::{self, NewTask, TaskVisibility};
use malbox_database::repositories::users::{self, NewUser};
use sqlx::PgPool;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

async fn seed_user(pool: &PgPool, username: &str) -> Uuid {
    let mut conn = pool.acquire().await.expect("acquire");
    users::insert_user(
        &mut conn,
        &NewUser {
            username,
            display_name: None,
            password_hash: "not-a-real-hash",
            password_change_required: false,
            roles: &["analyst".to_string()],
        },
    )
    .await
    .expect("insert user")
    .id
}

/// A file as a task of `owner` stores it.
#[derive(Clone, Copy)]
struct File<'a> {
    sha256: &'a str,
    owner: Uuid,
    visibility: TaskVisibility,
    artifact_type: &'a str,
    size: i64,
    stored: bool,
}

/// An instance-visible 3-byte file of `owner`.
fn file(sha256: &str, owner: Uuid) -> File<'_> {
    File {
        sha256,
        owner,
        visibility: TaskVisibility::Instance,
        artifact_type: "data",
        size: 3,
        stored: true,
    }
}

/// Stores the file in a new task, without a sample, and returns the artifact.
async fn store(pool: &PgPool, file: File<'_>) -> i64 {
    let empty = serde_json::json!({});
    let mut tx = pool.begin().await.expect("begin");
    let task = tasks::insert_task(
        &mut tx,
        &NewTask {
            target: "sample.bin",
            plugins: &[],
            excluded_plugins: &[],
            timeout: 300,
            priority: 1,
            machine_id: None,
            platform: None,
            snapshot_id: None,
            params: &empty,
            max_depth: 6,
            max_artifacts: 10,
            max_detonations: 1,
            max_total_bytes: 1 << 20,
            deadline: OffsetDateTime::now_utc(),
            sample_id: None,
            parent_task_id: None,
            owner: Some("someone"),
            owner_id: Some(file.owner),
            visibility: file.visibility,
            tags: None,
            shared_data: &empty,
        },
    )
    .await
    .expect("insert task");
    let (artifact, _) = artifacts::insert_or_get_artifact(
        &mut tx,
        &NewArtifact {
            task_id: task.id,
            sha256: file.sha256,
            size_bytes: file.size,
            storage_path: file.stored.then_some("samples/x"),
            analyze: false,
            sample_id: None,
            depth: 0,
            artifact_type: file.artifact_type,
            mime: "application/octet-stream",
            state: if file.stored { "stored" } else { "dropped" },
            drop_reason: None,
            priority: 1,
            analyze_requested: false,
            artifact_rule: None,
            dynamic_recursion_bypass: false,
            identification: None,
        },
    )
    .await
    .expect("insert artifact");
    tx.commit().await.expect("commit");
    artifact.id
}

/// A shared hunt with one version.
async fn seed_hunt(pool: &PgPool, owner: Uuid, live: HuntLive) -> (i64, HuntVersion) {
    let mut tx = pool.begin().await.expect("begin");
    let id = hunts::insert_hunt(
        &mut tx,
        &NewHunt {
            name: "hunt",
            description: None,
            owner_id: owner,
            scope: HuntScope::Shared,
            live,
        },
    )
    .await
    .expect("insert hunt");
    let version = add_version(&mut tx, id, owner).await;
    tx.commit().await.expect("commit");
    (id, version)
}

async fn add_version(conn: &mut sqlx::PgConnection, hunt: i64, author: Uuid) -> HuntVersion {
    hunts::insert_version(conn, hunt, "rule r", &["r".to_string()], author)
        .await
        .expect("insert version")
        .expect("the hunt exists")
}

async fn queue_run(
    pool: &PgPool,
    version: &HuntVersion,
    started_by: Uuid,
    filter: &RunFilter,
) -> Option<HuntRun> {
    hunts::insert_run(
        pool,
        &NewRun {
            hunt_id: version.hunt_id,
            version_id: version.id,
            started_by,
            all_tasks: false,
            filter,
        },
        2,
    )
    .await
    .expect("insert run")
}

fn matched(sha256: &str, rule: &str) -> NewMatch {
    NewMatch {
        sha256: sha256.into(),
        rule: rule.into(),
        tags: vec!["tag".into()],
        strings: serde_json::json!([]),
    }
}

fn skipped(sha256: &str) -> NewSkip {
    NewSkip {
        sha256: sha256.into(),
        reason: HuntSkipReason::Failed,
        detail: Some("why".into()),
    }
}

/// Hashes of all matches and of the skips of `run_id` that `viewer` reads.
async fn read_by(
    pool: &PgPool,
    viewer: &Viewer,
    hunt_id: i64,
    run_id: Option<i64>,
) -> (Vec<String>, Vec<String>) {
    let filter = MatchFilter {
        hunt_id,
        version: None,
        rule: None,
        run_id: None,
        before: None,
        limit: 50,
    };
    let matches = hunts::fetch_matches_page(pool, viewer, &filter)
        .await
        .expect("matches");
    let skips = hunts::fetch_skips_page(pool, viewer, hunt_id, run_id, None, 50)
        .await
        .expect("skips");
    (
        matches.into_iter().map(|m| m.sha256).collect(),
        skips.into_iter().map(|s| s.sha256).collect(),
    )
}

async fn queued(pool: &PgPool) -> Vec<LiveFile> {
    hunts::fetch_live_batch(pool, 50).await.expect("live batch")
}

/// The number of files a run of `viewer` with `filter` would scan.
async fn files(pool: &PgPool, viewer: &Viewer, filter: &RunFilter) -> i64 {
    hunts::estimate(pool, viewer, filter)
        .await
        .expect("estimate")
        .files
}

#[tokio::test]
async fn candidates_are_stored_files_in_visible_tasks_once_each() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let alice = seed_user(&pool, "alice").await;
    let bob = seed_user(&pool, "bob").await;
    let private = TaskVisibility::Private;
    store(&pool, file("aa", alice)).await;
    store(&pool, file("aa", bob)).await;
    store(
        &pool,
        File {
            visibility: private,
            ..file("bb", alice)
        },
    )
    .await;
    store(
        &pool,
        File {
            stored: false,
            ..file("cc", alice)
        },
    )
    .await;

    let all = RunFilter::default();
    for (viewer, expected) in [
        (Viewer::User(alice), 2),
        (Viewer::User(bob), 1),
        (Viewer::All, 2),
    ] {
        assert_eq!(
            hunts::estimate(&pool, &viewer, &all).await.unwrap(),
            FileTotals {
                files: expected,
                bytes: 3 * expected
            },
            "{viewer:?}"
        );
    }

    let (_, version) = seed_hunt(&pool, alice, HuntLive::Off).await;
    let run = queue_run(&pool, &version, bob, &all).await.unwrap();
    store(&pool, file("ab", bob)).await;
    let batch = hunts::fetch_run_batch(&pool, &run, 10).await.unwrap();
    let hashes: Vec<&str> = batch.iter().map(|f| f.sha256.as_str()).collect();
    assert_eq!(
        hashes,
        ["aa"],
        "neither alice's private file nor one stored after the run was queued"
    );
    db.drop().await;
}

#[tokio::test]
async fn filters_select_by_type_size_and_date() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let alice = seed_user(&pool, "alice").await;
    for (sha256, artifact_type, size, on) in [
        (
            "01",
            "executable/windows/pe32",
            10,
            datetime!(2026-01-01 0:00 UTC),
        ),
        (
            "02",
            "executable/linux/elf64",
            20,
            datetime!(2026-02-01 0:00 UTC),
        ),
        ("03", "a_b%c", 30, datetime!(2026-03-01 0:00 UTC)),
        ("04", "aXbYc", 40, datetime!(2026-04-01 0:00 UTC)),
    ] {
        let id = store(
            &pool,
            File {
                artifact_type,
                size,
                ..file(sha256, alice)
            },
        )
        .await;
        sqlx::query("update task_artifacts set created_on = $2 where id = $1")
            .bind(id)
            .bind(on)
            .execute(&pool)
            .await
            .unwrap();
    }
    let (_, version) = seed_hunt(&pool, alice, HuntLive::Off).await;
    let types = |patterns: &[&str]| RunFilter {
        types: patterns.iter().map(ToString::to_string).collect(),
        ..RunFilter::default()
    };
    for (filter, expected) in [
        (types(&["executable/*"]), &["01", "02"][..]),
        (types(&["executable/linux/*", "aXbYc"]), &["02", "04"]),
        (types(&["a_b%c"]), &["03"]),
        (types(&["*"]), &["01", "02", "03", "04"]),
        (types(&["executable"]), &[]),
        (
            RunFilter {
                max_size: Some(20),
                ..RunFilter::default()
            },
            &["01", "02"],
        ),
        (
            RunFilter {
                stored_after: Some(datetime!(2026-02-01 0:00 UTC)),
                stored_before: Some(datetime!(2026-04-01 0:00 UTC)),
                ..RunFilter::default()
            },
            &["02", "03"],
        ),
    ] {
        let run = queue_run(&pool, &version, alice, &filter).await.unwrap();
        assert_eq!(run.filter, filter, "the filter round-trips");
        let batch = hunts::fetch_run_batch(&pool, &run, 10).await.unwrap();
        let hashes: Vec<String> = batch.into_iter().map(|f| f.sha256).collect();
        assert_eq!(hashes, expected, "{filter:?}");
        hunts::cancel_run(&pool, run.id).await.unwrap().unwrap();
    }
    db.drop().await;
}

#[tokio::test]
async fn a_run_resumes_after_its_cursor_and_ends_once() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let alice = seed_user(&pool, "alice").await;
    for sha256 in ["03", "01", "02"] {
        store(&pool, file(sha256, alice)).await;
    }
    let (_, version) = seed_hunt(&pool, alice, HuntLive::Off).await;
    let all = RunFilter::default();
    let first = queue_run(&pool, &version, alice, &all).await.unwrap();
    let second = queue_run(&pool, &version, alice, &all).await.unwrap();
    assert!(
        queue_run(&pool, &version, alice, &all).await.is_none(),
        "the limit counts queued runs"
    );
    let bob = seed_user(&pool, "bob").await;
    assert!(
        queue_run(&pool, &version, bob, &all).await.is_some(),
        "the limit is per user"
    );

    let mut run = hunts::claim_run(&pool).await.unwrap().unwrap();
    assert_eq!((run.id, run.status), (first.id, HuntRunStatus::Running));
    assert_eq!(hunts::set_run_totals(&pool, &run).await.unwrap().files, 3);
    let batch = hunts::fetch_run_batch(&pool, &run, 2).await.unwrap();
    assert_eq!(batch[1].sha256, "02");
    run.cursor_sha256 = Some("02".into());
    run.files_scanned = 1;
    run.files_skipped = 1;
    run.matches = 2;
    let found = [matched("01", "r"), matched("01", "s")];
    assert!(
        hunts::checkpoint_run(&pool, &run, &found, &[skipped("02")])
            .await
            .unwrap()
    );

    assert_eq!(hunts::recover_runs(&pool).await.unwrap(), 1);
    let resumed = hunts::claim_run(&pool).await.unwrap().unwrap();
    assert_eq!(resumed.id, first.id, "the oldest run goes first");
    assert_eq!(
        (resumed.files_total, resumed.files_scanned, resumed.matches),
        (Some(3), 1, 2)
    );
    let rest = hunts::fetch_run_batch(&pool, &resumed, 10).await.unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].sha256, "03");

    let done = hunts::finish_run(&pool, run.id, RunEnd::Truncated)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (done.status, done.truncated),
        (HuntRunStatus::Completed, true)
    );
    assert!(hunts::cancel_run(&pool, run.id).await.unwrap().is_none());

    // A canceled run takes neither results nor another end.
    let mut run = hunts::claim_run(&pool).await.unwrap().unwrap();
    assert_eq!(run.id, second.id);
    hunts::cancel_run(&pool, run.id).await.unwrap().unwrap();
    run.files_scanned = 1;
    assert!(
        !hunts::checkpoint_run(&pool, &run, &[matched("03", "r")], &[])
            .await
            .unwrap()
    );
    assert!(
        hunts::finish_run(&pool, run.id, RunEnd::Completed)
            .await
            .unwrap()
            .is_none()
    );
    let run = hunts::fetch_run(&pool, run.id).await.unwrap().unwrap();
    assert_eq!(
        (run.status, run.files_scanned),
        (HuntRunStatus::Canceled, 0)
    );
    let (matches, skips) = read_by(&pool, &Viewer::All, version.hunt_id, Some(first.id)).await;
    assert_eq!((matches.len(), skips.len()), (2, 1));
    db.drop().await;
}

#[tokio::test]
async fn results_show_only_files_the_reader_sees() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let alice = seed_user(&pool, "alice").await;
    let bob = seed_user(&pool, "bob").await;
    let private = File {
        visibility: TaskVisibility::Private,
        ..file("aa", alice)
    };
    store(&pool, private).await;
    let (hunt, version) = seed_hunt(&pool, alice, HuntLive::On).await;
    store(
        &pool,
        File {
            sha256: "bb",
            ..private
        },
    )
    .await;
    let live = queued(&pool).await;
    let results = [LiveResult {
        hunt_id: hunt,
        version_id: version.id,
        matches: vec![matched("bb", "r"), matched("bb", "s")],
        skip: None,
    }];
    hunts::settle_live(&pool, &live[0], &results, 10)
        .await
        .unwrap();
    queue_run(&pool, &version, alice, &RunFilter::default()).await;
    let mut run = hunts::claim_run(&pool).await.unwrap().unwrap();
    run.files_skipped = 1;
    assert!(
        hunts::checkpoint_run(&pool, &run, &[], &[skipped("aa")])
            .await
            .unwrap()
    );

    let run_id = Some(run.id);
    let (a, b) = (Viewer::User(alice), Viewer::User(bob));
    let (matches, skips) = read_by(&pool, &a, hunt, run_id).await;
    assert_eq!((matches.len(), skips.len()), (2, 1));
    let count = |viewer: Viewer| {
        let pool = pool.clone();
        async move {
            hunts::count_matched_files(&pool, &viewer, version.id)
                .await
                .unwrap()
        }
    };
    assert_eq!(count(a.clone()).await, 1, "two rules, one file");
    assert_eq!(read_by(&pool, &b, hunt, run_id).await, (vec![], vec![]));
    assert_eq!(count(b.clone()).await, 0);

    // Bob stores one of the files himself: now he may know about it.
    let own = store(
        &pool,
        File {
            owner: bob,
            sha256: "bb",
            ..private
        },
    )
    .await;
    let filter = MatchFilter {
        hunt_id: hunt,
        version: Some(1),
        rule: Some("s"),
        run_id: None,
        before: None,
        limit: 1,
    };
    let page = hunts::fetch_matches_page(&pool, &b, &filter).await.unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].file.artifact_id, own, "through his own task");
    assert_eq!(count(b).await, 1);

    db.drop().await;
}

#[tokio::test]
async fn the_inbox_holds_the_owners_alerts_about_files_they_see() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let alice = seed_user(&pool, "alice").await;
    let bob = seed_user(&pool, "bob").await;
    let a = Viewer::User(alice);
    let private = File {
        visibility: TaskVisibility::Private,
        ..file("bb", alice)
    };
    let (hunt, version) = seed_hunt(&pool, alice, HuntLive::On).await;
    store(&pool, private).await;
    store(
        &pool,
        File {
            owner: bob,
            ..private
        },
    )
    .await;
    let result = LiveResult {
        hunt_id: hunt,
        version_id: version.id,
        matches: vec![matched("bb", "r"), matched("bb", "s")],
        skip: None,
    };
    let live = queued(&pool).await;
    let raised = hunts::settle_live(&pool, &live[0], &[result], 10)
        .await
        .unwrap();
    assert_eq!((raised.len(), raised[0].user_id), (1, alice));

    let inbox = AlertFilter {
        user_id: alice,
        state: None,
        hunt_id: None,
        before: None,
        limit: 50,
    };
    let alerts = hunts::fetch_alerts_page(&pool, &a, &inbox).await.unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rules, ["r", "s"]);
    assert_eq!(hunts::count_new_alerts(&pool, &a, alice).await.unwrap(), 1);
    let ids = [alerts[0].id];
    let set = |user, state| hunts::set_alert_state(&pool, user, &ids, state);
    assert_eq!(set(bob, AlertState::Dismissed).await.unwrap(), 0);
    assert_eq!(set(alice, AlertState::Acknowledged).await.unwrap(), 1);
    assert_eq!(hunts::count_new_alerts(&pool, &a, alice).await.unwrap(), 0);
    sqlx::query("delete from tasks where owner_id = $1")
        .bind(alice)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        hunts::fetch_alerts_page(&pool, &a, &inbox)
            .await
            .unwrap()
            .is_empty(),
        "bob's private copy does not keep alice's alert"
    );
    db.drop().await;
}

#[tokio::test]
async fn only_newly_stored_blobs_are_queued_while_a_hunt_is_live() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let alice = seed_user(&pool, "alice").await;
    let (hunt, _) = seed_hunt(&pool, alice, HuntLive::Off).await;
    store(&pool, file("01", alice)).await;
    assert_eq!(queued(&pool).await, [], "no livehunt");

    let on = HuntUpdate {
        live: Some(HuntLive::On),
        ..HuntUpdate::default()
    };
    assert!(hunts::update_hunt(&pool, hunt, &on).await.unwrap());
    let refused = store(
        &pool,
        File {
            stored: false,
            ..file("02", alice)
        },
    )
    .await;
    assert_eq!(queued(&pool).await, [], "a refused blob cannot be scanned");
    let stored = store(&pool, file("03", alice)).await;
    assert!(
        artifacts::attach_artifact_blob(&pool, refused, "samples/02")
            .await
            .unwrap()
    );
    let batch = queued(&pool).await;
    assert_eq!(batch.len(), 2);
    assert_eq!((batch[0].artifact_id, &*batch[0].sha256), (refused, "02"));
    assert_eq!(batch[1].artifact_id, stored);
    assert_eq!(batch[1].owner_id, Some(alice));

    hunts::discard_live_files(&pool, &[refused]).await.unwrap();
    assert_eq!(queued(&pool).await.len(), 1);
    db.drop().await;
}

#[tokio::test]
async fn livehunts_alert_once_per_file_up_to_their_limit() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let alice = seed_user(&pool, "alice").await;
    let (hunt, version) = seed_hunt(&pool, alice, HuntLive::On).await;
    let gone = LiveResult {
        hunt_id: i64::MAX,
        version_id: i64::MAX,
        matches: vec![matched("x", "r")],
        skip: None,
    };
    // Settles the only queued file as matched; the number of alerts raised.
    let settle = |version_id: i64, limit: i64| {
        let (pool, gone) = (pool.clone(), gone.clone());
        async move {
            let batch = queued(&pool).await;
            let [file] = batch.as_slice() else {
                panic!("one file is queued: {batch:?}");
            };
            let result = LiveResult {
                hunt_id: hunt,
                version_id,
                matches: vec![matched(&file.sha256, "r")],
                skip: None,
            };
            let raised = hunts::settle_live(&pool, file, &[result, gone], limit)
                .await
                .unwrap();
            assert_eq!(queued(&pool).await, [], "settled files leave the queue");
            raised.len()
        }
    };
    let state = || async {
        let h = hunts::fetch_hunt(&pool, hunt).await.unwrap().unwrap();
        (h.live, h.live_reason)
    };

    store(&pool, file("01", alice)).await;
    assert_eq!(settle(version.id, 1).await, 1);
    store(&pool, file("01", alice)).await;
    assert_eq!(settle(version.id, 1).await, 0, "the match is not new");
    let newer = add_version(&mut pool.acquire().await.unwrap(), hunt, alice).await;
    assert_eq!(newer.number, 2);
    store(&pool, file("01", alice)).await;
    assert_eq!(settle(newer.id, 1).await, 0, "a new match, a known file");
    assert_eq!(state().await, (HuntLive::On, None));

    store(&pool, file("02", alice)).await;
    assert_eq!(settle(newer.id, 1).await, 0);
    assert_eq!(
        state().await,
        (HuntLive::Muted, Some("alert_limit".to_string()))
    );
    store(&pool, file("03", alice)).await;
    assert_eq!(settle(newer.id, 100).await, 0, "muted");
    let (matches, _) = read_by(&pool, &Viewer::All, hunt, None).await;
    assert_eq!(matches, ["03", "02", "01", "01"], "no match is dropped");

    // Alerts older than a day do not count.
    let on = HuntUpdate {
        live: Some(HuntLive::On),
        ..HuntUpdate::default()
    };
    hunts::update_hunt(&pool, hunt, &on).await.unwrap();
    assert_eq!(state().await, (HuntLive::On, None), "the reason is cleared");
    sqlx::query("update alerts set created_on = $1")
        .bind(OffsetDateTime::now_utc() - Duration::hours(25))
        .execute(&pool)
        .await
        .unwrap();
    store(&pool, file("04", alice)).await;
    assert_eq!(settle(newer.id, 1).await, 1);

    // Only the current version can stop its hunt.
    let stop = |id| hunts::stop_live(&pool, hunt, id, LiveStop::ScanFailures);
    stop(version.id).await.unwrap();
    assert_eq!(state().await.0, HuntLive::On);
    stop(newer.id).await.unwrap();
    assert_eq!(
        state().await,
        (HuntLive::Off, Some("scan_failures".to_string()))
    );
    db.drop().await;
}

#[tokio::test]
async fn hunts_list_by_reader_and_delete_with_everything() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let alice = seed_user(&pool, "alice").await;
    let bob = seed_user(&pool, "bob").await;
    let (shared, version) = seed_hunt(&pool, alice, HuntLive::On).await;
    let (personal, _) = seed_hunt(&pool, alice, HuntLive::Muted).await;
    let hide = HuntUpdate {
        name: Some("mine"),
        scope: Some(HuntScope::Personal),
        ..HuntUpdate::default()
    };
    hunts::update_hunt(&pool, personal, &hide).await.unwrap();
    let ids = |reader, before| {
        let pool = pool.clone();
        async move {
            let page = hunts::fetch_hunts_page(&pool, reader, before, 50).await;
            page.unwrap().iter().map(|h| h.id).collect::<Vec<_>>()
        }
    };
    assert_eq!(ids(Some(alice), None).await, [personal, shared]);
    assert_eq!(ids(Some(bob), None).await, [shared]);
    assert_eq!(ids(None, None).await, [personal, shared]);
    assert_eq!(ids(None, Some(personal)).await, [shared]);

    let live = |except| hunts::count_live_hunts(&pool, alice, except);
    assert_eq!(live(None).await.unwrap(), 2, "a muted hunt scans too");
    assert_eq!(live(Some(shared)).await.unwrap(), 1);
    let eligible = hunts::fetch_live_hunts(&pool).await.unwrap();
    assert_eq!(eligible.len(), 2);
    assert_eq!(eligible[0].owner_roles, ["analyst"]);
    assert_eq!(eligible[0].version_id, version.id);
    sqlx::query("update users set disabled_at = now() where id = $1")
        .bind(alice)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(hunts::fetch_live_hunts(&pool).await.unwrap(), []);

    store(&pool, file("01", alice)).await;
    queue_run(&pool, &version, bob, &RunFilter::default()).await;
    let run = hunts::claim_run(&pool).await.unwrap().unwrap();
    let found = [matched("01", "r")];
    assert!(
        hunts::checkpoint_run(&pool, &run, &found, &[skipped("01")])
            .await
            .unwrap()
    );
    assert!(hunts::delete_hunt(&pool, shared).await.unwrap());
    assert!(!hunts::delete_hunt(&pool, shared).await.unwrap());
    assert!(
        !hunts::checkpoint_run(&pool, &run, &found, &[])
            .await
            .unwrap(),
        "a run of a deleted hunt is over"
    );
    assert_eq!(files(&pool, &Viewer::All, &RunFilter::default()).await, 1);
    db.drop().await;
}
