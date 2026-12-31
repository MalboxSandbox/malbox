//! Hunts end to end: runs and livehunts with the real scan worker, the blob
//! store and a real Postgres. Gated on `MALBOX_TEST_DATABASE_URL`.
#![cfg(unix)]

#[path = "../../../crates/malbox-database/tests/common/mod.rs"]
mod common;

use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::TestDb;
use malbox_config::HuntsConfig;
use malbox_database::repositories::artifacts::attach_artifact_blob;
use malbox_database::repositories::hunts::{
    self, HuntLive, HuntRun, HuntRunStatus, HuntScope, HuntSkipReason, HuntUpdate, MatchFilter,
    MatchRow, NewHunt, NewRun, RunFilter,
};
use malbox_database::repositories::users::{self, NewUser};
use malbox_database::{PgPool, Viewer};
use malbox_hunt::{HuntCore, HuntError, HuntEvent, HuntHandle, WorkerCommand, WorkerFailure};
use malbox_utils::BlobStore;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const NEEDLE: &str = r#"rule r { strings: $a = "NEEDLE" condition: $a }"#;
const MALBOXD: &str = env!("CARGO_BIN_EXE_malboxd");
/// Longest a test waits for something the service does.
const PATIENCE: Duration = Duration::from_secs(60);

/// Runs a shell script as the scan worker.
fn script(script: &str, args: &[&Path]) -> WorkerCommand {
    let mut all: Vec<OsString> = vec!["-c".into(), script.into(), MALBOXD.into()];
    all.extend(args.iter().map(|a| (*a).into()));
    WorkerCommand {
        program: "/bin/sh".into(),
        args: all,
    }
}

/// A worker whose rule set `id` compiles, and which exits at the first scan.
fn crashing(id: i64) -> WorkerCommand {
    script(
        &format!(
            r#"read -r _; echo '{{"Loaded":{{"sets":[{{"id":{id},"check":{{"rules":[],"errors":[],"warnings":[]}}}}]}}}}'; read -r _; exit 3"#
        ),
        &[],
    )
}

/// The real worker behind a gate: at the fourth file of the first worker it
/// creates the file `reached` and waits until the file `open` exists.
fn gated(reached: &Path, open: &Path) -> WorkerCommand {
    script(
        r#"n=0
        while IFS= read -r line; do
            n=$((n + 1))
            if [ "$n" -eq 5 ]; then
                : > "$1"
                i=0
                while [ ! -e "$2" ] && [ "$i" -lt 6000 ]; do
                    i=$((i + 1))
                    sleep 0.02
                done
            fi
            printf '%s\n' "$line"
        done | "$0" hunt-worker"#,
        &[reached, open],
    )
}

struct World {
    db: TestDb,
    pool: PgPool,
    core: HuntCore,
    dir: TempDir,
}

/// A started hunt service.
struct Service {
    hunts: HuntHandle,
    token: CancellationToken,
    join: JoinHandle<()>,
}

impl Service {
    async fn stop(self) {
        self.token.cancel();
        within(self.join).await.expect("the service does not panic");
    }
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(PATIENCE, future)
        .await
        .expect("it takes too long")
}

impl World {
    async fn create() -> Option<Self> {
        let db = TestDb::create().await?;
        let dir = tempfile::tempdir().expect("temporary directory");
        let core = HuntCore {
            db: db.pool.clone(),
            blobs: Arc::new(BlobStore::local(dir.path()).expect("blob store")),
            settings: Arc::new(HuntsConfig::default()),
            worker: WorkerCommand {
                program: MALBOXD.into(),
                args: vec!["hunt-worker".into()],
            },
        };
        Some(Self {
            pool: db.pool.clone(),
            db,
            core,
            dir,
        })
    }

    fn configure(&mut self, change: impl FnOnce(&mut HuntsConfig)) {
        change(Arc::make_mut(&mut self.core.settings));
    }

    async fn start(&self) -> Service {
        let token = CancellationToken::new();
        let (hunts, join) = malbox_hunt::start(self.core.clone(), token.clone())
            .await
            .expect("start hunts");
        Service { hunts, token, join }
    }

    async fn user(&self, username: &str) -> Uuid {
        let mut conn = self.pool.acquire().await.expect("query");
        users::insert_user(
            &mut conn,
            &NewUser {
                username,
                display_name: None,
                password_hash: "not-a-real-hash",
                password_change_required: false,
                roles: &["analyst".to_owned()],
            },
        )
        .await
        .expect("query")
        .id
    }

    /// Stores `content` in a new task of `owner`, without a sample.
    async fn store(&self, content: &[u8], owner: Uuid, visibility: &str) -> i64 {
        let sha256 = sha256(content);
        let blob = content.to_vec().into();
        let key = self
            .core
            .blobs
            .put_sample(&sha256, blob)
            .await
            .expect("store a blob");
        self.record(content, owner, visibility, Some(&key)).await
    }

    /// Records `content` in a new task without storing it; its artifact id.
    async fn record(
        &self,
        content: &[u8],
        owner: Uuid,
        visibility: &str,
        storage_path: Option<&str>,
    ) -> i64 {
        sqlx::query_scalar(
            "with t as (insert into tasks (target, max_depth, max_artifacts, max_detonations, \
                 max_total_bytes, created_on, deadline, owner_id, visibility) \
                 values ('t', 1, 1, 1, 1, now(), now(), $1, $2::text::task_visibility) \
                 returning id) \
             insert into task_artifacts (task_id, sha256, size_bytes, storage_path, \"analyze\", \
                 depth, artifact_type, mime, state, priority) \
             select id, $3, $4, $5, false, 0, 'data', 'm', \
                 (case when $5::text is null then 'dropped' else 'stored' end)::artifact_state, 1 \
             from t returning id",
        )
        .bind(owner)
        .bind(visibility)
        .bind(sha256(content))
        .bind(i64::try_from(content.len()).expect("small file"))
        .bind(storage_path)
        .fetch_one(&self.pool)
        .await
        .expect("query")
    }

    /// `n` different matching files.
    async fn store_needles(&self, n: usize, owner: Uuid) {
        for i in 0..n {
            let content = format!("NEEDLE {i}");
            self.store(content.as_bytes(), owner, "instance").await;
        }
    }

    /// A shared hunt; its id and the id of its version.
    async fn hunt(&self, owner: Uuid, live: HuntLive, source: &str) -> (i64, i64) {
        let mut tx = self.pool.begin().await.expect("query");
        let hunt = NewHunt {
            name: "h",
            description: None,
            owner_id: owner,
            scope: HuntScope::Shared,
            live,
        };
        let id = hunts::insert_hunt(&mut tx, &hunt).await.expect("query");
        let rules = ["r".to_owned()];
        let version = hunts::insert_version(&mut tx, id, source, &rules, owner)
            .await
            .expect("query")
            .expect("the hunt exists");
        tx.commit().await.expect("query");
        (id, version.id)
    }

    /// Queues a run of `hunt` with the eyes of `viewer`, started by `user`.
    async fn queue(&self, service: &Service, hunt: (i64, i64), user: Uuid, viewer: &Viewer) -> i64 {
        let run = NewRun {
            hunt_id: hunt.0,
            version_id: hunt.1,
            started_by: user,
            all_tasks: *viewer == Viewer::All,
            filter: &RunFilter::default(),
        };
        let run = hunts::insert_run(&self.pool, &run, 100)
            .await
            .expect("query");
        service.hunts.wake();
        run.expect("no run limit").id
    }

    async fn run(&self, id: i64) -> Option<HuntRun> {
        hunts::fetch_run(&self.pool, id).await.expect("query")
    }

    /// The run once it ended.
    async fn ended(&self, id: i64) -> HuntRun {
        within(async {
            loop {
                let run = self.run(id).await.expect("the run exists");
                if !matches!(run.status, HuntRunStatus::Queued | HuntRunStatus::Running) {
                    return run;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
    }

    /// Waits until the livehunts have worked off the queue.
    async fn settled(&self) {
        within(async {
            while !hunts::fetch_live_batch(&self.pool, 1)
                .await
                .expect("query")
                .is_empty()
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    }

    async fn matches(&self, hunt_id: i64, viewer: &Viewer) -> Vec<MatchRow> {
        let filter = MatchFilter {
            hunt_id,
            version: None,
            rule: None,
            run_id: None,
            before: None,
            limit: 200,
        };
        hunts::fetch_matches_page(&self.pool, viewer, &filter)
            .await
            .expect("query")
    }

    async fn skips(&self, hunt_id: i64, run_id: Option<i64>) -> Vec<HuntSkipReason> {
        hunts::fetch_skips_page(&self.pool, &Viewer::All, hunt_id, run_id, None, 200)
            .await
            .expect("query")
            .into_iter()
            .map(|s| s.reason)
            .collect()
    }

    async fn live(&self, hunt_id: i64) -> (HuntLive, Option<String>) {
        let hunt = hunts::fetch_hunt(&self.pool, hunt_id).await.expect("query");
        let hunt = hunt.expect("the hunt exists");
        (hunt.live, hunt.live_reason)
    }

    async fn count(&self, query: &'static str) -> i64 {
        sqlx::query_scalar(query)
            .fetch_one(&self.pool)
            .await
            .expect("query")
    }
}

fn sha256(content: &[u8]) -> String {
    hex::encode(Sha256::digest(content))
}

async fn exists(path: &Path) {
    within(async {
        while !path.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_run_scans_every_visible_file_once() {
    let Some(world) = World::create().await else {
        return;
    };
    let (alice, bob) = (world.user("alice").await, world.user("bob").await);
    world.store(b"aaNEEDLEbb", alice, "private").await;
    world.store(b"clean", alice, "instance").await;
    world.store(b"aaNEEDLEbb", bob, "instance").await;
    let hunt = world.hunt(alice, HuntLive::Off, NEEDLE).await;

    let service = world.start().await;
    let mut events = service.hunts.subscribe();
    let id = world
        .queue(&service, hunt, alice, &Viewer::User(alice))
        .await;
    let run = world.ended(id).await;
    assert_eq!(run.status, HuntRunStatus::Completed, "{:?}", run.error);
    assert_eq!((run.files_total, run.bytes_total), (Some(2), Some(15)));
    assert_eq!((run.files_scanned, run.bytes_scanned), (2, 15));
    assert_eq!(
        (run.matches, run.files_skipped, run.truncated),
        (1, 0, false)
    );

    let matches = world.matches(hunt.0, &Viewer::User(alice)).await;
    assert_eq!(matches.len(), 1);
    assert_eq!(
        (matches[0].sha256.as_str(), matches[0].run_id),
        (sha256(b"aaNEEDLEbb").as_str(), Some(id))
    );
    assert_eq!(
        matches[0].strings,
        serde_json::json!([
            {"id": "$a", "offset": 2, "length": 6, "preview_hex": "4e4545444c45"}
        ])
    );

    let last = within(async {
        loop {
            match events.recv().await.unwrap() {
                HuntEvent::HuntRun(e) if e.status == HuntRunStatus::Completed => return e,
                _ => {}
            }
        }
    })
    .await;
    assert_eq!((last.run_id, last.user_id, last.matches), (id, alice, 1));

    // Again: the counters repeat, the match is not stored twice.
    let again = world
        .queue(&service, hunt, alice, &Viewer::User(alice))
        .await;
    assert_eq!(world.ended(again).await.matches, 1);
    assert_eq!(world.matches(hunt.0, &Viewer::All).await.len(), 1);
    service.stop().await;
    world.db.drop().await;
}

#[tokio::test]
async fn files_hidden_from_the_starter_are_never_scanned() {
    let Some(world) = World::create().await else {
        return;
    };
    let (alice, bob) = (world.user("alice").await, world.user("bob").await);
    world.store(b"NEEDLE", alice, "private").await;
    let hunt = world.hunt(alice, HuntLive::Off, NEEDLE).await;
    let service = world.start().await;

    let id = world.queue(&service, hunt, bob, &Viewer::User(bob)).await;
    let run = world.ended(id).await;
    assert_eq!(run.status, HuntRunStatus::Completed);
    assert_eq!((run.files_total, run.files_scanned), (Some(0), 0));
    assert_eq!(world.count("select count(*) from hunt_matches").await, 0);

    let id = world.queue(&service, hunt, bob, &Viewer::All).await;
    assert_eq!(world.ended(id).await.matches, 1);
    assert_eq!(world.matches(hunt.0, &Viewer::User(alice)).await.len(), 1);
    assert!(world.matches(hunt.0, &Viewer::User(bob)).await.is_empty());
    service.stop().await;
    world.db.drop().await;
}

#[tokio::test]
async fn files_that_cannot_be_scanned_are_recorded_and_matches_are_limited() {
    let Some(mut world) = World::create().await else {
        return;
    };
    world.configure(|c| {
        c.max_file_bytes = 10;
        c.max_matches_per_run = 1;
    });
    let alice = world.user("alice").await;
    world.store(b"NEEDLE NEEDLE", alice, "instance").await;
    world
        .record(b"gone", alice, "instance", Some("samples/gone"))
        .await;
    let hunt = world.hunt(alice, HuntLive::Off, NEEDLE).await;
    let service = world.start().await;
    let id = world.queue(&service, hunt, alice, &Viewer::All).await;
    let run = world.ended(id).await;
    assert_eq!(run.status, HuntRunStatus::Completed);
    assert_eq!((run.files_scanned, run.files_skipped), (0, 2));
    let mut skips = world.skips(hunt.0, Some(id)).await;
    skips.sort_unstable_by_key(|s| format!("{s:?}"));
    assert_eq!(skips, [HuntSkipReason::Missing, HuntSkipReason::TooLarge]);

    world.store_needles(2, alice).await;
    let id = world.queue(&service, hunt, alice, &Viewer::All).await;
    let run = world.ended(id).await;
    assert_eq!(
        (run.status, run.matches, run.truncated, run.error),
        (HuntRunStatus::Completed, 1, true, None)
    );
    service.stop().await;
    world.db.drop().await;
}

#[tokio::test]
async fn an_interrupted_run_resumes_without_counting_a_file_twice() {
    let Some(mut world) = World::create().await else {
        return;
    };
    let (reached, open) = (
        world.dir.path().join("reached"),
        world.dir.path().join("open"),
    );
    world.core.worker = gated(&reached, &open);
    let alice = world.user("alice").await;
    world.store_needles(8, alice).await;
    let hunt = world.hunt(alice, HuntLive::Off, NEEDLE).await;

    let service = world.start().await;
    let id = world.queue(&service, hunt, alice, &Viewer::All).await;
    exists(&reached).await;
    service.stop().await;
    let run = world.run(id).await.unwrap();
    assert_eq!(run.status, HuntRunStatus::Running);
    assert_eq!((run.files_scanned, run.matches), (3, 3));

    std::fs::write(&open, "").unwrap();
    let service = world.start().await;
    let run = world.ended(id).await;
    assert_eq!(run.status, HuntRunStatus::Completed, "{:?}", run.error);
    assert_eq!((run.files_total, run.files_scanned), (Some(8), 8));
    assert_eq!((run.matches, run.files_skipped), (8, 0));
    assert_eq!(world.matches(hunt.0, &Viewer::All).await.len(), 8);
    service.stop().await;
    world.db.drop().await;
}

#[tokio::test]
async fn canceling_a_run_or_deleting_its_hunt_stops_the_scan() {
    let Some(mut world) = World::create().await else {
        return;
    };
    let (reached, open) = (
        world.dir.path().join("reached"),
        world.dir.path().join("open"),
    );
    world.core.worker = gated(&reached, &open);
    world.configure(|c| c.max_concurrent_runs = 1);
    let alice = world.user("alice").await;
    world.store_needles(8, alice).await;
    let hunt = world.hunt(alice, HuntLive::Off, NEEDLE).await;
    let service = world.start().await;

    let first = world.queue(&service, hunt, alice, &Viewer::All).await;
    exists(&reached).await;
    std::fs::remove_file(&reached).unwrap();
    let canceled = service.hunts.cancel_run(first).await.unwrap().unwrap();
    assert_eq!(canceled.status, HuntRunStatus::Canceled);
    assert!(service.hunts.cancel_run(first).await.unwrap().is_none());

    // The only executor is free again although the gate is still closed.
    let second = world.queue(&service, hunt, alice, &Viewer::All).await;
    exists(&reached).await;
    let run = world.run(first).await.unwrap();
    assert_eq!(
        (run.status, run.files_scanned),
        (HuntRunStatus::Canceled, canceled.files_scanned)
    );

    assert!(hunts::delete_hunt(&world.pool, hunt.0).await.unwrap());
    std::fs::write(&open, "").unwrap();
    let other = world.hunt(alice, HuntLive::Off, NEEDLE).await;
    let third = world.queue(&service, other, alice, &Viewer::All).await;
    assert_eq!(world.ended(third).await.matches, 8);
    assert!(world.run(second).await.is_none());
    assert_eq!(
        world.matches(hunt.0, &Viewer::All).await.len(),
        0,
        "nothing is written for a deleted hunt"
    );
    service.stop().await;
    world.db.drop().await;
}

#[tokio::test]
async fn livehunts_scan_new_files_their_owner_sees_and_alert_once() {
    let Some(world) = World::create().await else {
        return;
    };
    let (alice, bob) = (world.user("alice").await, world.user("bob").await);
    let hunt = world.hunt(alice, HuntLive::Off, NEEDLE).await;
    world.store(b"NEEDLE found by a run", bob, "instance").await;
    let service = world.start().await;
    let run = world.queue(&service, hunt, alice, &Viewer::All).await;
    assert_eq!(world.ended(run).await.matches, 1);

    let mut events = service.hunts.subscribe();
    let on = HuntUpdate {
        live: Some(HuntLive::On),
        ..HuntUpdate::default()
    };
    hunts::update_hunt(&world.pool, hunt.0, &on).await.unwrap();
    // One by one, so that the only alert is known to be the first file's.
    world.store(b"new NEEDLE", bob, "instance").await;
    world.settled().await;
    let HuntEvent::Alert(alert) = within(events.recv()).await.unwrap() else {
        panic!("only an alert is published");
    };
    assert_eq!((alert.hunt_id, alert.user_id), (hunt.0, alice));

    world.store(b"new NEEDLE", alice, "private").await;
    world
        .store(b"NEEDLE found by a run", alice, "private")
        .await;
    world.store(b"bob's own NEEDLE", bob, "private").await;
    world.store(b"nothing", bob, "instance").await;
    world.settled().await;
    assert!(events.try_recv().is_err(), "neither is new to the hunt");
    let matches = world.matches(hunt.0, &Viewer::All).await;
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0].run_id, None);
    assert_eq!(matches[0].sha256, sha256(b"new NEEDLE"));

    // A blob refused at first and attached later.
    let late = b"late NEEDLE";
    let artifact = world.record(late, alice, "private", None).await;
    let hash = sha256(late);
    let stored = world.core.blobs.put_sample(&hash, late.to_vec().into());
    let key = stored.await.unwrap();
    assert!(
        attach_artifact_blob(&world.pool, artifact, &key)
            .await
            .unwrap()
    );
    world.settled().await;
    assert_eq!(world.matches(hunt.0, &Viewer::All).await.len(), 3);
    assert_eq!(world.count("select count(*) from alerts").await, 2);
    service.stop().await;
    world.db.drop().await;
}

#[tokio::test]
async fn livehunts_are_muted_or_stopped_when_something_is_wrong() {
    let Some(mut world) = World::create().await else {
        return;
    };
    world.configure(|c| c.alert_limit_per_day = 1);
    let alice = world.user("alice").await;
    let (noisy, _) = world.hunt(alice, HuntLive::On, NEEDLE).await;
    let (invalid, version) = world
        .hunt(alice, HuntLive::On, "rule r { condition: nope }")
        .await;
    let service = world.start().await;
    world.store_needles(2, alice).await;
    world.settled().await;
    assert_eq!(world.matches(noisy, &Viewer::All).await.len(), 2);
    assert_eq!(world.count("select count(*) from alerts").await, 1);
    assert_eq!(
        world.live(noisy).await,
        (HuntLive::Muted, Some("alert_limit".to_owned()))
    );
    assert_eq!(
        world.live(invalid).await,
        (HuntLive::Off, Some("invalid_rules".to_owned()))
    );

    let run = world
        .queue(&service, (invalid, version), alice, &Viewer::All)
        .await;
    let run = world.ended(run).await;
    assert_eq!(run.status, HuntRunStatus::Failed);
    let error = run.error.unwrap();
    assert!(
        error.starts_with("the rules no longer compile: "),
        "{error}"
    );
    service.stop().await;
    world.db.drop().await;
}

#[tokio::test]
async fn a_crashing_worker_costs_files_then_the_hunt_but_not_the_service() {
    let Some(mut world) = World::create().await else {
        return;
    };
    let alice = world.user("alice").await;
    let hunt = world.hunt(alice, HuntLive::On, NEEDLE).await;
    world.core.worker = crashing(hunt.1);
    world.store_needles(6, alice).await;
    let service = world.start().await;
    world.settled().await;
    within(async {
        while world.live(hunt.0).await.0 != HuntLive::Off {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert_eq!(world.live(hunt.0).await.1.as_deref(), Some("scan_failures"));
    assert_eq!(
        world.skips(hunt.0, None).await,
        [HuntSkipReason::Failed; 5],
        "the sixth file was not scanned for a stopped hunt"
    );
    service.stop().await;

    // The worker of a run has a single rule set, 0.
    world.core.worker = crashing(0);
    world.store_needles(25, alice).await;
    let service = world.start().await;
    let id = world.queue(&service, hunt, alice, &Viewer::All).await;
    let run = world.ended(id).await;
    assert_eq!((run.status, run.files_skipped), (HuntRunStatus::Failed, 20));
    let error = run.error.unwrap();
    assert!(
        error.starts_with("stopped after 20 files in a row could not be scanned: ")
            && error.contains("exit status: 3"),
        "{error}"
    );
    assert_eq!(
        world.skips(hunt.0, Some(id)).await,
        [HuntSkipReason::Failed; 20]
    );
    service.stop().await;
    world.db.drop().await;
}

#[tokio::test]
async fn hostile_rules_are_contained() {
    let Some(mut world) = World::create().await else {
        return;
    };
    let include = format!("include \"/etc/passwd\"\n{NEEDLE}");
    let check = HuntHandle::new(world.core.clone())
        .check(&include)
        .await
        .unwrap();
    assert_ne!(check.errors, []);
    let reports: String = check.errors.iter().map(|e| e.report.as_str()).collect();
    assert!(!reports.contains("root:"), "{reports}");

    if cfg!(target_os = "linux") {
        world.configure(|c| c.worker_memory_bytes = 1);
        let failure = HuntHandle::new(world.core.clone())
            .check(NEEDLE)
            .await
            .unwrap_err();
        assert!(
            matches!(failure, HuntError::Worker(WorkerFailure::Memory)),
            "{failure:?}"
        );
    }
    world.db.drop().await;
}
