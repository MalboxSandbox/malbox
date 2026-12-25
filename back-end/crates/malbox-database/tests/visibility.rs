//! Task visibility in the read repositories, against a real Postgres.
//! Gated on `MALBOX_TEST_DATABASE_URL`.

mod common;

use common::TestDb;
use malbox_database::Viewer;
use malbox_database::repositories::artifacts::{self, NewArtifact};
use malbox_database::repositories::plugin_reports::{self, InsertPluginReport};
use malbox_database::repositories::samples;
use malbox_database::repositories::tasks::{
    self, NewTask, Task, TaskFilter, TaskFinalization, TaskState, TaskVisibility,
};
use malbox_database::repositories::users::{self, NewUser};
use sqlx::PgPool;
use time::OffsetDateTime;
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

async fn seed_sample(pool: &PgPool, sha: &str) -> i64 {
    i64::from(
        sqlx::query_scalar::<_, i32>(
            "insert into samples (file_size, file_type, md5, crc32, sha1, sha256, sha512, ssdeep) \
             values (3, 'data', $1, $1, $1, $1, $1, '') returning id",
        )
        .bind(sha)
        .fetch_one(pool)
        .await
        .expect("insert sample"),
    )
}

fn new_task<'a>(
    empty: &'a serde_json::Value,
    sample_id: i64,
    owner: Option<(&'a str, Uuid)>,
    visibility: TaskVisibility,
) -> NewTask<'a> {
    NewTask {
        target: "sample.bin",
        plugins: &[],
        excluded_plugins: &[],
        timeout: 300,
        priority: 1,
        machine_id: None,
        platform: None,
        snapshot_id: None,
        params: empty,
        max_depth: 6,
        max_artifacts: 10,
        max_detonations: 1,
        max_total_bytes: 1 << 20,
        deadline: OffsetDateTime::now_utc(),
        sample_id: Some(sample_id),
        parent_task_id: None,
        owner: owner.map(|(name, _)| name),
        owner_id: owner.map(|(_, id)| id),
        visibility,
        tags: None,
        shared_data: empty,
    }
}

/// A completed task with a root artifact for `sample_id` and one report by `plugin`.
async fn seed_task(
    pool: &PgPool,
    sample: (i64, &str),
    owner: (&str, Uuid),
    visibility: TaskVisibility,
    plugin: &str,
) -> Task {
    let (sample_id, sha) = sample;
    let empty = serde_json::json!({});
    let mut tx = pool.begin().await.expect("begin");
    let task = tasks::insert_task(
        &mut tx,
        &new_task(&empty, sample_id, Some(owner), visibility),
    )
    .await
    .expect("insert task");
    let (root, _) = artifacts::insert_or_get_artifact(
        &mut tx,
        &NewArtifact {
            task_id: task.id,
            sha256: sha,
            size_bytes: 3,
            storage_path: Some("samples/x"),
            analyze: true,
            sample_id: Some(sample_id),
            depth: 0,
            artifact_type: "data",
            mime: "application/octet-stream",
            state: "pending",
            drop_reason: None,
            priority: 1,
            analyze_requested: false,
            artifact_rule: None,
            dynamic_recursion_bypass: false,
            identification: None,
        },
    )
    .await
    .expect("root artifact");
    tx.commit().await.expect("commit");

    let empty_list = serde_json::json!([]);
    plugin_reports::upsert_plugin_report(
        pool,
        &InsertPluginReport {
            task_id: task.id,
            artifact_id: root.id,
            job_id: None,
            report_path: "reports/x.json",
            plugin_name: plugin,
            display_name: None,
            plugin_version: "1.0.0",
            classification: None,
            score: None,
            confidence: None,
            labels: &[],
            indicators: &empty_list,
            ttps: &empty_list,
            summary: None,
            section_count: 0,
            artifact_count: 0,
        },
    )
    .await
    .expect("plugin report");
    tasks::finalize_task(
        pool,
        task.id,
        &TaskFinalization {
            status: TaskState::Completed,
            error_count: 0,
            artifact_count: 1,
            partial: false,
            verdict_classification: None,
            verdict_score: None,
            verdict_artifact_id: None,
        },
    )
    .await
    .expect("finalize");
    task
}

fn any_filter() -> TaskFilter {
    TaskFilter {
        statuses: None,
        platform: None,
        owner: None,
        tag: None,
        after: None,
        before: None,
        cursor_created_on: None,
        cursor_id: None,
        limit: 50,
    }
}

async fn listed_ids(pool: &PgPool, viewer: &Viewer) -> Vec<i32> {
    let page = tasks::fetch_tasks_page(pool, viewer, &any_filter())
        .await
        .expect("page");
    let mut ids: Vec<i32> = page.items.iter().map(|t| t.id).collect();
    ids.sort_unstable();
    let counts = tasks::count_tasks(pool, viewer, &any_filter())
        .await
        .expect("count");
    assert_eq!(
        usize::try_from(counts.total).expect("count fits"),
        ids.len(),
        "count_tasks agrees with fetch_tasks_page for {viewer:?}"
    );
    ids
}

async fn latest_plugins(pool: &PgPool, viewer: &Viewer, sample_id: i64) -> Vec<String> {
    plugin_reports::fetch_latest_plugin_reports_for_sample(pool, viewer, sample_id)
        .await
        .expect("latest reports")
        .into_iter()
        .map(|r| r.plugin_name)
        .collect()
}

#[tokio::test]
async fn private_tasks_are_visible_to_owner_and_all_only() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let a = seed_user(&pool, "alice").await;
    let b = seed_user(&pool, "bob").await;
    let (viewer_a, viewer_b) = (Viewer::User(a), Viewer::User(b));
    let private_sample = seed_sample(&pool, "aa").await;
    let instance_sample = seed_sample(&pool, "bb").await;

    let p = seed_task(
        &pool,
        (private_sample, "aa"),
        ("alice", a),
        TaskVisibility::Private,
        "plugin-a",
    )
    .await;
    let i = seed_task(
        &pool,
        (instance_sample, "bb"),
        ("alice", a),
        TaskVisibility::Instance,
        "plugin-a",
    )
    .await;
    assert_eq!(p.owner_id, Some(a), "owner id round-trips");
    assert_eq!(p.visibility, TaskVisibility::Private);

    let mut both = vec![p.id, i.id];
    both.sort_unstable();
    assert_eq!(listed_ids(&pool, &viewer_a).await, both, "owner sees both");
    assert_eq!(listed_ids(&pool, &Viewer::All).await, both, "All sees both");
    assert_eq!(
        listed_ids(&pool, &viewer_b).await,
        vec![i.id],
        "another user sees only the instance task"
    );

    assert!(
        tasks::fetch_visible_task(&pool, &viewer_b, p.id)
            .await
            .unwrap()
            .is_none(),
        "private task is hidden from another user"
    );
    assert!(
        !tasks::is_task_visible(&pool, &viewer_b, p.id)
            .await
            .unwrap()
    );
    assert!(
        tasks::is_task_visible(&pool, &viewer_b, i.id)
            .await
            .unwrap()
    );
    assert!(
        tasks::fetch_visible_task(&pool, &viewer_a, p.id)
            .await
            .unwrap()
            .is_some(),
        "owner fetches the private task"
    );
    assert!(
        tasks::fetch_visible_task(&pool, &Viewer::All, p.id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        !tasks::is_task_visible(&pool, &Viewer::All, i32::MAX)
            .await
            .unwrap(),
        "a missing task is not visible"
    );

    assert!(
        tasks::fetch_tasks_for_sample(&pool, &viewer_b, private_sample)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        tasks::fetch_tasks_for_sample(&pool, &viewer_a, private_sample)
            .await
            .unwrap()
            .into_iter()
            .map(|t| t.id)
            .collect::<Vec<_>>(),
        vec![p.id],
        "the owner sees her task"
    );
    assert_eq!(
        tasks::fetch_tasks_by_sample_id(&pool, &viewer_a, private_sample)
            .await
            .unwrap(),
        vec![p.id]
    );

    db.drop().await;
}

#[tokio::test]
async fn sample_is_visible_through_a_visible_task_only() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let a = seed_user(&pool, "alice").await;
    let b = seed_user(&pool, "bob").await;
    let (viewer_a, viewer_b) = (Viewer::User(a), Viewer::User(b));
    let sample = seed_sample(&pool, "aa").await;

    let p = seed_task(
        &pool,
        (sample, "aa"),
        ("alice", a),
        TaskVisibility::Private,
        "plugin-a",
    )
    .await;

    assert!(
        samples::is_sample_visible(&pool, &viewer_a, sample)
            .await
            .unwrap()
    );
    assert!(
        samples::is_sample_visible(&pool, &Viewer::All, sample)
            .await
            .unwrap()
    );
    assert!(
        !samples::is_sample_visible(&pool, &viewer_b, sample)
            .await
            .unwrap(),
        "knowing the sample exists does not grant access"
    );
    assert!(
        !samples::is_sample_visible(&pool, &Viewer::All, i64::from(i32::MAX))
            .await
            .unwrap(),
        "a missing sample is not visible"
    );
    assert_eq!(
        latest_plugins(&pool, &viewer_b, sample).await,
        Vec::<String>::new()
    );
    assert!(
        plugin_reports::fetch_latest_plugin_report_for_sample(&pool, &viewer_b, sample, "plugin-a")
            .await
            .unwrap()
            .is_none()
    );

    // Bob analyses the same file himself.
    let q = seed_task(
        &pool,
        (sample, "aa"),
        ("bob", b),
        TaskVisibility::Private,
        "plugin-b",
    )
    .await;
    assert!(
        samples::is_sample_visible(&pool, &viewer_b, sample)
            .await
            .unwrap(),
        "an own task containing the sample grants access"
    );
    assert_eq!(latest_plugins(&pool, &viewer_b, sample).await, ["plugin-b"]);
    assert_eq!(latest_plugins(&pool, &viewer_a, sample).await, ["plugin-a"]);
    assert_eq!(
        latest_plugins(&pool, &Viewer::All, sample).await,
        ["plugin-a", "plugin-b"]
    );
    let (_, task_id) =
        plugin_reports::fetch_latest_plugin_report_for_sample(&pool, &viewer_b, sample, "plugin-b")
            .await
            .unwrap()
            .expect("bob's own report");
    assert_eq!(task_id, q.id);
    assert_eq!(
        tasks::fetch_tasks_by_sample_id(&pool, &viewer_b, sample)
            .await
            .unwrap(),
        vec![q.id]
    );

    // Sharing Alice's task reveals it, and its reports, to Bob.
    tasks::set_task_visibility(&pool, p.id, TaskVisibility::Instance)
        .await
        .unwrap();
    assert_eq!(
        latest_plugins(&pool, &viewer_b, sample).await,
        ["plugin-a", "plugin-b"]
    );
    assert!(
        tasks::fetch_visible_task(&pool, &viewer_b, p.id)
            .await
            .unwrap()
            .is_some_and(|t| t.visibility == TaskVisibility::Instance)
    );

    db.drop().await;
}

#[tokio::test]
async fn hidden_newer_run_does_not_shadow_a_visible_report() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let a = seed_user(&pool, "alice").await;
    let b = seed_user(&pool, "bob").await;
    let (viewer_a, viewer_b) = (Viewer::User(a), Viewer::User(b));
    let sample = seed_sample(&pool, "aa").await;

    let q = seed_task(
        &pool,
        (sample, "aa"),
        ("bob", b),
        TaskVisibility::Private,
        "plugin-b",
    )
    .await;
    // A newer private run of the same plugin by Alice must not shadow Bob's report.
    let newer = seed_task(
        &pool,
        (sample, "aa"),
        ("alice", a),
        TaskVisibility::Private,
        "plugin-b",
    )
    .await;
    let bob_latest: Vec<_> =
        plugin_reports::fetch_latest_plugin_reports_for_sample(&pool, &viewer_b, sample)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.plugin_name, r.task_id))
            .collect();
    assert_eq!(bob_latest, [("plugin-b".to_string(), q.id)]);
    let (_, task_id) =
        plugin_reports::fetch_latest_plugin_report_for_sample(&pool, &viewer_b, sample, "plugin-b")
            .await
            .unwrap()
            .expect("bob's own report");
    assert_eq!(task_id, q.id, "alice's newer private run stays hidden");
    let (_, task_id) =
        plugin_reports::fetch_latest_plugin_report_for_sample(&pool, &viewer_a, sample, "plugin-b")
            .await
            .unwrap()
            .expect("alice's own report");
    assert_eq!(task_id, newer.id);

    db.drop().await;
}

#[tokio::test]
async fn appearances_follow_task_visibility() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let a = seed_user(&pool, "alice").await;
    let b = seed_user(&pool, "bob").await;
    let root_sample = seed_sample(&pool, "aa").await;
    let child_sample = seed_sample(&pool, "cc").await;
    let p = seed_task(
        &pool,
        (root_sample, "aa"),
        ("alice", a),
        TaskVisibility::Private,
        "plugin-a",
    )
    .await;
    let mut conn = pool.acquire().await.unwrap();
    artifacts::insert_or_get_artifact(
        &mut conn,
        &NewArtifact {
            task_id: p.id,
            sha256: "cc",
            size_bytes: 3,
            storage_path: Some("samples/cc"),
            analyze: true,
            sample_id: Some(child_sample),
            depth: 1,
            artifact_type: "data",
            mime: "application/octet-stream",
            state: "pending",
            drop_reason: None,
            priority: 1,
            analyze_requested: false,
            artifact_rule: None,
            dynamic_recursion_bypass: false,
            identification: None,
        },
    )
    .await
    .unwrap();
    drop(conn);

    let seen_by_owner = artifacts::fetch_sample_appearances(&pool, &Viewer::User(a), child_sample)
        .await
        .unwrap();
    assert_eq!(seen_by_owner.len(), 1);
    assert_eq!(seen_by_owner[0].0, p.id);
    assert_eq!(
        artifacts::fetch_sample_appearances(&pool, &Viewer::User(b), child_sample)
            .await
            .unwrap(),
        Vec::new()
    );
    assert!(
        samples::is_sample_visible(&pool, &Viewer::User(a), child_sample)
            .await
            .unwrap(),
        "a non-root artifact makes its sample visible too"
    );

    db.drop().await;
}

#[tokio::test]
async fn private_task_requires_an_owner() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let sample = seed_sample(&pool, "aa").await;
    let empty = serde_json::json!({});

    let mut conn = pool.acquire().await.unwrap();
    assert!(
        tasks::insert_task(
            &mut conn,
            &new_task(&empty, sample, None, TaskVisibility::Private)
        )
        .await
        .is_err(),
        "an unowned private task would be visible to nobody"
    );
    let unowned = tasks::insert_task(
        &mut conn,
        &new_task(&empty, sample, None, TaskVisibility::Instance),
    )
    .await
    .expect("unowned instance task");
    drop(conn);
    assert!(
        tasks::set_task_visibility(&pool, unowned.id, TaskVisibility::Private)
            .await
            .is_err(),
        "an unowned task cannot be made private"
    );

    db.drop().await;
}
