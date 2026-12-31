//! Task/artifact/job/report/cache repositories against a real Postgres.
//! Gated on `MALBOX_TEST_DATABASE_URL`.

mod common;

use common::TestDb;
use malbox_database::Viewer;
use malbox_database::outcome::{DropReason, ErrorCode};
use malbox_database::repositories::artifacts::{NewArtifact, TaskArtifact};
use malbox_database::repositories::indicators::{self, AnswerOutcome, LookupMode, StoredAnswer};
use malbox_database::repositories::jobs::{Job, JobEnd};
use malbox_database::repositories::plugin_reports::{self, DbClassification, InsertPluginReport};
use malbox_database::repositories::tasks::{
    self, NewTask, Task, TaskFinalization, TaskState, TaskVisibility,
};
use malbox_database::repositories::{artifacts, jobs, result_cache};
use sqlx::{PgConnection, PgPool};
use std::sync::LazyLock;
use time::OffsetDateTime;

/// Identification trace stored on the root artifact.
static ROOT_TRACE: LazyLock<serde_json::Value> =
    LazyLock::new(|| serde_json::json!({"decided_by": "mapping", "detail": "stock row 1"}));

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

/// Insert a pending task with its root artifact in one transaction.
async fn insert_task_with_root(
    pool: &PgPool,
    sample_id: i64,
    empty: &serde_json::Value,
) -> (Task, TaskArtifact, NewArtifact<'static>) {
    let mut tx = pool.begin().await.expect("begin");
    let task = tasks::insert_task(
        &mut tx,
        &NewTask {
            target: "a.zip",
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
            owner: None,
            owner_id: None,
            visibility: TaskVisibility::Instance,
            tags: None,
            shared_data: empty,
        },
    )
    .await
    .expect("insert task");
    let root_new = NewArtifact {
        task_id: task.id,
        sha256: "aa",
        size_bytes: 3,
        storage_path: Some("samples/aa"),
        analyze: true,
        sample_id: Some(sample_id),
        depth: 0,
        artifact_type: "archive/zip",
        mime: "application/zip",
        state: "pending",
        drop_reason: None,
        priority: 1,
        analyze_requested: false,
        dynamic_recursion_bypass: false,
        artifact_rule: None,
        identification: Some(&ROOT_TRACE),
    };
    let (root, created) = artifacts::insert_or_get_artifact(&mut tx, &root_new)
        .await
        .expect("root");
    assert!(created, "first insert creates the root");
    assert_eq!(
        root.identification.as_ref(),
        Some(&*ROOT_TRACE),
        "identification trace round-trips"
    );
    tx.commit().await.expect("commit");
    (task, root, root_new)
}

/// Re-inserting the root is a no-op; a child refused by a limit ends up dropped.
async fn insert_dropped_child(
    conn: &mut PgConnection,
    root: &TaskArtifact,
    root_new: &NewArtifact<'static>,
) -> TaskArtifact {
    let (again, created) = artifacts::insert_or_get_artifact(conn, root_new)
        .await
        .expect("re-insert root");
    assert!(!created, "re-inserting the root returns the existing row");
    assert_eq!(again.id, root.id, "re-insert yields the same root");

    let (child, _) = artifacts::insert_or_get_artifact(
        conn,
        &NewArtifact {
            sha256: "bb",
            storage_path: Some("samples/bb"),
            analyze: false,
            sample_id: None,
            depth: 1,
            state: "stored",
            analyze_requested: true,
            ..root_new.clone()
        },
    )
    .await
    .expect("insert child");
    artifacts::set_analyze_requested(&mut *conn, child.id, true, None)
        .await
        .expect("set analyze requested");
    artifacts::set_artifact_admission_dropped(&mut *conn, child.id, DropReason::MaxDepth)
        .await
        .expect("drop child");
    child
}

/// A blocked host job is released, claimed once, and not claimable again.
async fn insert_and_claim_host_job(
    pool: &PgPool,
    conn: &mut PgConnection,
    task_id: i32,
    root_id: i64,
) -> Job {
    let job = jobs::insert_job(
        &mut *conn,
        &jobs::NewJob {
            task_id,
            artifact_id: root_id,
            kind: "host",
            analyzer: "extractor",
            stage: "extract",
            priority: 1,
            state: "blocked",
            max_attempts: 3,
            ignore_cache: false,
            cache_key: Some("k"),
            snapshot_id: None,
            guest_plugins: None,
            detonation: None,
        },
    )
    .await
    .expect("insert job");
    let released = jobs::release_jobs(&mut *conn, &[job.id])
        .await
        .expect("release");
    assert_eq!(released, 1, "the blocked job is released");
    let claimed = jobs::claim_host_job(pool, &[], 8)
        .await
        .expect("claim query")
        .expect("claim");
    assert_eq!(
        (claimed.id, claimed.attempts, claimed.state.as_str()),
        (job.id, 1, "running"),
        "claiming starts the first attempt"
    );
    let second = jobs::claim_host_job(pool, &[], 8)
        .await
        .expect("second claim query");
    assert!(second.is_none(), "a running job cannot be claimed twice");
    job
}

/// An edge emitted by the job is returned with its (dropped) child.
async fn check_job_edge(
    pool: &PgPool,
    conn: &mut PgConnection,
    task_id: i32,
    root_id: i64,
    child_id: i64,
    job_id: i64,
) {
    artifacts::insert_edge(
        &mut *conn,
        task_id,
        root_id,
        child_id,
        "extracted",
        Some(job_id),
        Some("extractor"),
        Some("b.exe"),
        false,
    )
    .await
    .expect("insert edge");
    let from_job = artifacts::fetch_edges_from_job(pool, job_id)
        .await
        .expect("edges from job");
    assert_eq!(from_job.len(), 1, "one edge from the job");
    assert_eq!(from_job[0].0.relation, "extracted", "edge relation");
    assert_eq!(from_job[0].1.state, "dropped", "child state");
    assert!(
        from_job[0].1.dynamic_recursion_bypass,
        "bypass set by set_analyze_requested"
    );
}

/// Retry, reclaim, restart recovery, then completion stamps `completed_on`.
async fn retry_and_complete_job(pool: &PgPool, conn: &mut PgConnection, job_id: i64) {
    jobs::schedule_retry(
        &mut *conn,
        job_id,
        ErrorCode::Internal,
        "x",
        OffsetDateTime::now_utc(),
    )
    .await
    .expect("schedule retry");
    jobs::claim_job_by_id(&mut *conn, job_id)
        .await
        .expect("reclaim query")
        .expect("reclaim");
    let recovered = jobs::recover_running_jobs(pool).await.expect("recover");
    assert_eq!(recovered, 1, "the reclaimed job is recovered");
    jobs::end_job(&mut *conn, job_id, JobEnd::Completed, None)
        .await
        .expect("complete");
    let done = jobs::fetch_job(pool, job_id)
        .await
        .expect("fetch job")
        .expect("job exists");
    assert!(
        done.is_terminal() && done.completed_on.is_some(),
        "completion is terminal and stamped"
    );
}

/// A second upsert for the same (artifact, plugin) replaces the first.
async fn check_plugin_report_upsert(pool: &PgPool, task_id: i32, root_id: i64, job_id: i64) {
    let labels: Vec<String> = vec![];
    let report = plugin_reports::upsert_plugin_report(
        pool,
        &InsertPluginReport {
            task_id,
            artifact_id: root_id,
            job_id: Some(job_id),
            report_path: "results/1/1/extractor/report.json",
            plugin_name: "extractor",
            display_name: None,
            plugin_version: "1",
            classification: Some(DbClassification::Suspicious),
            score: Some(50),
            confidence: None,
            labels: &labels,
            indicators: &serde_json::json!([]),
            ttps: &serde_json::json!([]),
            summary: None,
            section_count: 0,
            artifact_count: 1,
        },
    )
    .await
    .expect("first upsert");
    // A second upsert replaces rather than failing.
    let again = plugin_reports::upsert_plugin_report(
        pool,
        &InsertPluginReport {
            task_id,
            artifact_id: root_id,
            job_id: Some(job_id),
            report_path: "results/1/1/extractor/report.json",
            plugin_name: "extractor",
            display_name: None,
            plugin_version: "2",
            classification: None,
            score: None,
            confidence: None,
            labels: &labels,
            indicators: &serde_json::json!([]),
            ttps: &serde_json::json!([]),
            summary: None,
            section_count: 0,
            artifact_count: 1,
        },
    )
    .await
    .expect("second upsert");
    assert_eq!(report.id, again.id, "upsert keeps the row");
    assert_eq!(again.plugin_version, "2", "upsert replaces the columns");
    check_replaced_reports(pool, &again).await;
}

/// Who replaces a report learns its path and waits for whoever copies it;
/// `report` is the only one of its job.
async fn check_replaced_reports(pool: &PgPool, report: &plugin_reports::PluginReport) {
    let (path, name) = (report.report_path.as_str(), report.plugin_name.as_str());
    let (artifact_id, job_id) = (report.artifact_id, report.job_id.expect("a job"));
    let mut replacing = pool.begin().await.expect("begin");
    let locked = plugin_reports::lock_report_path(&mut replacing, artifact_id, name)
        .await
        .expect("lock report");
    assert_eq!(locked.as_deref(), Some(path), "path of the stored report");
    let none = plugin_reports::lock_report_path(&mut replacing, artifact_id, "other")
        .await
        .expect("lock absent report");
    assert_eq!(none, None, "the plugin reported nothing");

    let mut copying = pool.begin().await.expect("begin copy");
    let other: i64 = sqlx::query_scalar(
        "insert into task_artifacts \
         (task_id, sha256, size_bytes, \"analyze\", depth, priority, artifact_type, mime, state) \
         values ($1, repeat('9', 64), 1, false, 1, 0, 'text/plain', 'text/plain', 'stored') \
         returning id",
    )
    .bind(report.task_id)
    .fetch_one(&mut *copying)
    .await
    .expect("insert artifact");
    plugin_reports::copy_plugin_report(&mut copying, job_id, other, job_id, report.task_id)
        .await
        .expect("copy")
        .expect("a report to copy");
    sqlx::query("set local lock_timeout = '50ms'")
        .execute(&mut *replacing)
        .await
        .expect("set lock timeout");
    sqlx::query("update plugin_reports set report_path = 'new' where id = $1")
        .bind(report.id)
        .execute(&mut *replacing)
        .await
        .expect_err("the copied report is locked");
    replacing.rollback().await.expect("rollback replacement");
    copying.rollback().await.expect("rollback copy");

    let mut tx = pool.begin().await.expect("begin delete");
    let kept = plugin_reports::delete_outdated_reports(&mut *tx, job_id, &[name.to_owned()])
        .await
        .expect("delete none");
    assert_eq!(kept, Vec::<String>::new(), "current reports stay");
    let deleted = plugin_reports::delete_outdated_reports(&mut *tx, job_id, &[])
        .await
        .expect("delete all");
    assert_eq!(deleted, [path], "the outdated report goes");
    tx.rollback().await.expect("rollback delete");
    for (path, used) in [(path, true), ("results/none.json", false)] {
        assert_eq!(
            plugin_reports::is_report_path_used(pool, path)
                .await
                .expect("look up path"),
            used,
            "{path}"
        );
    }
}

/// Result cache round trip, shared-data locking, and stored-byte accounting.
async fn check_cache_and_shared_data(
    pool: &PgPool,
    task_id: i32,
    root_id: i64,
    job_id: i64,
    empty: &serde_json::Value,
) {
    result_cache::store(pool, "k", job_id, false, 60)
        .await
        .expect("cache store");
    assert_eq!(
        result_cache::lookup(pool, "k").await.expect("cache lookup"),
        Some((job_id, false)),
        "stored entry is live"
    );
    let purged = result_cache::purge_expired(pool)
        .await
        .expect("cache purge");
    assert_eq!(purged, 0, "nothing has expired yet");

    let mut shared_tx = pool.begin().await.expect("begin shared");
    let shared = artifacts::fetch_task_shared_data_for_update(&mut *shared_tx, task_id)
        .await
        .expect("lock shared data");
    assert_eq!(&shared, empty, "shared data starts empty");
    artifacts::set_task_shared_data(&mut *shared_tx, task_id, &serde_json::json!({"a": 1}))
        .await
        .expect("set shared data");
    shared_tx.commit().await.expect("commit shared");

    let mut bytes_tx = pool.begin().await.expect("begin bytes");
    let stored_bytes = artifacts::lock_task_artifact_bytes(&mut bytes_tx, task_id)
        .await
        .expect("lock bytes");
    assert_eq!(stored_bytes, 6, "root and child blobs are both stored");
    bytes_tx.commit().await.expect("commit bytes");
    let roots = artifacts::fetch_root_artifact_ids(pool, &[task_id])
        .await
        .expect("root ids");
    assert_eq!(roots.get(&task_id), Some(&root_id), "root id per task");
}

/// Finalizing records the verdict and the sample-level report projections.
async fn finalize_and_check(pool: &PgPool, task_id: i32, root_id: i64, sample_id: i64) {
    tasks::set_task_running(pool, task_id)
        .await
        .expect("set running");
    tasks::finalize_task(
        pool,
        task_id,
        &TaskFinalization {
            status: TaskState::Completed,
            error_count: 0,
            artifact_count: 1,
            partial: true,
            verdict_classification: Some(DbClassification::Suspicious),
            verdict_score: Some(50),
            verdict_artifact_id: Some(root_id),
        },
    )
    .await
    .expect("finalize");
    let t = tasks::fetch_task(pool, task_id)
        .await
        .expect("fetch task")
        .expect("task exists");
    assert_eq!(t.status, TaskState::Completed, "final status");
    assert!(
        t.partial && t.started_on.is_some() && t.completed_on.is_some(),
        "finalization fields"
    );
    assert_eq!(
        t.shared_data,
        serde_json::json!({"a": 1}),
        "shared data persisted"
    );

    let latest =
        plugin_reports::fetch_latest_plugin_reports_for_sample(pool, &Viewer::All, sample_id)
            .await
            .expect("latest reports");
    assert_eq!(latest.len(), 1, "one latest report per plugin");
    let reported = plugin_reports::count_reported_tasks_for_sample(pool, sample_id)
        .await
        .expect("reported task count");
    assert_eq!(reported, 1, "one terminal task reported");
}

/// Several edges into one artifact: the first analysis request records its
/// rule, and only a row kept without its blob gets one attached.
#[tokio::test]
async fn artifact_rule_and_blob_follow_the_first_edge() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let sample_id = seed_sample(&pool, "aa").await;
    let empty = serde_json::json!({});
    let (_, _, root_new) = insert_task_with_root(&pool, sample_id, &empty).await;
    let mut conn = pool.acquire().await.unwrap();
    let child = |sha256, storage_path, state, drop_reason, artifact_rule| NewArtifact {
        sha256,
        storage_path,
        analyze: false,
        sample_id: None,
        depth: 1,
        state,
        drop_reason,
        artifact_rule,
        ..root_new.clone()
    };
    let fetch = |id| {
        let pool = pool.clone();
        async move { artifacts::fetch_artifact(&pool, id).await.unwrap().unwrap() }
    };

    // Stored by rule 1, then analysis requested by rule 2, then by rule 5.
    let (kept, _) = artifacts::insert_or_get_artifact(
        &mut conn,
        &child("bb", Some("samples/bb"), "stored", None, Some(1)),
    )
    .await
    .unwrap();
    artifacts::set_analyze_requested(&mut *conn, kept.id, false, Some(2))
        .await
        .unwrap();
    artifacts::set_analyze_requested(&mut *conn, kept.id, false, Some(5))
        .await
        .unwrap();
    let kept = fetch(kept.id).await;
    assert!(kept.analyze_requested);
    assert_eq!(kept.artifact_rule, Some(2), "the first request decides");

    // A stored blob is never replaced.
    assert!(
        !artifacts::attach_artifact_blob(&mut *conn, kept.id, "samples/other")
            .await
            .unwrap()
    );
    assert_eq!(
        fetch(kept.id).await.storage_path.as_deref(),
        Some("samples/bb")
    );

    // A discarded row gets the blob of a later edge, once.
    let (discarded, _) = artifacts::insert_or_get_artifact(
        &mut conn,
        &child("cc", None, "dropped", Some(DropReason::Discarded), Some(0)),
    )
    .await
    .unwrap();
    assert!(
        artifacts::attach_artifact_blob(&mut *conn, discarded.id, "samples/cc")
            .await
            .unwrap()
    );
    let attached = fetch(discarded.id).await;
    assert_eq!(attached.state, "stored");
    assert_eq!(attached.drop_reason, None);
    assert_eq!(attached.storage_path.as_deref(), Some("samples/cc"));
    assert!(
        !artifacts::attach_artifact_blob(&mut *conn, discarded.id, "samples/cc")
            .await
            .unwrap()
    );

    drop(conn);
    db.drop().await;
}

#[tokio::test]
async fn task_artifact_job_lifecycle() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let sample_id = seed_sample(&pool, "aa").await;

    let empty = serde_json::json!({});
    let (task, root, root_new) = insert_task_with_root(&pool, sample_id, &empty).await;
    assert_eq!(task.status, TaskState::Pending);
    assert_eq!(
        tasks::fetch_active_task_ids(&pool).await.unwrap(),
        vec![task.id]
    );

    let mut conn = pool.acquire().await.unwrap();
    let child = insert_dropped_child(&mut conn, &root, &root_new).await;
    let job = insert_and_claim_host_job(&pool, &mut conn, task.id, root.id).await;
    check_job_edge(&pool, &mut conn, task.id, root.id, child.id, job.id).await;
    retry_and_complete_job(&pool, &mut conn, job.id).await;

    check_plugin_report_upsert(&pool, task.id, root.id, job.id).await;
    check_cache_and_shared_data(&pool, task.id, root.id, job.id, &empty).await;
    finalize_and_check(&pool, task.id, root.id, sample_id).await;

    drop(conn);
    db.drop().await;
}

// ----- indicators -----------------------------------------------------------------

mod indicator_fixtures {
    use sqlx::PgPool;
    use uuid::Uuid;

    /// A user named `name`.
    pub(super) async fn user(pool: &PgPool, name: &str) -> Uuid {
        sqlx::query_scalar("insert into users (username) values ($1) returning id")
            .bind(name)
            .fetch_one(pool)
            .await
            .expect("insert user")
    }

    /// A task (private to `owner`, or unowned and instance-visible) with a
    /// root artifact and one report. Returns `(task id, report id)`.
    pub(super) async fn report(pool: &PgPool, sha: &str, owner: Option<Uuid>) -> (i32, i32) {
        let sample: i32 = sqlx::query_scalar(
            "insert into samples (file_size, file_type, md5, crc32, sha1, sha256, sha512, ssdeep) \
             values (3, 'data', $1, $1, $1, $1, $1, '') returning id",
        )
        .bind(sha)
        .fetch_one(pool)
        .await
        .expect("insert sample");
        let task: i32 = sqlx::query_scalar(
            "insert into tasks (target, max_depth, max_artifacts, max_detonations, \
                                max_total_bytes, created_on, deadline, sample_id, owner_id, visibility) \
             values ('t', 1, 1, 1, 1, now(), now(), $1, $2, \
                     (case when $2 is null then 'instance' else 'private' end)::task_visibility) \
             returning id",
        )
        .bind(sample)
        .bind(owner)
        .fetch_one(pool)
        .await
        .expect("insert task");
        let artifact: i64 = sqlx::query_scalar(
            "insert into task_artifacts (task_id, sha256, size_bytes, storage_path, \"analyze\", \
                                         sample_id, depth, artifact_type, mime, state, priority) \
             values ($1, $2, 3, 'samples/x', true, $3, 0, 'data', 'application/octet-stream', \
                     'done', 1) returning id",
        )
        .bind(task)
        .bind(sha)
        .bind(i64::from(sample))
        .fetch_one(pool)
        .await
        .expect("insert artifact");
        let report: i32 = sqlx::query_scalar(
            "insert into plugin_reports (task_id, artifact_id, report_path, plugin_name, plugin_version) \
             values ($1, $2, 'r.json', 'ioc', '1.0') returning id",
        )
        .bind(task)
        .bind(artifact)
        .fetch_one(pool)
        .await
        .expect("insert report");
        (task, report)
    }
}

/// The id of `value` (a `network.domain`), created when missing.
async fn domain(pool: &PgPool, value: &str) -> i64 {
    let mut conn = pool.acquire().await.expect("acquire");
    indicators::ensure_indicators(&mut conn, &[("network.domain", value)])
        .await
        .expect("ensure indicator")[0]
}

type Verdicts = Vec<(i64, Option<DbClassification>, Option<i16>)>;

/// Store `answer` the way the scheduler does: in a transaction, with its
/// indicator locked, then recompute its verdict.
async fn store(pool: &PgPool, answer: &StoredAnswer<'_>) -> Verdicts {
    let mut tx = pool.begin().await.expect("begin");
    let mut locked = indicators::lock_indicators(&mut tx, &[answer.indicator_id])
        .await
        .expect("lock");
    locked.store_answer(answer).await.expect("store answer");
    let verdicts = locked.recompute_verdicts().await.expect("recompute");
    tx.commit().await.expect("commit");
    verdicts
}

async fn answer(pool: &PgPool, indicator_id: i64, outcome: AnswerOutcome<'_>) -> Verdicts {
    store(
        pool,
        &StoredAnswer {
            indicator_id,
            connector: "intel",
            connector_version: "1.0.0",
            outcome,
            ttl_secs: 3600,
            ttl_missing_secs: 600,
        },
    )
    .await
}

fn found(n: i64) -> serde_json::Value {
    serde_json::json!({"classification": "malicious", "summary": format!("v{n}")})
}

async fn history_len(pool: &PgPool, indicator_id: i64) -> i64 {
    sqlx::query_scalar("select count(*) from indicator_enrichment_history where indicator_id = $1")
        .bind(indicator_id)
        .fetch_one(pool)
        .await
        .expect("count history")
}

#[tokio::test]
async fn indicator_history_records_changes_only_and_is_pruned() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let id = domain(&pool, "a.example").await;
    assert_eq!(
        domain(&pool, "a.example").await,
        id,
        "ensure reuses the row"
    );

    let same = found(0);
    for _ in 0..3 {
        answer(
            &pool,
            id,
            AnswerOutcome::Found {
                enrichment: &same,
                classification: Some(DbClassification::Malicious),
                score: Some(80),
                related: &[],
            },
        )
        .await;
    }
    assert_eq!(
        history_len(&pool, id).await,
        1,
        "an unchanged answer adds no history"
    );

    for n in 1..=55 {
        let changed = found(n);
        answer(
            &pool,
            id,
            AnswerOutcome::Found {
                enrichment: &changed,
                classification: Some(DbClassification::Malicious),
                score: Some(80),
                related: &[],
            },
        )
        .await;
    }
    assert_eq!(history_len(&pool, id).await, indicators::HISTORY_LIMIT);
    let newest: serde_json::Value = sqlx::query_scalar(
        "select enrichment from indicator_enrichment_history where indicator_id = $1 \
         order by id desc limit 1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(newest, found(55));
    db.drop().await;
}

#[tokio::test]
async fn indicator_failure_keeps_the_found_answer() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let id = domain(&pool, "a.example").await;
    let enrichment = found(1);
    answer(
        &pool,
        id,
        AnswerOutcome::Found {
            enrichment: &enrichment,
            classification: Some(DbClassification::Malicious),
            score: Some(80),
            related: &[],
        },
    )
    .await;
    let before = indicators::fetch_enrichments(&pool, "intel", &[id])
        .await
        .unwrap();
    let verdicts = answer(&pool, id, AnswerOutcome::Failed { error: "timeout" }).await;
    let after = indicators::fetch_enrichments(&pool, "intel", &[id])
        .await
        .unwrap();
    let (before, after) = (&before[0], &after[0]);
    assert_eq!(after.answer, "found");
    assert_eq!(after.enrichment, Some(enrichment));
    assert_eq!(after.fetched_on, before.fetched_on);
    assert_eq!(after.error.as_deref(), Some("timeout"));
    assert_eq!(history_len(&pool, id).await, 1);

    assert_eq!(
        verdicts,
        [(id, Some(DbClassification::Malicious), Some(80))]
    );
    db.drop().await;
}

#[tokio::test]
async fn indicator_sweep_keeps_referenced_indicators() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let orphan = domain(&pool, "orphan.example").await;
    let sighted = domain(&pool, "sighted.example").await;
    let looked_up = domain(&pool, "looked.example").await;
    let related = domain(&pool, "related.example").await;
    let fresh = domain(&pool, "fresh.example").await;

    let (task, report) = indicator_fixtures::report(&pool, "s1", None).await;
    let mut conn = pool.acquire().await.unwrap();
    indicators::replace_report_sightings(
        &mut conn,
        report,
        task,
        None,
        &[sighted],
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    drop(conn);
    let user = indicator_fixtures::user(&pool, "alice").await;
    indicators::add_lookup(&pool, looked_up, user)
        .await
        .unwrap();
    let enrichment = found(1);
    store(
        &pool,
        &StoredAnswer {
            indicator_id: sighted,
            connector: "intel",
            connector_version: "1.0.0",
            outcome: AnswerOutcome::Found {
                enrichment: &enrichment,
                classification: None,
                score: None,
                related: &[(related, Some("resolves to"))],
            },
            ttl_secs: 60,
            ttl_missing_secs: 60,
        },
    )
    .await;
    sqlx::query("update indicators set created_on = now() - interval '2 days' where id <> $1")
        .bind(fresh)
        .execute(&pool)
        .await
        .unwrap();

    assert_eq!(indicators::sweep_indicators(&pool, 1).await.unwrap(), 1);
    let left: Vec<i64> = sqlx::query_scalar("select id from indicators order by id")
        .fetch_all(&pool)
        .await
        .unwrap();
    let mut expected = vec![sighted, looked_up, related, fresh];
    expected.sort_unstable();
    assert_eq!(left, expected);
    assert!(!left.contains(&orphan));
    db.drop().await;
}

#[tokio::test]
async fn indicator_access_follows_sightings_and_lookups() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let alice = indicator_fixtures::user(&pool, "alice").await;
    let bob = indicator_fixtures::user(&pool, "bob").await;
    let id = domain(&pool, "secret.example").await;
    let (task, report) = indicator_fixtures::report(&pool, "s1", Some(alice)).await;
    let mut conn = pool.acquire().await.unwrap();
    indicators::replace_report_sightings(
        &mut conn,
        report,
        task,
        None,
        &[id],
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    drop(conn);
    let before = found(1);
    answer(
        &pool,
        id,
        AnswerOutcome::Found {
            enrichment: &before,
            classification: Some(DbClassification::Malicious),
            score: Some(90),
            related: &[],
        },
    )
    .await;
    sqlx::query("update indicator_enrichments set fetched_on = now() - interval '1 hour'")
        .execute(&pool)
        .await
        .unwrap();

    let as_alice = Viewer::User(alice);
    let as_bob = Viewer::User(bob);
    let alice_access = indicators::fetch_indicator_access(&pool, &as_alice, Some(alice), id)
        .await
        .unwrap()
        .expect("alice sees her task's indicator");
    assert_eq!(alice_access.since, None);
    assert_eq!(
        indicators::fetch_indicator_access(&pool, &as_bob, Some(bob), id)
            .await
            .unwrap(),
        None,
        "bob sees no task with it"
    );

    indicators::add_lookup(&pool, id, bob).await.unwrap();
    let bob_access = indicators::fetch_indicator_access(&pool, &as_bob, Some(bob), id)
        .await
        .unwrap()
        .expect("bob looked it up");
    assert!(bob_access.since.is_some() && bob_access.looked_up);
    let detail = indicators::fetch_indicator_detail(&pool, &as_bob, id, &bob_access)
        .await
        .unwrap();
    assert!(
        detail.enrichments.is_empty(),
        "the answer predates bob's lookup"
    );
    assert_eq!(detail.classification, None);
    assert_eq!(detail.sighting_count, 0);

    store(
        &pool,
        &StoredAnswer {
            indicator_id: id,
            connector: "other",
            connector_version: "1.0.0",
            outcome: AnswerOutcome::Found {
                enrichment: &found(2),
                classification: Some(DbClassification::Suspicious),
                score: Some(40),
                related: &[],
            },
            ttl_secs: 60,
            ttl_missing_secs: 60,
        },
    )
    .await;
    let detail = indicators::fetch_indicator_detail(&pool, &as_bob, id, &bob_access)
        .await
        .unwrap();
    let connectors: Vec<&str> = detail
        .enrichments
        .iter()
        .map(|e| e.connector.as_str())
        .collect();
    assert_eq!(connectors, ["other"]);
    assert_eq!(detail.classification, Some(DbClassification::Suspicious));

    let alice_detail = indicators::fetch_indicator_detail(&pool, &as_alice, id, &alice_access)
        .await
        .unwrap();
    assert_eq!(alice_detail.enrichments.len(), 2);
    assert_eq!(alice_detail.sighting_count, 1);
    db.drop().await;
}

#[tokio::test]
async fn indicator_queue_settles_only_its_own_claim() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let id = domain(&pool, "a.example").await;
    let intel = ["intel".to_owned()];
    indicators::enqueue_enrichment(&pool, id, &intel, LookupMode::IfStale, None)
        .await
        .expect("enqueue");
    let claimed = indicators::claim_enrichment_batch(&pool, 10, 900)
        .await
        .expect("claim");
    assert_eq!(claimed.len(), 1);
    assert!(!claimed[0].force);

    // A refresh arrives while the claimed lookup runs.
    indicators::enqueue_enrichment(&pool, id, &intel, LookupMode::Force, None)
        .await
        .expect("enqueue again");
    indicators::delete_queued(&pool, &[claimed[0].claim()])
        .await
        .expect("delete");
    let again = indicators::claim_enrichment_batch(&pool, 10, 900)
        .await
        .expect("claim again");
    assert_eq!(again.len(), 1, "the refresh survives the earlier claim");
    assert!(again[0].force);

    indicators::delete_queued(&pool, &[again[0].claim()])
        .await
        .expect("delete");
    let left: i64 = sqlx::query_scalar("select count(*) from indicator_enrichment_queue")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(left, 0);
    db.drop().await;
}

#[tokio::test]
async fn indicator_sweep_skips_an_indicator_being_referenced() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let id = domain(&pool, "old.example").await;
    sqlx::query("update indicators set created_on = now() - interval '2 days'")
        .execute(&pool)
        .await
        .expect("age");
    let user = indicator_fixtures::user(&pool, "alice").await;

    // A lookup of the old, unreferenced indicator is under way.
    let mut tx = pool.begin().await.expect("begin");
    let ids = indicators::ensure_indicators(&mut tx, &[("network.domain", "old.example")])
        .await
        .expect("ensure");
    assert_eq!(ids, [id]);
    assert_eq!(
        indicators::sweep_indicators(&pool, 1).await.expect("sweep"),
        0,
        "a locked indicator is skipped"
    );
    indicators::add_lookup(&mut *tx, id, user)
        .await
        .expect("lookup");
    tx.commit().await.expect("commit");
    assert_eq!(
        indicators::sweep_indicators(&pool, 1).await.expect("sweep"),
        0
    );
    let lookups: i64 = sqlx::query_scalar("select count(*) from indicator_lookups")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(lookups, 1);
    db.drop().await;
}

#[tokio::test]
async fn indicator_purge_waits_for_the_connector_writers() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let id = domain(&pool, "a.example").await;
    answer(
        &pool,
        id,
        AnswerOutcome::Found {
            enrichment: &found(1),
            classification: Some(DbClassification::Malicious),
            score: Some(80),
            related: &[],
        },
    )
    .await;

    let mut writer = pool.begin().await.expect("begin");
    indicators::hold_connector(&mut writer, "intel")
        .await
        .expect("hold");
    let purge = tokio::spawn({
        let pool = pool.clone();
        async move { indicators::purge_connector(&pool, "intel").await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!purge.is_finished(), "the purge waits for the writer");
    writer.commit().await.expect("commit");
    purge.await.expect("join").expect("purge");

    let (answers, verdict): (i64, Option<DbClassification>) = sqlx::query_as(
        "select (select count(*) from indicator_enrichments), \
                (select classification from indicators where id = $1)",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .expect("state");
    assert_eq!(answers, 0);
    assert_eq!(verdict, None, "the purged answer no longer counts");
    db.drop().await;
}

#[tokio::test]
async fn indicator_values_beyond_the_btree_limit_are_stored() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let long = "a".repeat(10_000);
    let first = domain(&pool, &long).await;
    assert_eq!(domain(&pool, &long).await, first);
    let mut conn = pool.acquire().await.expect("acquire");
    let ids = indicators::ensure_indicators(
        &mut conn,
        &[
            ("network.domain", "b.example"),
            ("network.domain", &long),
            ("network.domain", "b.example"),
        ],
    )
    .await
    .expect("ensure");
    assert_eq!(ids[1], first);
    assert_eq!(ids[0], ids[2], "ids come back in input order");
    drop(conn);
    db.drop().await;
}

#[tokio::test]
async fn indicator_drift_compares_with_the_report_on_the_same_artifact() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    // Artifact A: `ioc` saw x.example, `intel` answered at t1. Artifact B:
    // `intel` reported at t3. x.example turned malicious at t2.
    let (task, ioc_a) = indicator_fixtures::report(&pool, "s1", None).await;
    let artifact_a: i64 =
        sqlx::query_scalar("select artifact_id from plugin_reports where id = $1")
            .bind(ioc_a)
            .fetch_one(&pool)
            .await
            .expect("artifact a");
    let artifact_b: i64 = sqlx::query_scalar(
        "insert into task_artifacts (task_id, sha256, size_bytes, storage_path, \"analyze\", \
                                     sample_id, depth, artifact_type, mime, state, priority) \
         select $1, 's2', 3, 'samples/y', true, sample_id, 1, 'data', \
                'application/octet-stream', 'done', 1 \
         from task_artifacts where id = $2 \
         returning id",
    )
    .bind(task)
    .bind(artifact_a)
    .fetch_one(&pool)
    .await
    .expect("artifact b");
    for (artifact, hours_ago) in [(artifact_a, 3), (artifact_b, 1)] {
        sqlx::query(
            "insert into plugin_reports (task_id, artifact_id, report_path, plugin_name, \
                                         plugin_version, created_on) \
             values ($1, $2, 'r.json', 'intel', '1.0', now() - make_interval(hours => $3))",
        )
        .bind(task)
        .bind(artifact)
        .bind(hours_ago)
        .execute(&pool)
        .await
        .expect("intel report");
    }
    let x = domain(&pool, "x.example").await;
    let mut conn = pool.acquire().await.expect("acquire");
    indicators::replace_report_sightings(
        &mut conn,
        ioc_a,
        task,
        None,
        &[x],
        OffsetDateTime::now_utc(),
    )
    .await
    .expect("sightings");
    drop(conn);
    for (classification, hours_ago) in [("clean", 4), ("malicious", 2)] {
        sqlx::query(
            "insert into indicator_enrichment_history (indicator_id, connector, connector_version, \
                 answer, classification, fetched_on) \
             values ($1, 'intel', '1.0', 'found', $2::classification, \
                     now() - make_interval(hours => $3))",
        )
        .bind(x)
        .bind(classification)
        .bind(hours_ago)
        .execute(&pool)
        .await
        .expect("history");
    }
    sqlx::query(
        "insert into indicator_enrichments (indicator_id, connector, connector_version, answer, \
             classification, fetched_on, refresh_after) \
         values ($1, 'intel', '1.0', 'found', 'malicious', now() - interval '2 hours', now())",
    )
    .bind(x)
    .execute(&pool)
    .await
    .expect("answer");

    let rows = indicators::fetch_task_indicator_drift(&pool, task)
        .await
        .expect("drift");
    assert_eq!(rows.len(), 1);
    let changes: Vec<_> = rows[0]
        .changes
        .iter()
        .map(|c| (c.connector.as_str(), c.analysis, c.live))
        .collect();
    assert_eq!(
        changes,
        [(
            "intel",
            Some(DbClassification::Clean),
            Some(DbClassification::Malicious)
        )],
        "the baseline is intel's report on artifact A, not the later one on B"
    );
    db.drop().await;
}
