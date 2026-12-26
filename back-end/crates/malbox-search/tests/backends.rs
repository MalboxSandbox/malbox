//! Shared backend test suite: one fixture, one query table, run against every
//! backend, plus indexer loop tests against fake backends.
//!
//! The live tests are `#[ignore]`d and need `MALBOX_TEST_DATABASE_URL` (an
//! admin URL); each creates and drops its own `malbox_test_{uuid}` database.
//! The `OpenSearch` test also needs `MALBOX_TEST_OPENSEARCH_URL`. Run with
//! `cargo test -p malbox-search --test backends -- --ignored`.

#![expect(clippy::unwrap_used, reason = "test code: failures should panic")]

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::TestDb;
use malbox_config::{OpenSearchConfig, SearchBackendKind};
use malbox_database::Viewer;
use malbox_search::backend::{
    BackendDetails, Batch, FacetRequest, HistogramRequest, SearchBackend, SearchRequest,
};
use malbox_search::fields::resolve;
use malbox_search::hits::{FacetResult, Histogram, SearchPage};
use malbox_search::query::{Operator, TypedPredicate, TypedQuery};
use malbox_search::{
    IndexerStatus, OpenSearchBackend, PostgresBackend, SearchError, SearchIndex, SearchService,
    drain_once, request_reindex, run_indexer,
};
use opensearch::indices::IndicesRefreshParts;
use serde_json::json;
use sqlx::{PgConnection, PgExecutor, PgPool};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Ids of the seeded rows. Task A (with sample A and report A) is private to
/// `user_a`; task B is instance-visible. `user_b` owns nothing.
#[derive(Debug, Clone, Copy)]
struct Fixture {
    user_a: Uuid,
    user_b: Uuid,
    sample_a: i64,
    sample_b: i64,
    task_a: i64,
    task_b: i64,
    report_a: i64,
    report_b: i64,
}

async fn insert_sample(pool: &PgPool, c: char, file_type: &str, age_hours: i32) -> i64 {
    let id: i32 = sqlx::query_scalar(
        "insert into samples (file_size, file_type, md5, crc32, sha1, sha256, sha512, ssdeep, created_at) \
         values (10, $1, $2, $3, $4, $5, $6, '', now() - make_interval(hours => $7)) returning id",
    )
    .bind(file_type)
    .bind(c.to_string().repeat(32))
    .bind(c.to_string().repeat(8))
    .bind(c.to_string().repeat(40))
    .bind(c.to_string().repeat(64))
    .bind(c.to_string().repeat(128))
    .bind(age_hours)
    .fetch_one(pool)
    .await
    .unwrap();
    i64::from(id)
}

async fn insert_user(pool: &PgPool, username: &str) -> Uuid {
    sqlx::query_scalar("insert into users (username) values ($1) returning id")
        .bind(username)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Insert a task: private to (and owned by) `private_to`, or unowned and
/// instance-visible when `None`.
async fn insert_task(
    pool: &PgPool,
    sample_id: i64,
    status: &str,
    tags: Option<Vec<String>>,
    age_hours: i32,
    private_to: Option<Uuid>,
) -> i64 {
    let id: i32 = sqlx::query_scalar(
        "insert into tasks (target, max_depth, max_artifacts, max_detonations, max_total_bytes, \
                            created_on, deadline, status, sample_id, tags, owner_id, visibility) \
         values ('sample.bin', 1, 1, 1, 1, (now() AT TIME ZONE 'UTC') - make_interval(hours => $1), \
                 now(), $2::text::task_state, $3, $4, $5, \
                 (case when $5 is null then 'instance' else 'private' end)::task_visibility) \
         returning id",
    )
    .bind(age_hours)
    .bind(status)
    .bind(sample_id)
    .bind(tags)
    .bind(private_to)
    .fetch_one(pool)
    .await
    .unwrap();
    i64::from(id)
}

async fn insert_artifact(pool: &PgPool, task_id: i64, sample_id: i64, sha: &str, ty: &str) -> i64 {
    sqlx::query_scalar(
        "insert into task_artifacts (task_id, sha256, size_bytes, storage_path, \"analyze\", sample_id, \
                                     depth, artifact_type, mime, state, priority) \
         values ($1::int, $2, 10, 'samples/x', true, $3, 0, $4, 'application/octet-stream', 'done', 1) \
         returning id",
    )
    .bind(task_id)
    .bind(sha)
    .bind(sample_id)
    .bind(ty)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn insert_job(pool: &PgPool, task_id: i64, artifact_id: i64, kind: &str) -> i64 {
    sqlx::query_scalar(
        "insert into jobs (task_id, artifact_id, kind, analyzer, stage, priority, max_attempts, state) \
         values ($1::int, $2, $3::text::job_kind, 'analyzer', 'static', 1, 1, 'completed') returning id",
    )
    .bind(task_id)
    .bind(artifact_id)
    .bind(kind)
    .fetch_one(pool)
    .await
    .unwrap()
}

struct NewReport<'a> {
    task_id: i64,
    artifact_id: i64,
    job_id: i64,
    plugin: &'a str,
    classification: &'a str,
    score: i16,
    labels: Vec<String>,
    indicators: serde_json::Value,
    ttps: serde_json::Value,
    summary: Option<&'a str>,
    age_hours: i32,
}

async fn insert_report<'e>(db: impl PgExecutor<'e>, r: NewReport<'_>) -> i64 {
    let id: i32 = sqlx::query_scalar(
        "insert into plugin_reports (task_id, artifact_id, job_id, report_path, plugin_name, plugin_version, \
                                     classification, score, labels, indicators, ttps, summary, created_on) \
         values ($1::int, $2, $3, 'results/report.json', $4, '1.0', $5::text::classification, $6, $7, $8, $9, $10, \
                 now() - make_interval(hours => $11)) returning id",
    )
    .bind(r.task_id)
    .bind(r.artifact_id)
    .bind(r.job_id)
    .bind(r.plugin)
    .bind(r.classification)
    .bind(r.score)
    .bind(r.labels)
    .bind(r.indicators)
    .bind(r.ttps)
    .bind(r.summary)
    .bind(r.age_hours)
    .fetch_one(db)
    .await
    .unwrap();
    i64::from(id)
}

async fn insert_verdict(
    pool: &PgPool,
    sample_id: i64,
    classification: &str,
    score: i16,
    plugin: &str,
) {
    sqlx::query(
        "insert into sample_verdicts (sample_id, classification, score, plugin_names, task_count) \
         values ($1, $2::text::classification, $3, $4, 1)",
    )
    .bind(sample_id)
    .bind(classification)
    .bind(score)
    .bind(vec![plugin.to_owned()])
    .execute(pool)
    .await
    .unwrap();
}

/// Seed B, then A: A is newer, so it sorts first where both match.
async fn seed(pool: &PgPool) -> Fixture {
    let user_a = insert_user(pool, "alice").await;
    let user_b = insert_user(pool, "bob").await;
    let sample_b = insert_sample(pool, 'b', "PDF document", 2).await;
    let sample_a = insert_sample(pool, 'a', "PE32 executable", 1).await;
    let task_b = insert_task(pool, sample_b, "pending", None, 2, None).await;
    let task_a = insert_task(
        pool,
        sample_a,
        "completed",
        Some(vec!["urgent".into()]),
        1,
        Some(user_a),
    )
    .await;
    let art_b = insert_artifact(pool, task_b, sample_b, &"b".repeat(64), "document/pdf").await;
    let art_a = insert_artifact(
        pool,
        task_a,
        sample_a,
        &"a".repeat(64),
        "executable/windows/pe32",
    )
    .await;
    let job_b = insert_job(pool, task_b, art_b, "host").await;
    let job_a = insert_job(pool, task_a, art_a, "detonation").await;
    let report_b = insert_report(
        pool,
        NewReport {
            task_id: task_b,
            artifact_id: art_b,
            job_id: job_b,
            plugin: "plugin-b",
            classification: "clean",
            score: 0,
            labels: Vec::new(),
            indicators: json!([]),
            ttps: json!([]),
            summary: None,
            age_hours: 2,
        },
    )
    .await;
    let report_a = insert_report(
        pool,
        NewReport {
            task_id: task_a,
            artifact_id: art_a,
            job_id: job_a,
            plugin: "plugin-a",
            classification: "malicious",
            score: 90,
            labels: vec!["packed".into()],
            indicators: json!([
                {"kind": "network.domain", "value": "Evil.Example"},
                {"kind": "hash.sha256", "value": "A".repeat(64)},
            ]),
            ttps: json!([{"id": "t1055", "name": "x"}]),
            summary: Some("connects to command server"),
            age_hours: 1,
        },
    )
    .await;
    insert_verdict(pool, sample_b, "clean", 0, "plugin-b").await;
    insert_verdict(pool, sample_a, "malicious", 90, "plugin-a").await;
    Fixture {
        user_a,
        user_b,
        sample_a,
        sample_b,
        task_a,
        task_b,
        report_a,
        report_b,
    }
}

/// Drain the outbox into `backend` until it is empty.
async fn drain(pool: &PgPool, backend: &dyn SearchBackend) {
    while drain_once(pool, backend, 500).await.unwrap() > 0 {}
}

fn ids(page: &SearchPage) -> Vec<i64> {
    page.items
        .iter()
        .map(malbox_search::hits::Hit::id)
        .collect()
}

async fn search_ids(svc: &SearchService, index: SearchIndex, q: &str) -> Vec<i64> {
    search_ids_as(svc, &Viewer::All, index, q).await
}

async fn search_ids_as(
    svc: &SearchService,
    viewer: &Viewer,
    index: SearchIndex,
    q: &str,
) -> Vec<i64> {
    let page = svc
        .search(viewer, index, q, None, Some(100))
        .await
        .unwrap_or_else(|e| panic!("{index} `{q}` as {viewer:?}: {e}"));
    ids(&page)
}

async fn facet_counts(
    svc: &SearchService,
    viewer: &Viewer,
    index: SearchIndex,
    field: &str,
) -> BTreeMap<String, u64> {
    svc.facets(viewer, index, "*", field, None)
        .await
        .unwrap()
        .facets
        .get(field)
        .into_iter()
        .flatten()
        .map(|b| (b.value.clone(), b.count))
        .collect()
}

/// Every backend hides the private task A, its report and its sample from
/// anyone but its owner and viewers that see everything.
async fn check_visibility(svc: &SearchService, fx: &Fixture) {
    let owner = Viewer::User(fx.user_a);
    let other = Viewer::User(fx.user_b);
    for (index, private, shared) in [
        (SearchIndex::Tasks, fx.task_a, fx.task_b),
        (SearchIndex::Results, fx.report_a, fx.report_b),
        (SearchIndex::Samples, fx.sample_a, fx.sample_b),
    ] {
        assert_eq!(
            search_ids_as(svc, &other, index, "*").await,
            vec![shared],
            "{index}: another user sees only the instance task's documents"
        );
        assert_eq!(
            search_ids_as(svc, &owner, index, "*").await,
            vec![private, shared],
            "{index}: the owner sees both"
        );
        assert_eq!(
            search_ids_as(svc, &Viewer::All, index, "*").await,
            vec![private, shared],
            "{index}: All sees both"
        );
        let page = svc.search(&other, index, "*", None, None).await.unwrap();
        assert_eq!(
            (page.total.value, page.total.relation),
            (1, "eq"),
            "{index}: the total does not count hidden documents"
        );
        let histogram = svc.histogram(&other, index, "*", None).await.unwrap();
        assert_eq!(
            histogram.buckets.iter().map(|b| b.count).sum::<u64>(),
            1,
            "{index}: the histogram does not count hidden documents"
        );
    }
    assert!(
        search_ids_as(svc, &other, SearchIndex::Samples, "evil.example")
            .await
            .is_empty(),
        "an indicator of a hidden report does not reveal its sample"
    );
    assert!(
        search_ids_as(svc, &other, SearchIndex::Results, "NOT verdict:clean")
            .await
            .is_empty(),
        "negation cannot escape the access filter"
    );

    assert_eq!(
        facet_counts(svc, &other, SearchIndex::Results, "verdict").await,
        BTreeMap::from([("clean".to_owned(), 1)]),
        "facets exclude the private task's report"
    );
    assert_eq!(
        facet_counts(svc, &other, SearchIndex::Samples, "type").await,
        BTreeMap::from([("document/pdf".to_owned(), 1)]),
        "facets exclude the private task's sample"
    );
    assert_eq!(
        facet_counts(svc, &other, SearchIndex::Tasks, "status").await,
        BTreeMap::from([("pending".to_owned(), 1)]),
        "facets exclude the private task"
    );
    assert!(
        facet_counts(svc, &other, SearchIndex::Results, "network.domain")
            .await
            .is_empty(),
        "indicator facets exclude the private task's report"
    );
    assert!(
        matches!(
            svc.facets(&owner, SearchIndex::Samples, "*", "network.domain", None)
                .await,
            Err(SearchError::InvalidParam {
                param: "fields",
                ..
            })
        ),
        "sample documents do not facet report content for users"
    );
    assert!(
        matches!(
            svc.search(&owner, SearchIndex::Samples, "ttp:T1055", None, None)
                .await,
            Err(SearchError::InvalidParam { param: "q", .. })
        ),
        "sample documents do not search report content for users"
    );
    assert_eq!(
        facet_counts(svc, &owner, SearchIndex::Results, "verdict").await,
        BTreeMap::from([("clean".to_owned(), 1), ("malicious".to_owned(), 1)]),
        "the owner's facets include the private task"
    );
}

/// The shared query table: `(index, query, expected ids newest first)`.
fn query_table(fx: &Fixture) -> Vec<(SearchIndex, String, Vec<i64>)> {
    use SearchIndex::{Results, Samples, Tasks};
    let (a, b) = (fx.sample_a, fx.sample_b);
    let (ra, rb) = (fx.report_a, fx.report_b);
    vec![
        (Samples, "network.domain:evil.example".into(), vec![a]),
        (Samples, "evil.example".into(), vec![a]),
        (Samples, format!("hash.sha256:{}", "A".repeat(64)), vec![a]),
        (Samples, "verdict:malicious".into(), vec![a]),
        (Samples, "NOT verdict:malicious".into(), vec![b]),
        (Samples, "ttp:T1055".into(), vec![a]),
        (Samples, "type:executable*".into(), vec![a]),
        (Results, "summary:command".into(), vec![ra]),
        (Results, "summary:\"command server\"".into(), vec![ra]),
        (Results, "label:packed AND source:dynamic".into(), vec![ra]),
        (Results, "plugin:plugin*".into(), vec![ra, rb]),
        (Results, r"network.domain:/evil\..*/".into(), vec![ra]),
        (Results, "source:static".into(), vec![rb]),
        (Tasks, "tag:urgent".into(), vec![fx.task_a]),
        (Tasks, "created:>now-1d".into(), vec![fx.task_a, fx.task_b]),
        (
            Tasks,
            format!("status:completed AND sha256:{}", "a".repeat(64)),
            vec![fx.task_a],
        ),
    ]
}

/// Run the query table against `svc`: `(label, ids)` per row.
async fn run_table(svc: &SearchService, fx: &Fixture) -> Vec<(String, Vec<i64>)> {
    let mut out = Vec::new();
    for (index, q, _) in query_table(fx) {
        let got = search_ids(svc, index, &q).await;
        out.push((format!("{index}: {q}"), got));
    }
    out
}

fn expected_table(fx: &Fixture) -> Vec<(String, Vec<i64>)> {
    query_table(fx)
        .into_iter()
        .map(|(index, q, expected)| (format!("{index}: {q}"), expected))
        .collect()
}

/// Facet counts every backend must agree on.
async fn check_facets(svc: &SearchService) {
    let verdicts = svc
        .facets(&Viewer::All, SearchIndex::Results, "*", "verdict", None)
        .await
        .unwrap();
    let counts: BTreeMap<_, _> = verdicts.facets["verdict"]
        .iter()
        .map(|b| (b.value.as_str(), b.count))
        .collect();
    assert_eq!(
        counts,
        BTreeMap::from([("clean", 1), ("malicious", 1)]),
        "results verdict facet"
    );

    let types = svc
        .facets(&Viewer::All, SearchIndex::Samples, "*", "type", None)
        .await
        .unwrap();
    let counts: BTreeMap<_, _> = types.facets["type"]
        .iter()
        .map(|b| (b.value.as_str(), b.count))
        .collect();
    assert_eq!(
        counts,
        BTreeMap::from([("document/pdf", 1), ("executable/windows/pe32", 1)]),
        "samples type facet"
    );
}

/// Cursor pagination over the samples index.
async fn check_pagination(svc: &SearchService, fx: &Fixture) {
    let first = svc
        .search(&Viewer::All, SearchIndex::Samples, "*", None, Some(1))
        .await
        .unwrap();
    assert_eq!(ids(&first), vec![fx.sample_a], "first page");
    assert!(first.has_more, "first page has more");
    assert_eq!(
        (first.total.value, first.total.relation),
        (2, "eq"),
        "exact total"
    );
    let cursor = first.next_cursor.expect("first page has a cursor");
    let second = svc
        .search(
            &Viewer::All,
            SearchIndex::Samples,
            "*",
            Some(&cursor),
            Some(1),
        )
        .await
        .unwrap();
    assert_eq!(ids(&second), vec![fx.sample_b], "second page");
    assert!(!second.has_more, "second page is the last");
    assert!(
        second.next_cursor.is_none(),
        "no cursor after the last page"
    );
}

/// `summary:comand~1`: ids on backends with fuzzy support, `Unsupported` otherwise.
async fn run_fuzzy(svc: &SearchService) -> Result<Vec<i64>, SearchError> {
    svc.search(
        &Viewer::All,
        SearchIndex::Results,
        "summary:comand~1",
        None,
        None,
    )
    .await
    .map(|page| ids(&page))
}

fn postgres_service(pool: &PgPool) -> (Arc<PostgresBackend>, SearchService) {
    let backend = Arc::new(PostgresBackend::new(pool.clone(), 90));
    let dyn_backend: Arc<dyn SearchBackend> = Arc::<PostgresBackend>::clone(&backend);
    let svc = SearchService::new(dyn_backend, pool.clone(), Arc::new(IndexerStatus::new()));
    (backend, svc)
}

/// Reindex `pool` into a throwaway `malbox-test-<uuid>-*` index set at `url`
/// and run `checks` on a service over it; the indices are deleted afterwards,
/// also when a check fails.
async fn with_opensearch<F, Fut>(pool: &PgPool, url: String, checks: F)
where
    F: FnOnce(SearchService) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let cfg = OpenSearchConfig {
        url,
        username: None,
        password_file: None,
        ca_cert: None,
        index_prefix: format!("malbox-test-{}", uuid::Uuid::new_v4().simple()),
        shards: 1,
        replicas: 0,
    };
    let backend = Arc::new(OpenSearchBackend::new(&cfg).unwrap());
    let task = {
        let backend = Arc::clone(&backend);
        let pool = pool.clone();
        tokio::spawn(async move {
            assert!(
                backend.ensure_ready().await.unwrap(),
                "fresh indices are reported as created"
            );
            assert!(
                !backend.ensure_ready().await.unwrap(),
                "existing indices are not"
            );
            request_reindex(&pool, SearchBackendKind::Opensearch)
                .await
                .unwrap();
            drain(&pool, backend.as_ref()).await;
            let pattern = format!("{}-*", cfg.index_prefix);
            let refresh = backend
                .client()
                .indices()
                .refresh(IndicesRefreshParts::Index(&[&pattern]))
                .send()
                .await
                .unwrap();
            assert!(refresh.status_code().is_success(), "refresh failed");

            let dyn_backend: Arc<dyn SearchBackend> = backend;
            checks(SearchService::new(
                dyn_backend,
                pool,
                Arc::new(IndexerStatus::new()),
            ))
            .await;
        })
    };
    let outcome = task.await;
    backend.delete_indices().await.unwrap();
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
}

/// Check that `OpenSearch` answers the query table like `PostgreSQL` does.
async fn opensearch_parity(pool: &PgPool, fx: Fixture, url: String) {
    with_opensearch(pool, url, move |svc| async move {
        assert_eq!(
            run_table(&svc, &fx).await,
            expected_table(&fx),
            "OpenSearch answers the query table like PostgreSQL"
        );
        check_facets(&svc).await;
        check_pagination(&svc, &fx).await;
        check_visibility(&svc, &fx).await;
        assert_eq!(
            run_fuzzy(&svc).await.unwrap(),
            vec![fx.report_a],
            "fuzzy query on OpenSearch"
        );

        let caps = svc.capabilities(&Viewer::All).await.unwrap();
        assert_eq!(
            (caps.backend, caps.state, caps.pending_updates),
            ("opensearch", "ready", 0),
            "OpenSearch capabilities"
        );
        assert_eq!(caps.facet_window_days, None, "no facet window");
    })
    .await;
}

/// Custom indicator kinds share one tagged keyword field on `OpenSearch`:
/// queries match only their own kind, and a document with more custom kinds
/// than the default mapping field limit (1000) is still indexed.
#[tokio::test]
#[ignore = "needs MALBOX_TEST_DATABASE_URL and MALBOX_TEST_OPENSEARCH_URL; run with --ignored"]
async fn opensearch_custom_indicator_kinds() {
    let url = std::env::var("MALBOX_TEST_OPENSEARCH_URL")
        .expect("MALBOX_TEST_OPENSEARCH_URL must be set to run this ignored test");
    let db = TestDb::create().await;
    let pool = db.pool.clone();
    seed(&pool).await;
    let sample = insert_sample(&pool, 'c', "PE32 executable", 1).await;
    let task = insert_task(&pool, sample, "completed", None, 1, None).await;
    let artifact = insert_artifact(&pool, task, sample, &"c".repeat(64), "document/pdf").await;
    let job = insert_job(&pool, task, artifact, "host").await;
    let report = |plugin, indicators| NewReport {
        task_id: task,
        artifact_id: artifact,
        job_id: job,
        plugin,
        classification: "clean",
        score: 0,
        labels: Vec::new(),
        indicators,
        ttps: json!([]),
        summary: None,
        age_hours: 0,
    };
    let tagged = insert_report(
        &pool,
        report(
            "plugin-custom",
            json!([
                {"kind": "custom.my_tag.sub", "value": "Mixed"},
                {"kind": "custom.other", "value": "x"},
            ]),
        ),
    )
    .await;
    let many_kinds: Vec<_> = (0..1100)
        .map(|i| json!({"kind": format!("custom.k{i:04}"), "value": format!("v{i}")}))
        .collect();
    let many = insert_report(&pool, report("plugin-many", json!(many_kinds))).await;

    with_opensearch(&pool, url, move |svc| async move {
        for q in [
            "custom.my_tag.sub:Mixed",
            "custom.my_tag.sub:Mi*",
            "custom.my_tag.sub:/M.xed/",
            "_exists_:custom.my_tag.sub",
        ] {
            assert_eq!(
                search_ids(&svc, SearchIndex::Results, q).await,
                vec![tagged],
                "{q}"
            );
        }
        for q in ["custom.other:Mixed", "custom.my_tag:Mixed"] {
            assert!(
                search_ids(&svc, SearchIndex::Results, q).await.is_empty(),
                "{q} matches nothing"
            );
        }
        for q in [
            "plugin:\"plugin-many\"",
            "custom.k0000:v0",
            "custom.k1099:v1099",
        ] {
            assert_eq!(
                search_ids(&svc, SearchIndex::Results, q).await,
                vec![many],
                "the document with 1100 custom kinds is indexed: {q}"
            );
        }
    })
    .await;

    db.drop().await;
}

#[tokio::test]
#[ignore = "needs MALBOX_TEST_DATABASE_URL; run with --ignored"]
async fn postgres_answers_the_query_table() {
    let db = TestDb::create().await;
    let pool = db.pool.clone();
    let fx = seed(&pool).await;

    // --- PostgreSQL ---
    let (backend, svc) = postgres_service(&pool);
    backend.ensure_ready().await.unwrap();
    request_reindex(&pool, SearchBackendKind::Postgres)
        .await
        .unwrap();
    drain(&pool, backend.as_ref()).await;

    let indicators: i64 = sqlx::query_scalar("select count(*) from search_indicators")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(indicators, 2, "both indicators of RA are indexed");

    let pg_table = run_table(&svc, &fx).await;
    assert_eq!(pg_table, expected_table(&fx));
    check_facets(&svc).await;
    check_pagination(&svc, &fx).await;
    check_visibility(&svc, &fx).await;
    assert!(matches!(
        run_fuzzy(&svc).await,
        Err(SearchError::Unsupported(_))
    ));

    let caps = svc.capabilities(&Viewer::All).await.unwrap();
    assert_eq!(
        (caps.backend, caps.state, caps.pending_updates),
        ("postgres", "ready", 0)
    );
    assert_eq!(caps.facet_window_days, Some(90));

    db.drop().await;
}

#[tokio::test]
#[ignore = "needs MALBOX_TEST_DATABASE_URL and MALBOX_TEST_OPENSEARCH_URL; run with --ignored"]
async fn opensearch_answers_the_query_table() {
    let url = std::env::var("MALBOX_TEST_OPENSEARCH_URL")
        .expect("MALBOX_TEST_OPENSEARCH_URL must be set to run this ignored test");
    let db = TestDb::create().await;
    let pool = db.pool.clone();
    let fx = seed(&pool).await;
    opensearch_parity(&pool, fx, url).await;
    db.drop().await;
}

#[tokio::test]
#[ignore = "needs MALBOX_TEST_DATABASE_URL; run with --ignored"]
async fn trigger_updates_flow_through() {
    let db = TestDb::create().await;
    let pool = db.pool.clone();
    let fx = seed(&pool).await;
    let (backend, svc) = postgres_service(&pool);
    request_reindex(&pool, SearchBackendKind::Postgres)
        .await
        .unwrap();
    drain(&pool, backend.as_ref()).await;

    sqlx::query("update plugin_reports set summary = 'beacon' where id = $1::int")
        .bind(fx.report_a)
        .execute(&pool)
        .await
        .unwrap();
    let queued: Vec<String> = sqlx::query_scalar("select entity::text from search_outbox")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(!queued.is_empty(), "the update trigger enqueued work");
    assert!(
        queued.iter().all(|e| e == "result"),
        "PostgreSQL search only queues results: {queued:?}"
    );
    drain(&pool, backend.as_ref()).await;
    assert_eq!(
        search_ids(&svc, SearchIndex::Results, "summary:beacon").await,
        vec![fx.report_a]
    );
    assert_eq!(
        search_ids(&svc, SearchIndex::Results, "summary:command").await,
        Vec::<i64>::new()
    );
    assert_eq!(
        search_ids(&svc, SearchIndex::Samples, "evil.example").await,
        vec![fx.sample_a],
        "re-indexed indicators survive an update"
    );

    sqlx::query("delete from tasks where id = $1::int")
        .bind(fx.task_b)
        .execute(&pool)
        .await
        .unwrap();
    let documents_queued: i64 =
        sqlx::query_scalar("select count(*) from search_outbox where entity <> 'result'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        documents_queued, 0,
        "PostgreSQL search queues no sample/task documents"
    );
    drain(&pool, backend.as_ref()).await;
    assert_eq!(
        search_ids(&svc, SearchIndex::Results, "plugin:plugin*").await,
        vec![fx.report_a]
    );

    db.drop().await;
}

/// With a document-storing backend, the triggers also queue samples and tasks.
#[tokio::test]
#[ignore = "needs MALBOX_TEST_DATABASE_URL; run with --ignored"]
async fn document_backends_queue_samples_and_tasks() {
    let db = TestDb::create().await;
    let pool = db.pool.clone();
    let fx = seed(&pool).await;
    request_reindex(&pool, SearchBackendKind::Opensearch)
        .await
        .unwrap();
    sqlx::query("delete from search_outbox")
        .execute(&pool)
        .await
        .unwrap();

    sqlx::query("delete from tasks where id = $1::int")
        .bind(fx.task_b)
        .execute(&pool)
        .await
        .unwrap();
    let queued: Vec<(String, i64)> =
        sqlx::query_as("select entity::text, entity_id from search_outbox")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(
        queued.contains(&("task".to_string(), fx.task_b)),
        "{queued:?}"
    );
    assert!(
        queued.contains(&("sample".to_string(), fx.sample_b)),
        "the task cascade re-queues the artifact's sample: {queued:?}"
    );

    db.drop().await;
}

/// Changing a task's visibility re-renders the task, its results and its
/// samples, whose documents carry the audience.
#[tokio::test]
#[ignore = "needs MALBOX_TEST_DATABASE_URL; run with --ignored"]
async fn visibility_change_requeues_task_results_and_samples() {
    let db = TestDb::create().await;
    let pool = db.pool.clone();
    let fx = seed(&pool).await;
    request_reindex(&pool, SearchBackendKind::Opensearch)
        .await
        .unwrap();
    sqlx::query("delete from search_outbox")
        .execute(&pool)
        .await
        .unwrap();

    sqlx::query("update tasks set visibility = 'instance' where id = $1::int")
        .bind(fx.task_a)
        .execute(&pool)
        .await
        .unwrap();
    let mut queued: Vec<(String, i64, String)> =
        sqlx::query_as("select entity::text, entity_id, op::text from search_outbox")
            .fetch_all(&pool)
            .await
            .unwrap();
    queued.sort();
    assert_eq!(
        queued,
        vec![
            ("result".to_string(), fx.report_a, "upsert".to_string()),
            ("sample".to_string(), fx.sample_a, "upsert".to_string()),
            ("task".to_string(), fx.task_a, "upsert".to_string()),
        ]
    );

    // The PostgreSQL backend reads visibility live: no reindex needed.
    let (_backend, svc) = postgres_service(&pool);
    assert_eq!(
        search_ids_as(&svc, &Viewer::User(fx.user_b), SearchIndex::Tasks, "*").await,
        vec![fx.task_a, fx.task_b],
        "a shared task is visible to everyone at once"
    );

    db.drop().await;
}

/// Repeated reindex requests replace the queue: one backfill, no stacking.
#[tokio::test]
#[ignore = "needs MALBOX_TEST_DATABASE_URL; run with --ignored"]
async fn repeated_reindex_queues_one_backfill() {
    let db = TestDb::create().await;
    let pool = db.pool.clone();
    seed(&pool).await;
    for _ in 0..3 {
        request_reindex(&pool, SearchBackendKind::Opensearch)
            .await
            .unwrap();
    }
    let (queued, distinct): (i64, i64) =
        sqlx::query_as("select count(*), count(distinct (entity, entity_id)) from search_outbox")
            .fetch_one(&pool)
            .await
            .unwrap();
    let live: i64 = sqlx::query_scalar(
        "select (select count(*) from samples) + (select count(*) from tasks) \
              + (select count(*) from plugin_reports)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((queued, distinct), (live, live));

    db.drop().await;
}

/// Values beyond the btree row limit are indexed and found by equality.
#[tokio::test]
#[ignore = "needs MALBOX_TEST_DATABASE_URL; run with --ignored"]
async fn long_indicator_values_index_and_match() {
    let db = TestDb::create().await;
    let pool = db.pool.clone();
    let fx = seed(&pool).await;
    // Random hex barely compresses, so the value stays far above ~2.7 KB.
    let long: String = (0..320)
        .map(|_| uuid::Uuid::new_v4().simple().to_string())
        .collect();
    sqlx::query(
        "update plugin_reports set indicators = indicators || \
         jsonb_build_array(jsonb_build_object('kind', 'file.string', 'value', $2::text)) \
         where id = $1::int",
    )
    .bind(fx.report_a)
    .bind(&long)
    .execute(&pool)
    .await
    .unwrap();
    let (backend, _svc) = postgres_service(&pool);
    request_reindex(&pool, SearchBackendKind::Postgres)
        .await
        .unwrap();
    drain(&pool, backend.as_ref()).await;

    let field = resolve(SearchIndex::Results, "file.string").unwrap();
    for query in [
        TypedQuery::Field {
            field,
            pred: TypedPredicate::KeywordEq(long.clone()),
        },
        TypedQuery::IndicatorAny(long.clone()),
    ] {
        let page = backend
            .search(&SearchRequest {
                index: SearchIndex::Results,
                query,
                after: None,
                limit: 10,
            })
            .await
            .unwrap();
        assert_eq!(ids(&page), vec![fx.report_a], "long value lookup");
    }

    db.drop().await;
}

#[tokio::test]
#[ignore = "needs MALBOX_TEST_DATABASE_URL; run with --ignored"]
async fn reindex_of_empty_database_is_ready() {
    let db = TestDb::create().await;
    let pool = db.pool.clone();
    let (_backend, svc) = postgres_service(&pool);
    let target = request_reindex(&pool, SearchBackendKind::Postgres)
        .await
        .unwrap();
    assert_eq!(target, 0);
    let caps = svc.capabilities(&Viewer::All).await.unwrap();
    assert_eq!(
        caps.state, "ready",
        "nothing to index must not leave the index stuck in reindexing"
    );

    db.drop().await;
}

/// A fake backend for the indexer tests: fails on demand, counts resets, and
/// records, per applied sample upsert, the report summaries the outbox
/// transaction sees for that sample.
#[derive(Debug, Default)]
struct FakeBackend {
    fail: AtomicBool,
    resets: AtomicUsize,
    sample_snapshots: Mutex<Vec<(i64, Vec<String>)>>,
}

impl FakeBackend {
    fn check(&self) -> Result<(), SearchError> {
        if self.fail.load(Ordering::SeqCst) {
            Err(SearchError::Backend("fake backend down".into()))
        } else {
            Ok(())
        }
    }

    /// The summaries recorded by the latest upsert of `sample_id`.
    fn latest_snapshot(&self, sample_id: i64) -> Option<Vec<String>> {
        self.sample_snapshots
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(id, _)| *id == sample_id)
            .map(|(_, summaries)| summaries.clone())
    }
}

#[async_trait]
impl SearchBackend for FakeBackend {
    fn kind(&self) -> SearchBackendKind {
        SearchBackendKind::Opensearch
    }

    fn supports(&self, _op: Operator) -> bool {
        true
    }

    async fn ensure_ready(&self) -> Result<bool, SearchError> {
        self.check()?;
        Ok(false)
    }

    async fn reset(&self) -> Result<(), SearchError> {
        self.check()?;
        self.resets.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn apply(&self, conn: &mut PgConnection, batch: &Batch) -> Result<(), SearchError> {
        self.check()?;
        let samples = batch
            .upserts
            .get(&SearchIndex::Samples)
            .map_or(&[][..], Vec::as_slice);
        for &sample_id in samples {
            let summaries: Vec<String> = sqlx::query_scalar(
                "select pr.summary from plugin_reports pr \
                 join task_artifacts ta on ta.id = pr.artifact_id \
                 where ta.sample_id = $1 and pr.summary is not null order by pr.id",
            )
            .bind(sample_id)
            .fetch_all(&mut *conn)
            .await?;
            self.sample_snapshots
                .lock()
                .unwrap()
                .push((sample_id, summaries));
        }
        Ok(())
    }

    async fn search(&self, _req: &SearchRequest) -> Result<SearchPage, SearchError> {
        Err(SearchError::Unsupported("fake backend".into()))
    }

    async fn facets(&self, _req: &FacetRequest) -> Result<FacetResult, SearchError> {
        Err(SearchError::Unsupported("fake backend".into()))
    }

    async fn histogram(&self, _req: &HistogramRequest) -> Result<Histogram, SearchError> {
        Err(SearchError::Unsupported("fake backend".into()))
    }

    fn details(&self) -> BackendDetails {
        BackendDetails::default()
    }
}

/// Poll `cond` every 20 ms until it holds; panics after `limit`.
async fn wait_until(what: &str, limit: Duration, cond: impl Fn() -> bool) {
    tokio::time::timeout(limit, async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

/// The indexer reports a failing backend and clears the error once it recovers.
#[tokio::test]
#[ignore = "needs MALBOX_TEST_DATABASE_URL; run with --ignored"]
async fn indexer_error_clears_after_recovery() {
    let db = TestDb::create().await;
    let backend = Arc::new(FakeBackend::default());
    backend.fail.store(true, Ordering::SeqCst);
    let status = Arc::new(IndexerStatus::new());
    let token = CancellationToken::new();
    let handle = tokio::spawn(run_indexer(
        db.pool.clone(),
        Arc::<FakeBackend>::clone(&backend),
        Arc::clone(&status),
        token.clone(),
    ));

    wait_until("the backend error", Duration::from_secs(5), || {
        status.last_error() == Some("search backend unavailable")
    })
    .await;
    backend.fail.store(false, Ordering::SeqCst);
    wait_until("the error to clear", Duration::from_secs(10), || {
        status.is_ready() && status.last_error().is_none()
    })
    .await;

    token.cancel();
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("indexer stops after cancellation")
        .unwrap();
    db.drop().await;
}

/// Cancelling during the retry backoff stops the indexer without waiting the
/// backoff out. The backend fails before the pool is used, so no database is needed.
#[tokio::test]
async fn indexer_cancel_during_backoff_is_prompt() {
    let pool = PgPool::connect_lazy("postgres://unused.invalid/unused").unwrap();
    let backend = Arc::new(FakeBackend::default());
    backend.fail.store(true, Ordering::SeqCst);
    let status = Arc::new(IndexerStatus::new());
    let token = CancellationToken::new();
    let handle = tokio::spawn(run_indexer(
        pool,
        backend,
        Arc::clone(&status),
        token.clone(),
    ));

    wait_until("the first failure", Duration::from_secs(5), || {
        status.last_error().is_some()
    })
    .await;
    // The first backoff is one second; finishing well within it proves the
    // sleep was interrupted.
    token.cancel();
    tokio::time::timeout(Duration::from_millis(500), handle)
        .await
        .expect("indexer stops promptly when cancelled during backoff")
        .unwrap();
}

/// A pending reset runs the backend's reset once and clears the flag.
#[tokio::test]
#[ignore = "needs MALBOX_TEST_DATABASE_URL; run with --ignored"]
async fn drain_once_runs_a_pending_reset() {
    let db = TestDb::create().await;
    let pool = db.pool.clone();
    request_reindex(&pool, SearchBackendKind::Postgres)
        .await
        .unwrap();
    let needs_reset = || async {
        sqlx::query_scalar::<_, bool>("select needs_reset from search_state where id = 1")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert!(needs_reset().await, "a reindex request asks for a reset");

    let backend = FakeBackend::default();
    assert_eq!(drain_once(&pool, &backend, 500).await.unwrap(), 0);
    assert_eq!(backend.resets.load(Ordering::SeqCst), 1, "reset ran once");
    assert!(!needs_reset().await, "the reset flag is cleared");
    assert_eq!(drain_once(&pool, &backend, 500).await.unwrap(), 0);
    assert_eq!(
        backend.resets.load(Ordering::SeqCst),
        1,
        "no reset without a new request"
    );

    db.drop().await;
}

/// A transaction that took a lower outbox id but commits after a later one
/// still gets indexed: its rows are drained once they become visible.
#[tokio::test]
#[ignore = "needs MALBOX_TEST_DATABASE_URL; run with --ignored"]
async fn out_of_order_commit_is_indexed() {
    let db = TestDb::create().await;
    let pool = db.pool.clone();
    let sample = insert_sample(&pool, 's', "PE32 executable", 1).await;
    let task = insert_task(&pool, sample, "completed", None, 1, None).await;
    let artifact = insert_artifact(&pool, task, sample, &"s".repeat(64), "document/pdf").await;
    let job = insert_job(&pool, task, artifact, "host").await;
    let backend = FakeBackend::default();
    // A document backend, so report changes also queue their sample.
    request_reindex(&pool, SearchBackendKind::Opensearch)
        .await
        .unwrap();
    drain(&pool, &backend).await;

    let report = |plugin, summary| NewReport {
        task_id: task,
        artifact_id: artifact,
        job_id: job,
        plugin,
        classification: "clean",
        score: 0,
        labels: Vec::new(),
        indicators: json!([]),
        ttps: json!([]),
        summary: Some(summary),
        age_hours: 0,
    };
    let mut t1 = pool.begin().await.unwrap();
    insert_report(&mut *t1, report("plugin-t1", "t1")).await;
    insert_report(&pool, report("plugin-t2", "t2")).await;

    drain(&pool, &backend).await;
    assert_eq!(
        backend.latest_snapshot(sample),
        Some(vec!["t2".to_owned()]),
        "the committed report is indexed while T1 is open"
    );
    let pending: i64 = sqlx::query_scalar("select count(*) from search_outbox")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(pending, 0, "T1's outbox rows are not visible yet");

    t1.commit().await.unwrap();
    assert!(
        drain_once(&pool, &backend, 500).await.unwrap() > 0,
        "T1's rows are drained after it commits"
    );
    assert_eq!(
        backend.latest_snapshot(sample),
        Some(vec!["t1".to_owned(), "t2".to_owned()]),
        "the sample is re-indexed with T1's report"
    );

    db.drop().await;
}

/// An indicator sighted in `report` of `task`, with a found malicious answer.
async fn insert_malicious_indicator(pool: &PgPool, value: &str, task: i64, report: i64) -> i64 {
    let id: i64 = sqlx::query_scalar(
        "insert into indicators (kind, value, classification, score) \
         values ('network.domain', $1, 'malicious', 90) returning id",
    )
    .bind(value)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "insert into indicator_sightings (indicator_id, report_id, task_id, seen_on) \
         values ($1, $2::integer, $3::integer, now())",
    )
    .bind(id)
    .bind(report)
    .bind(task)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "insert into indicator_enrichments (indicator_id, connector, connector_version, answer, \
             enrichment, classification, score, fetched_on, refresh_after) \
         values ($1, 'intel', '1.0.0', 'found', '{\"labels\": [\"c2\"]}', 'malicious', 90, now(), now())",
    )
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
    id
}

#[tokio::test]
#[ignore = "needs MALBOX_TEST_DATABASE_URL; run with --ignored"]
async fn postgres_indicators_follow_task_visibility() {
    let db = TestDb::create().await;
    let pool = db.pool.clone();
    let fx = seed(&pool).await;
    let public = insert_malicious_indicator(&pool, "public.example", fx.task_b, fx.report_b).await;
    let secret = insert_malicious_indicator(&pool, "secret.example", fx.task_a, fx.report_a).await;
    let (_backend, svc) = postgres_service(&pool);

    let as_b = Viewer::User(fx.user_b);
    let as_a = Viewer::User(fx.user_a);
    assert_eq!(
        search_ids_as(&svc, &as_b, SearchIndex::Indicators, "verdict:malicious").await,
        [public]
    );
    assert_eq!(
        search_ids_as(&svc, &as_a, SearchIndex::Indicators, "verdict:malicious").await,
        [secret, public]
    );
    assert_eq!(
        search_ids_as(
            &svc,
            &as_b,
            SearchIndex::Indicators,
            "connector:intel AND label:c2"
        )
        .await,
        [public]
    );
    assert_eq!(
        search_ids_as(&svc, &as_b, SearchIndex::Indicators, "\"secret.example\"").await,
        Vec::<i64>::new()
    );
    let page = svc
        .search(
            &as_b,
            SearchIndex::Indicators,
            "public.example",
            None,
            Some(10),
        )
        .await
        .unwrap();
    let [malbox_search::hits::Hit::Indicator(hit)] = page.items.as_slice() else {
        panic!("expected one indicator hit, got {:?}", page.items);
    };
    assert_eq!(hit.value, "public.example");
    assert_eq!(hit.verdict.as_deref(), Some("malicious"));
    assert_eq!(hit.labels, ["c2"]);
    assert_eq!(hit.connectors, ["intel"]);
    assert_eq!(hit.sightings, 1);
    db.drop().await;
}
