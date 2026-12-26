//! Hit hydration and search-document rendering from the base tables.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::str::FromStr;

use malbox_plugin_core::report::IndicatorKind;
use serde_json::{Map, Value};
use sqlx::{PgConnection, Row};
use tracing::debug;

use crate::error::SearchError;
use crate::fields::{ACL, custom_indicator_term, indicator_normalize, indicator_os_path};
use crate::hits::{IndicatorHit, IndicatorRef, ResultHit, SampleHit, TaskHit};
use crate::index::SearchIndex;

/// The throwaway-database harness of the integration tests, shared with the
/// document rendering test below.
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod test_db;

/// Indicators carried inline on a result hit.
const HIT_INDICATORS: usize = 50;
/// Values kept per indicator kind in one document.
const MAX_VALUES_PER_KIND: usize = 10_000;
/// Values kept in `indicator_values` of one document.
const MAX_INDICATOR_VALUES: usize = 50_000;

/// Return `items` in the order of `ids`, skipping missing ones.
fn in_order<T>(ids: &[i64], mut items: HashMap<i64, T>) -> Vec<T> {
    ids.iter().filter_map(|id| items.remove(id)).collect()
}

/// `(kind, value)` pairs of a report's `indicators` JSONB array.
fn indicator_pairs(indicators: &Value) -> impl Iterator<Item = (&str, &str)> {
    indicators
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| Some((x.get("kind")?.as_str()?, x.get("value")?.as_str()?)))
}

/// Uppercased technique ids of a report's `ttps` JSONB array.
fn ttp_ids(ttps: &Value) -> impl Iterator<Item = String> {
    ttps.as_array().into_iter().flatten().filter_map(|t| {
        t.get("id")
            .and_then(Value::as_str)
            .or_else(|| t.as_str())
            .map(str::to_uppercase)
    })
}

/// Hydrate sample hits for `ids`, in that order.
pub(crate) async fn render_sample_hits(
    conn: &mut PgConnection,
    ids: &[i64],
) -> Result<Vec<SampleHit>, SearchError> {
    let rows = sqlx::query(
        "SELECT s.id::bigint AS id, s.sha256, s.sha1, s.md5, s.sha512, s.ssdeep, s.file_size::bigint AS size, \
                s.file_type AS magic, \
                (SELECT ta.artifact_type FROM task_artifacts ta WHERE ta.sample_id = s.id \
                  ORDER BY ta.id DESC LIMIT 1) AS kind, \
                s.created_at AS created, v.classification::text AS verdict, v.score, \
                coalesce(v.task_count, 0) AS task_count, \
                coalesce(v.indicator_count, 0) AS indicator_count, \
                coalesce(v.plugin_names, '{}') AS plugins \
         FROM samples s LEFT JOIN sample_verdicts v ON v.sample_id = s.id \
         WHERE s.id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(&mut *conn)
    .await?;
    let mut hits = HashMap::with_capacity(rows.len());
    for r in rows {
        let hit = SampleHit {
            id: r.try_get("id")?,
            sha256: r.try_get("sha256")?,
            sha1: r.try_get("sha1")?,
            md5: r.try_get("md5")?,
            sha512: r.try_get("sha512")?,
            ssdeep: r.try_get("ssdeep")?,
            size: r.try_get("size")?,
            magic: r.try_get("magic")?,
            kind: r.try_get("kind")?,
            created: r.try_get("created")?,
            verdict: r.try_get("verdict")?,
            score: r.try_get("score")?,
            task_count: r.try_get("task_count")?,
            indicator_count: r.try_get("indicator_count")?,
            plugins: r.try_get("plugins")?,
        };
        hits.insert(hit.id, hit);
    }
    Ok(in_order(ids, hits))
}

/// Hydrate task hits for `ids`, in that order.
pub(crate) async fn render_task_hits(
    conn: &mut PgConnection,
    ids: &[i64],
) -> Result<Vec<TaskHit>, SearchError> {
    let rows = sqlx::query(
        "SELECT t.id::bigint AS id, t.status::text AS status, t.target, t.platform::text AS platform, \
                t.owner, coalesce(t.tags, '{}') AS tags, \
                (t.created_on AT TIME ZONE 'UTC') AS created, \
                (t.completed_on AT TIME ZONE 'UTC') AS completed, \
                t.verdict_classification::text AS verdict, t.verdict_score AS score, \
                s.sha256, t.partial, t.error_count, t.artifact_count \
         FROM tasks t LEFT JOIN samples s ON s.id = t.sample_id \
         WHERE t.id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(&mut *conn)
    .await?;
    let mut hits = HashMap::with_capacity(rows.len());
    for r in rows {
        let hit = TaskHit {
            id: r.try_get("id")?,
            status: r.try_get("status")?,
            target: r.try_get("target")?,
            platform: r.try_get("platform")?,
            owner: r.try_get("owner")?,
            tags: r.try_get("tags")?,
            created: r.try_get("created")?,
            completed: r.try_get("completed")?,
            verdict: r.try_get("verdict")?,
            score: r.try_get("score")?,
            sha256: r.try_get("sha256")?,
            partial: r.try_get("partial")?,
            error_count: r.try_get("error_count")?,
            artifact_count: r.try_get("artifact_count")?,
        };
        hits.insert(hit.id, hit);
    }
    Ok(in_order(ids, hits))
}

/// Result hits for `ids` (in that order), each with its full `indicators` JSONB.
async fn result_rows(
    conn: &mut PgConnection,
    ids: &[i64],
) -> Result<Vec<(ResultHit, Value)>, SearchError> {
    let rows = sqlx::query(
        "SELECT pr.id::bigint AS id, pr.task_id::bigint AS task_id, pr.artifact_id, ta.sha256, \
                ta.artifact_type AS kind, pr.plugin_name AS plugin, pr.plugin_version, \
                pr.classification::text AS verdict, pr.score, pr.confidence::text AS confidence, \
                pr.labels, pr.summary, pr.ttps, \
                CASE WHEN j.kind = 'detonation' THEN 'dynamic' ELSE 'static' END AS source, \
                pr.created_on AS created, pr.indicators \
         FROM plugin_reports pr \
         JOIN task_artifacts ta ON ta.id = pr.artifact_id \
         LEFT JOIN jobs j ON j.id = pr.job_id \
         WHERE pr.id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(&mut *conn)
    .await?;
    let mut hits = HashMap::with_capacity(rows.len());
    for r in rows {
        let indicators: Value = r.try_get("indicators")?;
        let ttps: Value = r.try_get("ttps")?;
        let count = indicator_pairs(&indicators).count();
        let hit = ResultHit {
            id: r.try_get("id")?,
            task_id: r.try_get("task_id")?,
            artifact_id: r.try_get("artifact_id")?,
            sha256: r.try_get("sha256")?,
            kind: r.try_get("kind")?,
            plugin: r.try_get("plugin")?,
            plugin_version: r.try_get("plugin_version")?,
            verdict: r.try_get("verdict")?,
            score: r.try_get("score")?,
            confidence: r.try_get("confidence")?,
            labels: r.try_get("labels")?,
            summary: r.try_get("summary")?,
            ttps: ttp_ids(&ttps).collect(),
            source: r.try_get("source")?,
            created: r.try_get("created")?,
            indicator_count: i32::try_from(count).unwrap_or(i32::MAX),
            indicators: indicator_pairs(&indicators)
                .take(HIT_INDICATORS)
                .map(|(kind, value)| IndicatorRef {
                    kind: kind.to_owned(),
                    value: value.to_owned(),
                })
                .collect(),
        };
        hits.insert(hit.id, (hit, indicators));
    }
    Ok(in_order(ids, hits))
}

/// Hydrate result hits for `ids`, in that order.
pub(crate) async fn render_result_hits(
    conn: &mut PgConnection,
    ids: &[i64],
) -> Result<Vec<ResultHit>, SearchError> {
    Ok(result_rows(conn, ids)
        .await?
        .into_iter()
        .map(|(hit, _)| hit)
        .collect())
}

/// Hydrate indicator hits for `ids`, in that order.
pub(crate) async fn render_indicator_hits(
    conn: &mut PgConnection,
    ids: &[i64],
) -> Result<Vec<IndicatorHit>, SearchError> {
    let rows = sqlx::query(
        "SELECT i.id, i.kind, i.value, i.classification::text AS verdict, i.score, \
                array(SELECT DISTINCT l.v FROM indicator_enrichments e CROSS JOIN LATERAL \
                      jsonb_array_elements_text(coalesce(e.enrichment->'labels', '[]'::jsonb)) AS l(v) \
                      WHERE e.indicator_id = i.id ORDER BY 1) AS labels, \
                array(SELECT e.connector FROM indicator_enrichments e \
                      WHERE e.indicator_id = i.id AND e.answer = 'found' ORDER BY 1) AS connectors, \
                st.n AS sightings, st.first AS first_seen, st.last AS last_seen, \
                i.created_on AS created \
         FROM indicators i \
         CROSS JOIN LATERAL (SELECT count(*)::bigint AS n, min(ss.seen_on) AS first, \
                max(ss.seen_on) AS last FROM indicator_sightings ss \
                WHERE ss.indicator_id = i.id) st \
         WHERE i.id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(&mut *conn)
    .await?;
    let mut hits = HashMap::with_capacity(rows.len());
    for r in rows {
        let hit = IndicatorHit {
            id: r.try_get("id")?,
            kind: r.try_get("kind")?,
            value: r.try_get("value")?,
            verdict: r.try_get("verdict")?,
            score: r.try_get("score")?,
            labels: r.try_get("labels")?,
            connectors: r.try_get("connectors")?,
            sightings: r.try_get("sightings")?,
            first_seen: r.try_get("first_seen")?,
            last_seen: r.try_get("last_seen")?,
            created: r.try_get("created")?,
        };
        hits.insert(hit.id, hit);
    }
    Ok(in_order(ids, hits))
}

/// Normalized, deduplicated indicator values per kind, plus all values.
#[derive(Debug, Default)]
pub(crate) struct FlatIndicators {
    by_kind: BTreeMap<String, BTreeSet<String>>,
    all: BTreeSet<String>,
}

impl FlatIndicators {
    /// Add one reported indicator; unknown kinds are skipped, caps enforced.
    /// Custom kinds share [`crate::fields::CUSTOM_INDICATORS`] (and its cap),
    /// as name-tagged terms.
    pub(crate) fn add(&mut self, kind: &str, value: &str) {
        let Ok(parsed) = IndicatorKind::from_str(kind) else {
            debug!(kind, "search document: skipping unknown indicator kind");
            return;
        };
        let value = indicator_normalize(&parsed).apply(value);
        let term = match &parsed {
            IndicatorKind::Custom(c) => custom_indicator_term(c.name(), &value),
            _ => value.clone(),
        };
        let values = self
            .by_kind
            .entry(indicator_os_path(&parsed).into_owned())
            .or_default();
        if values.len() >= MAX_VALUES_PER_KIND && !values.contains(&term) {
            debug!(kind, "search document: indicator values per kind capped");
            return;
        }
        if self.all.len() >= MAX_INDICATOR_VALUES && !self.all.contains(&value) {
            debug!("search document: indicator_values capped");
        } else {
            self.all.insert(value);
        }
        values.insert(term);
    }

    /// Merge into `doc`: one dotted key per built-in kind, one for all custom
    /// kinds, plus `indicator_values`.
    pub(crate) fn write_into(self, doc: &mut Map<String, Value>) {
        for (kind, values) in self.by_kind {
            doc.insert(kind, Value::from(values.into_iter().collect::<Vec<_>>()));
        }
        doc.insert(
            "indicator_values".into(),
            Value::from(self.all.into_iter().collect::<Vec<_>>()),
        );
    }
}

fn to_object(hit: &impl serde::Serialize) -> Result<Map<String, Value>, SearchError> {
    match serde_json::to_value(hit) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(SearchError::Internal(
            "hit did not serialize to an object".into(),
        )),
        Err(e) => Err(SearchError::Internal(format!(
            "hit serialization failed: {e}"
        ))),
    }
}

/// Audience tokens per document id of `index`: the `task_acl` of the task a
/// task or result document belongs to, and for a sample the union over every
/// task containing it. Ids without a task are absent.
async fn acl_by_id(
    conn: &mut PgConnection,
    index: SearchIndex,
    ids: &[i64],
) -> Result<HashMap<i64, Vec<String>>, SearchError> {
    let sql = match index {
        SearchIndex::Tasks => {
            "SELECT t.id::bigint, task_acl(t.visibility, t.owner_id) FROM tasks t \
             WHERE t.id = ANY($1)"
        }
        SearchIndex::Results => {
            "SELECT pr.id::bigint, task_acl(t.visibility, t.owner_id) FROM plugin_reports pr \
             JOIN tasks t ON t.id = pr.task_id WHERE pr.id = ANY($1)"
        }
        SearchIndex::Samples => {
            "SELECT ta.sample_id, array_agg(DISTINCT a) FROM task_artifacts ta \
             JOIN tasks t ON t.id = ta.task_id \
             CROSS JOIN LATERAL unnest(task_acl(t.visibility, t.owner_id)) a \
             WHERE ta.sample_id = ANY($1) GROUP BY ta.sample_id"
        }
        SearchIndex::Indicators => {
            "SELECT s.indicator_id, array_agg(DISTINCT a) FROM indicator_sightings s \
             JOIN tasks t ON t.id = s.task_id \
             CROSS JOIN LATERAL unnest(task_acl(t.visibility, t.owner_id)) a \
             WHERE s.indicator_id = ANY($1) GROUP BY s.indicator_id"
        }
    };
    let rows: Vec<(i64, Vec<String>)> = sqlx::query_as(sql).bind(ids).fetch_all(conn).await?;
    Ok(rows.into_iter().collect())
}

/// Render search-engine documents for `ids` of `index`; missing ids are skipped.
/// Every document carries its audience under `acl`; one without a task gets
/// an empty list and is visible only to viewers that see everything.
pub(crate) async fn render_docs(
    conn: &mut PgConnection,
    index: SearchIndex,
    ids: &[i64],
) -> Result<Vec<(i64, Value)>, SearchError> {
    let docs: Vec<(i64, Map<String, Value>)> = match index {
        SearchIndex::Samples => render_sample_docs(conn, ids).await?,
        SearchIndex::Tasks => render_task_hits(conn, ids)
            .await?
            .iter()
            .map(|h| Ok((h.id, to_object(h)?)))
            .collect::<Result<_, SearchError>>()?,
        SearchIndex::Results => result_rows(conn, ids)
            .await?
            .into_iter()
            .map(|(hit, indicators)| {
                let mut doc = to_object(&hit)?;
                let mut flat = FlatIndicators::default();
                for (kind, value) in indicator_pairs(&indicators) {
                    flat.add(kind, value);
                }
                flat.write_into(&mut doc);
                Ok((hit.id, doc))
            })
            .collect::<Result<_, SearchError>>()?,
        SearchIndex::Indicators => render_indicator_hits(conn, ids)
            .await?
            .iter()
            .map(|h| Ok((h.id, to_object(h)?)))
            .collect::<Result<_, SearchError>>()?,
    };
    let mut acl = acl_by_id(conn, index, ids).await?;
    Ok(docs
        .into_iter()
        .map(|(id, mut doc)| {
            doc.insert(ACL.into(), Value::from(acl.remove(&id).unwrap_or_default()));
            (id, Value::Object(doc))
        })
        .collect())
}

#[derive(Default)]
struct SampleExtras {
    labels: BTreeSet<String>,
    ttps: BTreeSet<String>,
    indicators: FlatIndicators,
}

async fn render_sample_docs(
    conn: &mut PgConnection,
    ids: &[i64],
) -> Result<Vec<(i64, Map<String, Value>)>, SearchError> {
    let hits = render_sample_hits(conn, ids).await?;
    let rows = sqlx::query(
        "SELECT ta.sample_id, pr.labels, pr.ttps, pr.indicators \
         FROM plugin_reports pr JOIN task_artifacts ta ON ta.id = pr.artifact_id \
         WHERE ta.sample_id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(&mut *conn)
    .await?;
    let mut extras: HashMap<i64, SampleExtras> = HashMap::new();
    for r in rows {
        let sample_id: i64 = r.try_get("sample_id")?;
        let labels: Vec<String> = r.try_get("labels")?;
        let ttps: Value = r.try_get("ttps")?;
        let indicators: Value = r.try_get("indicators")?;
        let e = extras.entry(sample_id).or_default();
        e.labels.extend(labels);
        e.ttps.extend(ttp_ids(&ttps));
        for (kind, value) in indicator_pairs(&indicators) {
            e.indicators.add(kind, value);
        }
    }
    hits.iter()
        .map(|hit| {
            let mut doc = to_object(hit)?;
            let e = extras.remove(&hit.id).unwrap_or_default();
            doc.insert(
                "labels".into(),
                Value::from(e.labels.into_iter().collect::<Vec<_>>()),
            );
            doc.insert(
                "ttps".into(),
                Value::from(e.ttps.into_iter().collect::<Vec<_>>()),
            );
            e.indicators.write_into(&mut doc);
            Ok((hit.id, doc))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sqlx::PgPool;
    use uuid::Uuid;

    use super::test_db::TestDb;
    use super::*;

    async fn seed_sample(pool: &PgPool, sha: &str) -> i64 {
        let id: i32 = sqlx::query_scalar(
            "insert into samples (file_size, file_type, md5, crc32, sha1, sha256, sha512, ssdeep) \
             values (3, 'data', $1, $1, $1, $1, $1, '') returning id",
        )
        .bind(sha)
        .fetch_one(pool)
        .await
        .expect("insert sample");
        i64::from(id)
    }

    /// A task (private to `owner`, or unowned and instance-visible) whose root
    /// artifact is `sample`, with one report. Returns `(task id, report id)`.
    async fn seed_task(pool: &PgPool, sample: (i64, &str), owner: Option<Uuid>) -> (i64, i64) {
        let task: i32 = sqlx::query_scalar(
            "insert into tasks (target, max_depth, max_artifacts, max_detonations, \
                                max_total_bytes, created_on, deadline, sample_id, owner_id, visibility) \
             values ('t', 1, 1, 1, 1, now(), now(), $1, $2, \
                     (case when $2 is null then 'instance' else 'private' end)::task_visibility) \
             returning id",
        )
        .bind(sample.0)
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
        .bind(sample.1)
        .bind(sample.0)
        .fetch_one(pool)
        .await
        .expect("insert artifact");
        let report: i32 = sqlx::query_scalar(
            "insert into plugin_reports (task_id, artifact_id, report_path, plugin_name, plugin_version) \
             values ($1, $2, 'r.json', 'plugin', '1.0') returning id",
        )
        .bind(task)
        .bind(artifact)
        .fetch_one(pool)
        .await
        .expect("insert report");
        (i64::from(task), i64::from(report))
    }

    async fn acl_of(pool: &PgPool, index: SearchIndex, id: i64) -> Value {
        let mut conn = pool.acquire().await.expect("acquire");
        let docs = render_docs(&mut conn, index, &[id]).await.expect("render");
        assert_eq!(docs.len(), 1, "{index} {id} renders one document");
        docs[0].1[ACL].clone()
    }

    /// Documents carry `task_acl` of their tasks; a sample carries the union
    /// over every task containing it, and nothing when no task does.
    #[tokio::test]
    #[ignore = "needs MALBOX_TEST_DATABASE_URL; run with --ignored"]
    async fn documents_carry_their_tasks_audience() {
        let db = TestDb::create().await;
        let pool = db.pool.clone();
        let mut users = Vec::new();
        for name in ["alice", "bob"] {
            let id: Uuid =
                sqlx::query_scalar("insert into users (username) values ($1) returning id")
                    .bind(name)
                    .fetch_one(&pool)
                    .await
                    .expect("insert user");
            users.push(id);
        }
        let (alice, bob) = (users[0], users[1]);
        let private_sample = seed_sample(&pool, "aa").await;
        let shared_sample = seed_sample(&pool, "bb").await;
        let orphan_sample = seed_sample(&pool, "cc").await;
        let (alice_task, alice_report) =
            seed_task(&pool, (private_sample, "aa"), Some(alice)).await;
        let (bob_task, _) = seed_task(&pool, (private_sample, "aa"), Some(bob)).await;
        let (shared_task, shared_report) = seed_task(&pool, (shared_sample, "bb"), None).await;

        let of_alice = json!([format!("u:{alice}")]);
        assert_eq!(
            acl_of(&pool, SearchIndex::Tasks, alice_task).await,
            of_alice
        );
        assert_eq!(
            acl_of(&pool, SearchIndex::Results, alice_report).await,
            of_alice
        );
        assert_eq!(
            acl_of(&pool, SearchIndex::Tasks, bob_task).await,
            json!([format!("u:{bob}")])
        );
        assert_eq!(
            acl_of(&pool, SearchIndex::Tasks, shared_task).await,
            json!(["instance"])
        );
        assert_eq!(
            acl_of(&pool, SearchIndex::Results, shared_report).await,
            json!(["instance"])
        );

        let mut both = vec![format!("u:{alice}"), format!("u:{bob}")];
        both.sort();
        assert_eq!(
            acl_of(&pool, SearchIndex::Samples, private_sample).await,
            json!(both),
            "a sample in two private tasks is visible to both owners only"
        );
        assert_eq!(
            acl_of(&pool, SearchIndex::Samples, shared_sample).await,
            json!(["instance"])
        );
        assert_eq!(
            acl_of(&pool, SearchIndex::Samples, orphan_sample).await,
            json!([]),
            "a sample no task contains is visible to nobody but Viewer::All"
        );

        // Every token a viewer presents must be one `task_acl` can produce.
        assert_eq!(
            malbox_database::Viewer::User(alice).audience(),
            Some(vec!["instance".to_owned(), format!("u:{alice}")])
        );

        db.drop().await;
    }

    #[test]
    fn flattens_indicators_by_kind() {
        let indicators = json!([
            {"kind": "network.domain", "value": "Evil.Example"},
            {"kind": "network.domain", "value": "evil.example"},
            {"kind": "network.url", "value": "http://Evil.Example/x"},
            {"kind": "custom.my_tag", "value": "Mixed"},
            {"kind": "custom.my_tag.sub", "value": "nested"},
            {"kind": "bogus", "value": "dropped"},
        ]);
        let mut flat = FlatIndicators::default();
        for (kind, value) in indicator_pairs(&indicators) {
            flat.add(kind, value);
        }
        let mut doc = Map::new();
        flat.write_into(&mut doc);
        assert_eq!(
            Value::Object(doc),
            json!({
                "network.domain": ["evil.example"],
                "network.url": ["http://Evil.Example/x"],
                "custom_indicators": ["my_tag\u{1f}Mixed", "my_tag.sub\u{1f}nested"],
                "indicator_values": ["Mixed", "evil.example", "http://Evil.Example/x", "nested"],
            })
        );
    }

    #[test]
    fn custom_kinds_share_one_field_and_its_cap() {
        let mut flat = FlatIndicators::default();
        flat.add("custom.a", "same");
        flat.add("custom.b", "same");
        assert_eq!(
            flat.by_kind[crate::fields::CUSTOM_INDICATORS],
            BTreeSet::from(["a\u{1f}same".to_owned(), "b\u{1f}same".to_owned()])
        );
        assert_eq!(flat.all, BTreeSet::from(["same".to_owned()]));
        for i in 0..=MAX_VALUES_PER_KIND {
            flat.add(&format!("custom.k{}", i % 3), &format!("v{i}"));
        }
        assert_eq!(
            flat.by_kind[crate::fields::CUSTOM_INDICATORS].len(),
            MAX_VALUES_PER_KIND
        );
        assert_eq!(flat.by_kind.len(), 1);
    }

    #[test]
    fn caps_values_per_kind() {
        let mut flat = FlatIndicators::default();
        for i in 0..=MAX_VALUES_PER_KIND {
            flat.add("file.string", &format!("s{i}"));
        }
        assert_eq!(flat.by_kind["file.string"].len(), MAX_VALUES_PER_KIND);
        assert_eq!(flat.all.len(), MAX_VALUES_PER_KIND);
    }

    #[test]
    fn ttps_are_uppercased() {
        let ttps = json!([{"id": "t1055", "name": "x"}, "t1027"]);
        assert_eq!(ttp_ids(&ttps).collect::<Vec<_>>(), ["T1055", "T1027"]);
    }
}
