//! Hit hydration and search-document rendering from the base tables.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::str::FromStr;

use malbox_plugin_sdk::IndicatorKind;
use serde_json::{Map, Value};
use sqlx::{PgConnection, Row};
use tracing::debug;

use crate::error::SearchError;
use crate::fields::{custom_indicator_term, indicator_normalize, indicator_os_path};
use crate::hits::{IndicatorRef, ResultHit, SampleHit, TaskHit};
use crate::index::SearchIndex;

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

/// Render search-engine documents for `ids` of `index`; missing ids are skipped.
pub(crate) async fn render_docs(
    conn: &mut PgConnection,
    index: SearchIndex,
    ids: &[i64],
) -> Result<Vec<(i64, Value)>, SearchError> {
    match index {
        SearchIndex::Samples => render_sample_docs(conn, ids).await,
        SearchIndex::Tasks => render_task_hits(conn, ids)
            .await?
            .iter()
            .map(|h| Ok((h.id, Value::Object(to_object(h)?))))
            .collect(),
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
                Ok((hit.id, Value::Object(doc)))
            })
            .collect(),
    }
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
) -> Result<Vec<(i64, Value)>, SearchError> {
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
            Ok((hit.id, Value::Object(doc)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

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
