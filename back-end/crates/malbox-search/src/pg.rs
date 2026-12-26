//! The `PostgreSQL` search backend: queries run on the base tables, with
//! indicators denormalized into `search_indicators`.

mod compile;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use malbox_config::SearchBackendKind;
use sqlx::{PgConnection, PgPool};
use time::{OffsetDateTime, PrimitiveDateTime};

use crate::backend::{
    BackendDetails, Batch, FacetRequest, HistogramRequest, SearchBackend, SearchRequest,
};
use crate::cursor::Cursor;
use crate::docs::{
    render_indicator_hits, render_result_hits, render_sample_hits, render_task_hits,
};
use crate::error::SearchError;
use crate::fields::lowercase_kinds;
use crate::hits::{FacetBucket, FacetResult, Histogram, HistogramBucket, Hit, SearchPage, Total};
use crate::index::SearchIndex;
use crate::query::Operator;
use compile::{PgField, Qb, index_sql, pg_field, push_query};

/// Totals are counted exactly up to this many matches.
const TOTAL_CAP: i64 = 10_000;

/// Search served directly by `PostgreSQL`.
#[derive(Debug)]
pub struct PostgresBackend {
    pool: PgPool,
    facet_window_days: u32,
    trigram: AtomicBool,
}

impl PostgresBackend {
    /// A backend on `pool`; facets and histograms cover `facet_window_days`.
    pub fn new(pool: PgPool, facet_window_days: u32) -> Self {
        Self {
            pool,
            facet_window_days,
            trigram: AtomicBool::new(false),
        }
    }

    fn window(&self) -> Result<i32, SearchError> {
        i32::try_from(self.facet_window_days)
            .map_err(|_| SearchError::Config("facet_window_days is out of range".into()))
    }

    /// `WHERE (<q>) AND <created> >= now() - <window>` for facets and histograms.
    fn push_windowed_where(
        &self,
        qb: &mut Qb,
        index: SearchIndex,
        query: &crate::query::TypedQuery,
    ) -> Result<(), SearchError> {
        let sql = index_sql(index);
        qb.push(" WHERE (");
        push_query(qb, index, query)?;
        qb.push(format_args!(
            ") AND {} >= now() - make_interval(days => ",
            sql.created
        ))
        .push_bind(self.window()?)
        .push(")");
        Ok(())
    }
}

fn micros(t: OffsetDateTime) -> i64 {
    i64::try_from(t.unix_timestamp_nanos() / 1000).unwrap_or(i64::MAX)
}

#[async_trait]
impl SearchBackend for PostgresBackend {
    fn kind(&self) -> SearchBackendKind {
        SearchBackendKind::Postgres
    }

    fn supports(&self, _op: Operator) -> bool {
        false
    }

    async fn ensure_ready(&self) -> Result<bool, SearchError> {
        let trigram: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm')",
        )
        .fetch_one(&self.pool)
        .await?;
        self.trigram.store(trigram, Ordering::Relaxed);
        Ok(false)
    }

    async fn reset(&self) -> Result<(), SearchError> {
        sqlx::query("TRUNCATE search_indicators")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn apply(&self, conn: &mut PgConnection, batch: &Batch) -> Result<(), SearchError> {
        let upserts: Vec<i64> = batch
            .upserts
            .get(&SearchIndex::Results)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        let touched: Vec<i64> = upserts
            .iter()
            .copied()
            .chain(
                batch
                    .deletes
                    .get(&SearchIndex::Results)
                    .into_iter()
                    .flatten()
                    .copied(),
            )
            .collect();
        if touched.is_empty() {
            return Ok(());
        }
        sqlx::query("DELETE FROM search_indicators WHERE report_id = ANY($1)")
            .bind(&touched)
            .execute(&mut *conn)
            .await?;
        if upserts.is_empty() {
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO search_indicators (report_id, sample_id, task_id, kind, value) \
             SELECT pr.id, ta.sample_id, pr.task_id, x->>'kind', \
                    CASE WHEN x->>'kind' = ANY($2) THEN lower(x->>'value') ELSE x->>'value' END \
             FROM plugin_reports pr \
             JOIN task_artifacts ta ON ta.id = pr.artifact_id \
             CROSS JOIN LATERAL jsonb_array_elements(pr.indicators) x \
             WHERE pr.id = ANY($1) AND x->>'kind' IS NOT NULL AND x->>'value' IS NOT NULL",
        )
        .bind(&upserts)
        .bind(lowercase_kinds())
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    async fn search(&self, req: &SearchRequest) -> Result<SearchPage, SearchError> {
        let sql = index_sql(req.index);
        let mut qb = Qb::new(format!(
            "SELECT {} AS id, {} AS created FROM {} WHERE (",
            sql.owner, sql.created, sql.from
        ));
        push_query(&mut qb, req.index, &req.query)?;
        qb.push(")");
        if let Some(after) = req.after {
            let t = OffsetDateTime::from_unix_timestamp_nanos(i128::from(after.created_us) * 1000)
                .map_err(|_| SearchError::InvalidParam {
                    param: "cursor",
                    message: "invalid cursor".into(),
                })?;
            qb.push(format_args!(" AND ({}, {}) < (", sql.created, sql.owner))
                .push_bind(t)
                .push(", ")
                .push_bind(after.id)
                .push(")");
        }
        qb.push(format_args!(
            " ORDER BY {} DESC, {} DESC LIMIT ",
            sql.created, sql.owner
        ))
        .push_bind(i64::from(req.limit) + 1);
        let mut rows: Vec<(i64, OffsetDateTime)> =
            qb.build_query_as().fetch_all(&self.pool).await?;

        let mut count_qb = Qb::new(format!(
            "SELECT count(*) FROM (SELECT 1 FROM {} WHERE (",
            sql.from
        ));
        push_query(&mut count_qb, req.index, &req.query)?;
        count_qb
            .push(") LIMIT ")
            .push_bind(TOTAL_CAP + 1)
            .push(") x");
        let count: i64 = count_qb.build_query_scalar().fetch_one(&self.pool).await?;
        let total = if count > TOTAL_CAP {
            Total {
                value: TOTAL_CAP.unsigned_abs(),
                relation: "gte",
            }
        } else {
            Total {
                value: count.unsigned_abs(),
                relation: "eq",
            }
        };

        let limit = usize::try_from(req.limit).unwrap_or(usize::MAX);
        let has_more = rows.len() > limit;
        rows.truncate(limit);
        let next_cursor = if has_more {
            rows.last().map(|&(id, created)| {
                Cursor {
                    created_us: micros(created),
                    id,
                }
                .encode()
            })
        } else {
            None
        };
        let ids: Vec<i64> = rows.iter().map(|&(id, _)| id).collect();
        let mut conn = self.pool.acquire().await?;
        let items = match req.index {
            SearchIndex::Samples => render_sample_hits(&mut conn, &ids)
                .await?
                .into_iter()
                .map(Hit::Sample)
                .collect(),
            SearchIndex::Tasks => render_task_hits(&mut conn, &ids)
                .await?
                .into_iter()
                .map(Hit::Task)
                .collect(),
            SearchIndex::Results => render_result_hits(&mut conn, &ids)
                .await?
                .into_iter()
                .map(Hit::Result)
                .collect(),
            SearchIndex::Indicators => render_indicator_hits(&mut conn, &ids)
                .await?
                .into_iter()
                .map(Hit::Indicator)
                .collect(),
        };
        Ok(SearchPage {
            items,
            next_cursor,
            has_more,
            total,
        })
    }

    async fn facets(&self, req: &FacetRequest) -> Result<FacetResult, SearchError> {
        let sql = index_sql(req.index);
        let mut facets = BTreeMap::new();
        for field in &req.fields {
            let mut qb = Qb::new("SELECT ");
            match pg_field(req.index, field)? {
                PgField::Scalar(x) => {
                    qb.push(format_args!(
                        "({x})::text AS value, count(*) AS n FROM {}",
                        sql.from
                    ));
                    self.push_windowed_where(&mut qb, req.index, &req.query)?;
                    qb.push(format_args!(" AND ({x}) IS NOT NULL"));
                }
                PgField::Array(arr) => {
                    qb.push(format_args!(
                        "f.value::text AS value, count(DISTINCT {}) AS n FROM {} \
                         CROSS JOIN LATERAL unnest({arr}) AS f(value)",
                        sql.owner, sql.from
                    ));
                    self.push_windowed_where(&mut qb, req.index, &req.query)?;
                    qb.push(" AND f.value IS NOT NULL");
                }
                PgField::Indicator => {
                    let Some(col) = sql.indicator_col else {
                        continue;
                    };
                    qb.push(format_args!(
                        "f.value AS value, count(DISTINCT {owner}) AS n FROM {} \
                         JOIN search_indicators f ON f.{col} = {owner} AND f.kind = ",
                        sql.from,
                        owner = sql.owner
                    ))
                    .push_bind(field.name.to_string());
                    self.push_windowed_where(&mut qb, req.index, &req.query)?;
                }
                PgField::Text(_) | PgField::Correlated { .. } => {
                    return Err(SearchError::InvalidParam {
                        param: "fields",
                        message: format!("field `{}` is not facetable", field.name),
                    });
                }
            }
            qb.push(" GROUP BY 1 ORDER BY 2 DESC, 1 ASC LIMIT ")
                .push_bind(i64::from(req.size));
            let rows: Vec<(String, i64)> = qb.build_query_as().fetch_all(&self.pool).await?;
            facets.insert(
                field.name.to_string(),
                rows.into_iter()
                    .map(|(value, n)| FacetBucket {
                        value,
                        count: n.unsigned_abs(),
                    })
                    .collect(),
            );
        }
        Ok(FacetResult {
            facets,
            window_days: Some(self.facet_window_days),
        })
    }

    async fn histogram(&self, req: &HistogramRequest) -> Result<Histogram, SearchError> {
        let sql = index_sql(req.index);
        let mut qb = Qb::new("SELECT date_trunc(");
        qb.push_bind(req.interval.as_str()).push(format_args!(
            ", {} AT TIME ZONE 'UTC') AS bucket, count(*) AS n FROM {}",
            sql.created, sql.from
        ));
        self.push_windowed_where(&mut qb, req.index, &req.query)?;
        qb.push(" GROUP BY 1 ORDER BY 1");
        let rows: Vec<(PrimitiveDateTime, i64)> = qb.build_query_as().fetch_all(&self.pool).await?;
        Ok(Histogram {
            interval: req.interval.as_str(),
            buckets: rows
                .into_iter()
                .map(|(start, n)| HistogramBucket {
                    start: start.assume_utc(),
                    count: n.unsigned_abs(),
                })
                .collect(),
            window_days: Some(self.facet_window_days),
        })
    }

    fn details(&self) -> BackendDetails {
        BackendDetails {
            trigram_index: Some(self.trigram.load(Ordering::Relaxed)),
            facet_window_days: Some(self.facet_window_days),
        }
    }
}
