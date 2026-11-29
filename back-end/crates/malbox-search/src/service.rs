//! The search service used by the HTTP layer.

use std::collections::BTreeMap;
use std::sync::Arc;

use malbox_plugin_sdk::IndicatorKind;
use serde::Serialize;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::backend::{FacetRequest, HistogramRequest, Interval, SearchBackend, SearchRequest};
use crate::cursor::Cursor;
use crate::error::SearchError;
use crate::fields::{FieldDef, has_indicators, indicator_field, resolve, static_fields};
use crate::hits::{FacetResult, Histogram, SearchPage};
use crate::index::SearchIndex;
use crate::indexer::{IndexerStatus, request_reindex};
use crate::query::{Operator, TypedQuery, parse, type_query};

/// Which optional operators the backend implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Operators {
    /// `term~d`.
    pub fuzzy: bool,
    /// `"a b"~n`.
    pub proximity: bool,
}

/// One field as reported by the capabilities endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldInfo {
    /// Query name.
    pub name: String,
    /// `keyword`, `text`, `integer`, `date`, `boolean` or `enum`.
    pub r#type: &'static str,
    /// Holds several values.
    pub multi: bool,
    /// Usable in facets.
    pub facetable: bool,
    /// An indicator-kind field.
    pub indicator: bool,
    /// Allowed values (enums only).
    pub values: Option<Vec<&'static str>>,
}

impl From<&FieldDef> for FieldInfo {
    fn from(f: &FieldDef) -> Self {
        let values = match f.ty {
            crate::fields::FieldType::Enum(values) => Some(values.to_vec()),
            _ => None,
        };
        Self {
            name: f.name.to_string(),
            r#type: f.ty.as_str(),
            multi: f.multi,
            facetable: f.facetable,
            indicator: f.indicator,
            values,
        }
    }
}

/// Backend, health and field registry, for clients.
#[derive(Debug, Clone, Serialize)]
pub struct Capabilities {
    /// `postgres` or `opensearch`.
    pub backend: &'static str,
    /// `ready`, `reindexing` or `degraded`.
    pub state: &'static str,
    /// Optional operators.
    pub operators: Operators,
    /// Whether `pg_trgm` is installed (`PostgreSQL` only).
    pub trigram_index: Option<bool>,
    /// Facet/histogram window (`PostgreSQL` only).
    pub facet_window_days: Option<u32>,
    /// Outbox rows not yet indexed.
    pub pending_updates: i64,
    /// Summary of the last indexer error (details are only logged).
    pub last_error: Option<&'static str>,
    /// Fields per index.
    pub indices: BTreeMap<&'static str, Vec<FieldInfo>>,
}

/// Parses, types and runs searches against the configured backend.
#[derive(Debug)]
pub struct SearchService {
    backend: Arc<dyn SearchBackend>,
    pool: PgPool,
    status: Arc<IndexerStatus>,
}

const DEFAULT_LIMIT: u32 = 25;
const MAX_LIMIT: u32 = 100;
const DEFAULT_FACET_SIZE: u32 = 10;
const MAX_FACET_SIZE: u32 = 50;
const MAX_FACET_FIELDS: usize = 5;

fn in_range(
    param: &'static str,
    value: Option<u32>,
    default: u32,
    max: u32,
) -> Result<u32, SearchError> {
    let v = value.unwrap_or(default);
    if (1..=max).contains(&v) {
        Ok(v)
    } else {
        Err(SearchError::InvalidParam {
            param,
            message: format!("must be between 1 and {max}"),
        })
    }
}

impl SearchService {
    /// A service over `backend`, reading health from `status`.
    pub fn new(backend: Arc<dyn SearchBackend>, pool: PgPool, status: Arc<IndexerStatus>) -> Self {
        Self {
            backend,
            pool,
            status,
        }
    }

    fn typed(&self, index: SearchIndex, q: &str) -> Result<TypedQuery, SearchError> {
        let parsed = parse(q)?;
        let backend = &self.backend;
        type_query(
            index,
            &parsed,
            &|op: Operator| backend.supports(op),
            OffsetDateTime::now_utc(),
        )
    }

    /// One page of hits for `q`, newest first.
    ///
    /// # Errors
    ///
    /// Query, parameter (`limit` 1..=100, `cursor`) and backend errors.
    pub async fn search(
        &self,
        index: SearchIndex,
        q: &str,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<SearchPage, SearchError> {
        let query = self.typed(index, q)?;
        let limit = in_range("limit", limit, DEFAULT_LIMIT, MAX_LIMIT)?;
        let after = cursor.map(Cursor::decode).transpose()?;
        self.backend
            .search(&SearchRequest {
                index,
                query,
                after,
                limit,
            })
            .await
    }

    /// Facet counts of `fields` (comma-separated, 1-5 facetable fields) over `q`.
    ///
    /// # Errors
    ///
    /// Query, parameter (`fields`, `size` 1..=50) and backend errors.
    pub async fn facets(
        &self,
        index: SearchIndex,
        q: &str,
        fields: &str,
        size: Option<u32>,
    ) -> Result<FacetResult, SearchError> {
        let query = self.typed(index, q)?;
        let names: Vec<&str> = fields
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if names.is_empty() || names.len() > MAX_FACET_FIELDS {
            return Err(SearchError::InvalidParam {
                param: "fields",
                message: format!("give 1 to {MAX_FACET_FIELDS} comma-separated fields"),
            });
        }
        let fields = names
            .into_iter()
            .map(|name| {
                resolve(index, name).filter(|f| f.facetable).ok_or_else(|| {
                    SearchError::InvalidParam {
                        param: "fields",
                        message: format!("field `{name}` is not facetable"),
                    }
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let size = in_range("size", size, DEFAULT_FACET_SIZE, MAX_FACET_SIZE)?;
        self.backend
            .facets(&FacetRequest {
                index,
                query,
                fields,
                size,
            })
            .await
    }

    /// Match counts over time (`interval`: `day` (default), `week` or `month`).
    ///
    /// # Errors
    ///
    /// Query, parameter (`interval`) and backend errors.
    pub async fn histogram(
        &self,
        index: SearchIndex,
        q: &str,
        interval: Option<&str>,
    ) -> Result<Histogram, SearchError> {
        let query = self.typed(index, q)?;
        let interval = match interval.unwrap_or("day") {
            "day" => Interval::Day,
            "week" => Interval::Week,
            "month" => Interval::Month,
            _ => {
                return Err(SearchError::InvalidParam {
                    param: "interval",
                    message: "must be `day`, `week` or `month`".into(),
                });
            }
        };
        self.backend
            .histogram(&HistogramRequest {
                index,
                query,
                interval,
            })
            .await
    }

    /// Backend, health and field registry.
    ///
    /// # Errors
    ///
    /// [`SearchError::Database`] when the state cannot be read.
    pub async fn capabilities(&self) -> Result<Capabilities, SearchError> {
        let reindex: Option<(Option<OffsetDateTime>, Option<OffsetDateTime>)> = sqlx::query_as(
            "SELECT reindex_requested_at, reindex_completed_at FROM search_state WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        let pending_updates: i64 = sqlx::query_scalar("SELECT count(*) FROM search_outbox")
            .fetch_one(&self.pool)
            .await?;
        let last_error = self.status.last_error();
        let reindexing = matches!(reindex, Some((Some(_), None)));
        let state = if last_error.is_some() {
            "degraded"
        } else if reindexing {
            "reindexing"
        } else {
            "ready"
        };
        let details = self.backend.details();
        let indices = SearchIndex::ALL
            .into_iter()
            .map(|index| {
                let mut fields: Vec<FieldInfo> =
                    static_fields(index).iter().map(FieldInfo::from).collect();
                if has_indicators(index) {
                    fields.extend(
                        IndicatorKind::ALL
                            .iter()
                            .map(|k| FieldInfo::from(&indicator_field(k))),
                    );
                }
                (index.as_str(), fields)
            })
            .collect();
        Ok(Capabilities {
            backend: self.backend.kind().as_str(),
            state,
            operators: Operators {
                fuzzy: self.backend.supports(Operator::Fuzzy),
                proximity: self.backend.supports(Operator::Proximity),
            },
            trigram_index: details.trigram_index,
            facet_window_days: details.facet_window_days,
            pending_updates,
            last_error,
            indices,
        })
    }

    /// Queue a full reindex of the active backend.
    ///
    /// # Errors
    ///
    /// [`SearchError::Database`] when the transaction fails.
    pub async fn request_reindex(&self) -> Result<i64, SearchError> {
        request_reindex(&self.pool, self.backend.kind()).await
    }
}
