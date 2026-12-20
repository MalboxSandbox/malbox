//! The search service used by the HTTP layer.

use std::collections::BTreeMap;
use std::sync::Arc;

use malbox_database::Viewer;
use malbox_plugin_core::report::IndicatorKind;
use serde::Serialize;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::backend::{FacetRequest, HistogramRequest, Interval, SearchBackend, SearchRequest};
use crate::cursor::Cursor;
use crate::error::SearchError;
use crate::fields::{FieldDef, has_indicators, indicator_field, resolve, static_fields, withheld};
use crate::hits::{FacetResult, Histogram, SearchPage};
use crate::index::SearchIndex;
use crate::indexer::{IndexerStatus, request_reindex};
use crate::query::{Operator, TypedQuery, parse, type_query};

/// Which optional query operators the backend supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Operators {
    /// Fuzzy terms (`term~2`). OpenSearch only.
    pub fuzzy: bool,
    /// Phrase proximity (`"a b"~3`). OpenSearch only.
    pub proximity: bool,
}

/// One searchable field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct FieldInfo {
    /// Field name as used in queries, such as `verdict` or `network.domain`.
    pub name: String,
    /// `keyword`, `text`, `integer`, `date`, `boolean` or `enum`.
    pub r#type: &'static str,
    /// Whether the field holds several values.
    pub multi: bool,
    /// Whether the field can be used in facets.
    pub facetable: bool,
    /// Whether the field is an indicator kind.
    pub indicator: bool,
    /// Allowed values of an `enum` field; `null` for other types.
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

/// The search backend, its index state, and the fields you may search.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct Capabilities {
    /// `postgres` or `opensearch`.
    pub backend: &'static str,
    /// `ready`; `reindexing` while a full reindex runs (results may be
    /// incomplete); `degraded` when the indexer's last attempt failed.
    pub state: &'static str,
    /// Optional query operators the backend supports.
    pub operators: Operators,
    /// PostgreSQL only: whether the `pg_trgm` extension is installed, which
    /// speeds up wildcard and regular-expression queries. `null` on
    /// OpenSearch.
    pub trigram_index: Option<bool>,
    /// PostgreSQL only: facet counts and histograms cover items created in
    /// this many recent days. `null` on OpenSearch.
    pub facet_window_days: Option<u32>,
    /// Number of changes waiting to be indexed.
    pub pending_updates: i64,
    /// Short category of the indexer's last error, such as `search backend
    /// unavailable`, or `null`. Details are only in the daemon log.
    // Details stay in the log: they can carry backend or database internals.
    pub last_error: Option<&'static str>,
    /// For each index (`samples`, `tasks`, `results`), the fields your
    /// credential may search. Without `task:all`, the `samples` list leaves
    /// out `label`, `ttp` and the indicator fields.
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

/// The fields of `index` that `viewer` may search.
fn field_infos(viewer: &Viewer, index: SearchIndex) -> Vec<FieldInfo> {
    let kinds: &[IndicatorKind] = if has_indicators(index) {
        IndicatorKind::ALL
    } else {
        &[]
    };
    let indicators = kinds.iter().map(indicator_field);
    static_fields(index)
        .iter()
        .cloned()
        .chain(indicators)
        .filter(|f| withheld(index, viewer, f).is_none())
        .map(|f| FieldInfo::from(&f))
        .collect()
}

/// The facetable fields named in `fields` (comma-separated, 1-5) that `viewer`
/// may facet on `index`.
fn facet_fields(
    viewer: &Viewer,
    index: SearchIndex,
    fields: &str,
) -> Result<Vec<FieldDef>, SearchError> {
    let invalid = |message| SearchError::InvalidParam {
        param: "fields",
        message,
    };
    let names: Vec<&str> = fields
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if names.is_empty() || names.len() > MAX_FACET_FIELDS {
        return Err(invalid(format!(
            "give 1 to {MAX_FACET_FIELDS} comma-separated fields"
        )));
    }
    names
        .into_iter()
        .map(|name| {
            let field = resolve(index, name)
                .ok_or_else(|| invalid(format!("field `{name}` is not facetable")))?;
            if let Some(message) = withheld(index, viewer, &field) {
                return Err(invalid(message));
            }
            if field.facetable {
                Ok(field)
            } else {
                Err(invalid(format!("field `{name}` is not facetable")))
            }
        })
        .collect()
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

    fn typed(
        &self,
        viewer: &Viewer,
        index: SearchIndex,
        q: &str,
    ) -> Result<TypedQuery, SearchError> {
        let parsed = parse(q)?;
        let backend = &self.backend;
        type_query(
            index,
            viewer,
            &parsed,
            &|op: Operator| backend.supports(op),
            OffsetDateTime::now_utc(),
        )
    }

    /// `q` restricted to the documents `viewer` may see. Every query that
    /// reaches a backend goes through here.
    fn scoped(
        &self,
        viewer: &Viewer,
        index: SearchIndex,
        q: &str,
    ) -> Result<TypedQuery, SearchError> {
        Ok(TypedQuery::And(vec![
            TypedQuery::Visible(viewer.clone()),
            self.typed(viewer, index, q)?,
        ]))
    }

    /// One page of the hits for `q` that `viewer` may see, newest first.
    ///
    /// # Errors
    ///
    /// Query, parameter (`limit` 1..=100, `cursor`) and backend errors.
    pub async fn search(
        &self,
        viewer: &Viewer,
        index: SearchIndex,
        q: &str,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<SearchPage, SearchError> {
        let query = self.scoped(viewer, index, q)?;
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

    /// Facet counts of `fields` (comma-separated, 1-5 facetable fields) over the
    /// matches of `q` that `viewer` may see.
    ///
    /// # Errors
    ///
    /// Query, parameter (`fields`, `size` 1..=50) and backend errors.
    pub async fn facets(
        &self,
        viewer: &Viewer,
        index: SearchIndex,
        q: &str,
        fields: &str,
        size: Option<u32>,
    ) -> Result<FacetResult, SearchError> {
        let query = self.scoped(viewer, index, q)?;
        let fields = facet_fields(viewer, index, fields)?;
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

    /// Counts over time of the matches `viewer` may see (`interval`: `day`
    /// (default), `week` or `month`).
    ///
    /// # Errors
    ///
    /// Query, parameter (`interval`) and backend errors.
    pub async fn histogram(
        &self,
        viewer: &Viewer,
        index: SearchIndex,
        q: &str,
        interval: Option<&str>,
    ) -> Result<Histogram, SearchError> {
        let query = self.scoped(viewer, index, q)?;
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

    /// Backend, health and the fields `viewer` may search.
    ///
    /// # Errors
    ///
    /// [`SearchError::Database`] when the state cannot be read.
    pub async fn capabilities(&self, viewer: &Viewer) -> Result<Capabilities, SearchError> {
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
            .map(|index| (index.as_str(), field_infos(viewer, index)))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn fields_error(r: Result<Vec<FieldDef>, SearchError>) -> String {
        match r {
            Err(SearchError::InvalidParam {
                param: "fields",
                message,
            }) => message,
            other => panic!("expected invalid fields, got {other:?}"),
        }
    }

    #[test]
    fn sample_indicator_facets_need_every_task() {
        let user = Viewer::User(uuid::Uuid::nil());
        assert_eq!(
            fields_error(facet_fields(
                &user,
                SearchIndex::Samples,
                "verdict,network.domain"
            )),
            "`network.domain` searches report content; search it on the results index"
        );
        let all = facet_fields(&Viewer::All, SearchIndex::Samples, "verdict,network.domain")
            .expect("admin facets");
        assert_eq!(all.len(), 2);
        assert!(facet_fields(&user, SearchIndex::Results, "network.domain,label").is_ok());
    }

    #[test]
    fn sample_capabilities_list_report_content_only_for_all() {
        let user = Viewer::User(uuid::Uuid::nil());
        let names = |viewer| {
            field_infos(viewer, SearchIndex::Samples)
                .into_iter()
                .map(|f| f.name)
                .collect::<Vec<_>>()
        };
        let all = names(&Viewer::All);
        assert!(all.iter().any(|n| n == "label") && all.iter().any(|n| n == "network.domain"));
        let user_names = names(&user);
        assert!(
            user_names
                .iter()
                .all(|n| n != "label" && n != "ttp" && !n.contains('.'))
        );
        assert!(user_names.iter().any(|n| n == "sha256"));
        assert_eq!(
            field_infos(&user, SearchIndex::Results).len(),
            field_infos(&Viewer::All, SearchIndex::Results).len()
        );
    }
}
