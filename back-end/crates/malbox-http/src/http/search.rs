use std::str::FromStr;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use malbox_auth::Permission;
use malbox_search::hits::{FacetResult, Histogram, SearchPage};
use malbox_search::{Capabilities, SearchError, SearchIndex};
use serde::{Deserialize, Serialize};
use tracing::error;

use super::AppState;
use crate::http::auth::principal::Principal;
use crate::http::auth::routes::{Access, Routes};
use crate::http::{Result, error::Error};

/// OpenAPI operations of this module.
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(capabilities, reindex, search, facets, histogram),
    components(schemas(SearchIndex))
)]
pub(crate) struct ApiDoc;

pub(crate) fn routes() -> Routes {
    let read = Access::Permission(Permission::TaskRead);
    Routes::new()
        .get("/v1/search/capabilities", read, capabilities)
        .post(
            "/v1/search/reindex",
            Access::Permission(Permission::SearchAdmin),
            reindex,
        )
        .get("/v1/search/{index}", read, search)
        .get("/v1/search/{index}/facets", read, facets)
        .get("/v1/search/{index}/histogram", read, histogram)
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct SearchParams {
    /// Query in the Lucene-like search query language, such as
    /// `verdict:malicious AND type:executable*`. Empty or omitted matches
    /// everything (`*`). At most 4096 bytes, 256 predicates and 32 levels of
    /// nesting.
    q: Option<String>,
    /// `next_cursor` from the previous page. Send it with the same `q`.
    cursor: Option<String>,
    /// Results per page, 1 to 100. Defaults to 25.
    #[param(minimum = 1, maximum = 100)]
    limit: Option<u32>,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct FacetParams {
    /// Query whose matches are counted, in the search query language.
    /// Defaults to `*` (everything).
    q: Option<String>,
    /// One to five comma-separated facetable fields of the index, such as
    /// `plugin,verdict`. `GET /v1/search/capabilities` lists which fields are
    /// facetable.
    fields: String,
    /// Values returned per field, 1 to 50. Defaults to 10.
    #[param(minimum = 1, maximum = 50)]
    size: Option<u32>,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct HistogramParams {
    /// Query whose matches are counted, in the search query language.
    /// Defaults to `*` (everything).
    q: Option<String>,
    /// Bucket width: `day` (default), `week` or `month`.
    interval: Option<String>,
}

/// Body of a `202` reply to `POST /v1/search/reindex`.
#[derive(Serialize, utoipa::ToSchema)]
struct ReindexResponse {
    /// Position in the index update queue the rebuild is complete at, or `0`
    /// when nothing was queued.
    reindex_target_outbox_id: i64,
}

fn parse_index(raw: &str) -> Result<SearchIndex> {
    SearchIndex::from_str(raw).map_err(|_| Error::NotFound)
}

fn search_error(err: SearchError) -> Error {
    match err {
        SearchError::Query(e) => Error::unprocessable_entity([("q", e.to_string())]),
        SearchError::Unsupported(m) => Error::unprocessable_entity([("q", m)]),
        SearchError::InvalidParam { param, message } => {
            Error::unprocessable_entity([(param, message)])
        }
        SearchError::UnknownIndex(_) => Error::NotFound,
        SearchError::Backend(m) => {
            error!(error = %m, "search backend failed");
            Error::ServiceUnavailable("search backend unavailable".to_owned())
        }
        other => {
            error!(error = %other, "search failed");
            Error::Internal(other.to_string())
        }
    }
}

/// Get search capabilities
///
/// Returns the active search backend (`postgres` or `opensearch`), the index
/// state (`ready`, `reindexing` or `degraded`), which optional operators the
/// backend supports, how many changes wait to be indexed, and, for each
/// index, the fields you may search with their types and whether they are
/// facetable.
///
/// The field lists depend on your credential: without `task:all`, the
/// `samples` index omits `label`, `ttp` and the indicator fields, because
/// they merge reports from tasks you may not see.
#[utoipa::path(
    get,
    path = "/v1/search/capabilities",
    tag = "search",
    operation_id = "get_search_capabilities",
    responses(
        (status = 200, description = "Backend, index state and searchable fields.", body = Capabilities),
    )
)]
async fn capabilities(
    State(state): State<AppState>,
    principal: Principal,
) -> Result<Json<Capabilities>> {
    state
        .search
        .capabilities(&principal.viewer())
        .await
        .map(Json)
        .map_err(search_error)
}

/// Rebuild the search index
///
/// Queues a full rebuild of every search index on the active backend and
/// returns at once with `202 Accepted`. The background indexer does the
/// work: while it runs, `GET /v1/search/capabilities` reports `state:
/// reindexing` and searches may return incomplete results.
///
/// Queuing replaces any pending updates, so repeated requests queue a single
/// rebuild.
#[utoipa::path(
    post,
    path = "/v1/search/reindex",
    tag = "search",
    operation_id = "reindex_search",
    responses(
        (status = 202, description = "The rebuild is queued.", body = ReindexResponse),
    )
)]
async fn reindex(State(state): State<AppState>) -> Result<(StatusCode, Json<ReindexResponse>)> {
    let target = state.search.request_reindex().await.map_err(search_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(ReindexResponse {
            reindex_target_outbox_id: target,
        }),
    ))
}

/// Search an index
///
/// Returns one page of the matches of `q` in `{index}`, newest first. Each
/// item has the hit shape of the index searched: samples, tasks or results.
///
/// To page, pass the response's `next_cursor` as `cursor` with the same `q`;
/// `has_more` is `false` on the last page. `total` is exact up to 10,000 and
/// reads `{"value": 10000, "relation": "gte"}` above that.
///
/// Results only include tasks you can see, reports from those tasks, and
/// samples contained in those tasks; `task:all` sees every task. Sample
/// verdicts, scores and counts stay instance-wide once you can see a sample.
/// Without `task:all`, queries on the `samples` index cannot use `label`,
/// `ttp` or indicator fields (such as `network.domain`), and bare terms
/// search only the hashes there: search report content on the `results`
/// index instead.
///
/// Fuzzy (`~`) and proximity (`"a b"~n`) queries need the OpenSearch
/// backend; PostgreSQL rejects them with `422`.
#[utoipa::path(
    get,
    path = "/v1/search/{index}",
    tag = "search",
    operation_id = "search_index",
    params(
        ("index" = SearchIndex, Path, description = "Index to search: `samples`, `tasks` or `results`."),
        SearchParams,
    ),
    responses(
        (status = 200, description = "One page of hits.", body = SearchPage),
        (status = 400, description = "A query parameter is malformed, such as a non-numeric `limit`.", body = crate::http::openapi::ErrorBody),
        (status = 404, description = "Unknown `{index}`.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "The query does not parse, names an unknown field or one withheld from your credential, uses an operator the backend does not support, or `limit` or `cursor` is invalid. Errors are keyed by parameter (`q`, `limit`, `cursor`); syntax errors include the byte position.", body = crate::http::openapi::ValidationErrorBody),
        (status = 503, description = "The search backend is unreachable.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn search(
    State(state): State<AppState>,
    principal: Principal,
    Path(index): Path<String>,
    Query(p): Query<SearchParams>,
) -> Result<Json<SearchPage>> {
    let index = parse_index(&index)?;
    state
        .search
        .search(
            &principal.viewer(),
            index,
            p.q.as_deref().unwrap_or("*"),
            p.cursor.as_deref(),
            p.limit,
        )
        .await
        .map(Json)
        .map_err(search_error)
}

/// Count field values
///
/// Returns, for each requested field, its most common values among the
/// matches of `q` and how many matches have each, largest count first.
/// Facetable fields are marked `facetable` in `GET /v1/search/capabilities`.
///
/// On the PostgreSQL backend the counts only cover items created in the last
/// `window_days` days (`[search.postgres] facet_window_days`); on OpenSearch
/// they cover everything and `window_days` is `null`.
///
/// Visibility is the same as for search: only tasks you can see count, and
/// without `task:all` the indicator fields cannot be faceted on the
/// `samples` index; facet them on `results` instead.
#[utoipa::path(
    get,
    path = "/v1/search/{index}/facets",
    tag = "search",
    operation_id = "get_search_facets",
    params(
        ("index" = SearchIndex, Path, description = "Index to count in: `samples`, `tasks` or `results`."),
        FacetParams,
    ),
    responses(
        (status = 200, description = "Value counts per field.", body = FacetResult),
        (status = 400, description = "`fields` is missing, or a query parameter is malformed, such as a non-numeric `size`.", body = crate::http::openapi::ErrorBody),
        (status = 404, description = "Unknown `{index}`.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "The query is invalid (see search), `fields` names no field, more than five, an unknown or non-facetable field, or one withheld from your credential, or `size` is out of range. Errors are keyed by parameter (`q`, `fields`, `size`).", body = crate::http::openapi::ValidationErrorBody),
        (status = 503, description = "The search backend is unreachable.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn facets(
    State(state): State<AppState>,
    principal: Principal,
    Path(index): Path<String>,
    Query(p): Query<FacetParams>,
) -> Result<Json<FacetResult>> {
    let index = parse_index(&index)?;
    state
        .search
        .facets(
            &principal.viewer(),
            index,
            p.q.as_deref().unwrap_or("*"),
            &p.fields,
            p.size,
        )
        .await
        .map(Json)
        .map_err(search_error)
}

/// Count matches over time
///
/// Returns the number of matches of `q` per day, week or calendar month,
/// oldest first, by creation time. Buckets without matches are left out.
///
/// On the PostgreSQL backend the buckets only cover items created in the
/// last `window_days` days; on OpenSearch `window_days` is `null`. Visibility
/// is the same as for search.
#[utoipa::path(
    get,
    path = "/v1/search/{index}/histogram",
    tag = "search",
    operation_id = "get_search_histogram",
    params(
        ("index" = SearchIndex, Path, description = "Index to count in: `samples`, `tasks` or `results`."),
        HistogramParams,
    ),
    responses(
        (status = 200, description = "Match counts over time.", body = Histogram),
        (status = 400, description = "A query parameter is malformed.", body = crate::http::openapi::ErrorBody),
        (status = 404, description = "Unknown `{index}`.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "The query is invalid (see search), or `interval` is not `day`, `week` or `month`. Errors are keyed by parameter (`q`, `interval`).", body = crate::http::openapi::ValidationErrorBody),
        (status = 503, description = "The search backend is unreachable.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn histogram(
    State(state): State<AppState>,
    principal: Principal,
    Path(index): Path<String>,
    Query(p): Query<HistogramParams>,
) -> Result<Json<Histogram>> {
    let index = parse_index(&index)?;
    state
        .search
        .histogram(
            &principal.viewer(),
            index,
            p.q.as_deref().unwrap_or("*"),
            p.interval.as_deref(),
        )
        .await
        .map(Json)
        .map_err(search_error)
}
