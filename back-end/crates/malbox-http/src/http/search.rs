use std::str::FromStr;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
};
use malbox_search::hits::{FacetResult, Histogram, SearchPage};
use malbox_search::{Capabilities, SearchError, SearchIndex};
use serde::Deserialize;
use tracing::error;

use super::AppState;
use crate::http::{Result, error::Error};

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/search/capabilities", get(capabilities))
        .route("/v1/search/reindex", post(reindex))
        .route("/v1/search/{index}", get(search))
        .route("/v1/search/{index}/facets", get(facets))
        .route("/v1/search/{index}/histogram", get(histogram))
}

#[derive(Deserialize)]
struct SearchParams {
    q: Option<String>,
    cursor: Option<String>,
    limit: Option<u32>,
}

#[derive(Deserialize)]
struct FacetParams {
    q: Option<String>,
    fields: String,
    size: Option<u32>,
}

#[derive(Deserialize)]
struct HistogramParams {
    q: Option<String>,
    interval: Option<String>,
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

async fn capabilities(State(state): State<AppState>) -> Result<Json<Capabilities>> {
    state
        .search
        .capabilities()
        .await
        .map(Json)
        .map_err(search_error)
}

async fn reindex(State(state): State<AppState>) -> Result<(StatusCode, Json<serde_json::Value>)> {
    let target = state.search.request_reindex().await.map_err(search_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "reindex_target_outbox_id": target })),
    ))
}

async fn search(
    State(state): State<AppState>,
    Path(index): Path<String>,
    Query(p): Query<SearchParams>,
) -> Result<Json<SearchPage>> {
    let index = parse_index(&index)?;
    state
        .search
        .search(
            index,
            p.q.as_deref().unwrap_or("*"),
            p.cursor.as_deref(),
            p.limit,
        )
        .await
        .map(Json)
        .map_err(search_error)
}

async fn facets(
    State(state): State<AppState>,
    Path(index): Path<String>,
    Query(p): Query<FacetParams>,
) -> Result<Json<FacetResult>> {
    let index = parse_index(&index)?;
    state
        .search
        .facets(index, p.q.as_deref().unwrap_or("*"), &p.fields, p.size)
        .await
        .map(Json)
        .map_err(search_error)
}

async fn histogram(
    State(state): State<AppState>,
    Path(index): Path<String>,
    Query(p): Query<HistogramParams>,
) -> Result<Json<Histogram>> {
    let index = parse_index(&index)?;
    state
        .search
        .histogram(index, p.q.as_deref().unwrap_or("*"), p.interval.as_deref())
        .await
        .map(Json)
        .map_err(search_error)
}
