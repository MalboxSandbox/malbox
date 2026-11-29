//! The search backend abstraction.

use std::collections::BTreeMap;

use async_trait::async_trait;
use malbox_config::SearchBackendKind;
use sqlx::PgConnection;

use crate::cursor::Cursor;
use crate::error::SearchError;
use crate::fields::FieldDef;
use crate::hits::{FacetResult, Histogram, SearchPage};
use crate::index::SearchIndex;
use crate::query::{Operator, TypedQuery};

/// Entity ids drained from the outbox, per index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Batch {
    /// Entities to (re)index.
    pub upserts: BTreeMap<SearchIndex, Vec<i64>>,
    /// Entities to remove.
    pub deletes: BTreeMap<SearchIndex, Vec<i64>>,
}

/// A page request.
#[derive(Debug, Clone)]
pub struct SearchRequest {
    /// Index to search.
    pub index: SearchIndex,
    /// Typed query.
    pub query: TypedQuery,
    /// Continue after this position.
    pub after: Option<Cursor>,
    /// Page size.
    pub limit: u32,
}

/// A facet-count request.
#[derive(Debug, Clone)]
pub struct FacetRequest {
    /// Index to search.
    pub index: SearchIndex,
    /// Typed query.
    pub query: TypedQuery,
    /// Facetable fields to count.
    pub fields: Vec<FieldDef>,
    /// Buckets per field.
    pub size: u32,
}

/// Histogram bucket width.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interval {
    /// One day.
    Day,
    /// One week.
    Week,
    /// One calendar month.
    Month,
}

impl Interval {
    /// `day`, `week` or `month`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
        }
    }
}

/// A histogram request.
#[derive(Debug, Clone)]
pub struct HistogramRequest {
    /// Index to search.
    pub index: SearchIndex,
    /// Typed query.
    pub query: TypedQuery,
    /// Bucket width.
    pub interval: Interval,
}

/// Backend-specific facts reported by the capabilities endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BackendDetails {
    /// Whether `pg_trgm` is installed (`PostgreSQL` only).
    pub trigram_index: Option<bool>,
    /// Facet/histogram window (`PostgreSQL` only).
    pub facet_window_days: Option<u32>,
}

/// A search engine holding derived indices.
#[async_trait]
pub trait SearchBackend: Send + Sync + std::fmt::Debug {
    /// Which backend this is.
    fn kind(&self) -> SearchBackendKind;

    /// Whether the backend implements `op`.
    fn supports(&self, op: Operator) -> bool;

    /// Prepare the backend (create indices, probe extensions).
    ///
    /// Returns `true` when it created index storage that is therefore empty
    /// and needs a full reindex.
    ///
    /// # Errors
    ///
    /// [`SearchError::Backend`] or [`SearchError::Database`] when unreachable.
    async fn ensure_ready(&self) -> Result<bool, SearchError>;

    /// Drop all indexed data before a full rebuild.
    ///
    /// # Errors
    ///
    /// [`SearchError::Backend`] or [`SearchError::Database`] on failure.
    async fn reset(&self) -> Result<(), SearchError>;

    /// Apply a batch of changes; `conn` is the outbox transaction.
    ///
    /// # Errors
    ///
    /// Any failure; the caller rolls the outbox rows back.
    async fn apply(&self, conn: &mut PgConnection, batch: &Batch) -> Result<(), SearchError>;

    /// Run a search.
    ///
    /// # Errors
    ///
    /// [`SearchError::Backend`] or [`SearchError::Database`] on failure.
    async fn search(&self, req: &SearchRequest) -> Result<SearchPage, SearchError>;

    /// Count facet values.
    ///
    /// # Errors
    ///
    /// [`SearchError::Backend`] or [`SearchError::Database`] on failure.
    async fn facets(&self, req: &FacetRequest) -> Result<FacetResult, SearchError>;

    /// Count matches over time.
    ///
    /// # Errors
    ///
    /// [`SearchError::Backend`] or [`SearchError::Database`] on failure.
    async fn histogram(&self, req: &HistogramRequest) -> Result<Histogram, SearchError>;

    /// Backend-specific facts.
    fn details(&self) -> BackendDetails;
}
