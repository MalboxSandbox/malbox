//! Search hits and response shapes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// A sample in search results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleHit {
    /// Sample id.
    pub id: i64,
    /// SHA-256 digest.
    pub sha256: String,
    /// SHA-1 digest.
    pub sha1: String,
    /// MD5 digest.
    pub md5: String,
    /// SHA-512 digest.
    pub sha512: String,
    /// ssdeep fuzzy hash (`blocksize:hash1:hash2`).
    pub ssdeep: String,
    /// Size in bytes.
    pub size: i64,
    /// libmagic description.
    pub magic: String,
    /// Artifact type of the latest analysis.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// First seen.
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    /// Aggregate verdict.
    pub verdict: Option<String>,
    /// Aggregate score.
    pub score: Option<i16>,
    /// Number of tasks that analysed this sample.
    pub task_count: i32,
    /// Number of indicators over all reports.
    pub indicator_count: i32,
    /// Plugins that reported on this sample.
    pub plugins: Vec<String>,
}

/// A task in search results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskHit {
    /// Task id.
    pub id: i64,
    /// Task state.
    pub status: String,
    /// Submitted target (file name or URL).
    pub target: String,
    /// Requested detonation platform.
    pub platform: Option<String>,
    /// Submitter.
    pub owner: Option<String>,
    /// Tags.
    pub tags: Vec<String>,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    /// Completion time.
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed: Option<OffsetDateTime>,
    /// Task verdict.
    pub verdict: Option<String>,
    /// Task score.
    pub score: Option<i16>,
    /// Root sample SHA-256.
    pub sha256: Option<String>,
    /// Some analysis failed or was skipped.
    pub partial: bool,
    /// Failed jobs.
    pub error_count: i32,
    /// Analysed artifacts.
    pub artifact_count: i32,
}

/// One indicator of a result hit, as reported (not normalized).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndicatorRef {
    /// Dotted indicator kind.
    pub kind: String,
    /// Value.
    pub value: String,
}

/// A plugin report in search results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultHit {
    /// Report id.
    pub id: i64,
    /// Task id.
    pub task_id: i64,
    /// Artifact id.
    pub artifact_id: i64,
    /// Artifact SHA-256.
    pub sha256: String,
    /// Artifact type.
    #[serde(rename = "type")]
    pub kind: String,
    /// Plugin name.
    pub plugin: String,
    /// Plugin version.
    pub plugin_version: String,
    /// Report verdict.
    pub verdict: Option<String>,
    /// Report score.
    pub score: Option<i16>,
    /// Report confidence.
    pub confidence: Option<String>,
    /// Labels.
    pub labels: Vec<String>,
    /// Summary text.
    pub summary: Option<String>,
    /// ATT&CK technique ids, uppercased.
    pub ttps: Vec<String>,
    /// `static` (host plugin) or `dynamic` (detonation).
    pub source: String,
    /// Report time.
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    /// Total number of indicators.
    pub indicator_count: i32,
    /// The first indicators (at most 50).
    pub indicators: Vec<IndicatorRef>,
}

/// Any hit.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Hit {
    /// From the samples index.
    Sample(SampleHit),
    /// From the tasks index.
    Task(TaskHit),
    /// From the results index.
    Result(ResultHit),
}

impl Hit {
    /// The entity id.
    pub fn id(&self) -> i64 {
        match self {
            Self::Sample(h) => h.id,
            Self::Task(h) => h.id,
            Self::Result(h) => h.id,
        }
    }
}

/// Number of matching documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Total {
    /// The count, capped at 10000.
    pub value: u64,
    /// `eq` when exact, `gte` when capped.
    pub relation: &'static str,
}

/// One page of search results.
#[derive(Debug, Clone, Serialize)]
pub struct SearchPage {
    /// Hits, newest first.
    pub items: Vec<Hit>,
    /// Cursor for the next page.
    pub next_cursor: Option<String>,
    /// More results follow.
    pub has_more: bool,
    /// Total matches.
    pub total: Total,
}

/// One facet value and its document count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FacetBucket {
    /// The value.
    pub value: String,
    /// Matching documents.
    pub count: u64,
}

/// Facet counts per requested field.
#[derive(Debug, Clone, Serialize)]
pub struct FacetResult {
    /// Buckets per field name, largest first.
    pub facets: BTreeMap<String, Vec<FacetBucket>>,
    /// Counts only cover this many recent days, when limited.
    pub window_days: Option<u32>,
}

/// One histogram bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HistogramBucket {
    /// Bucket start (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub start: OffsetDateTime,
    /// Matching documents.
    pub count: u64,
}

/// Matches over time.
#[derive(Debug, Clone, Serialize)]
pub struct Histogram {
    /// `day`, `week` or `month`.
    pub interval: &'static str,
    /// Non-empty buckets, oldest first.
    pub buckets: Vec<HistogramBucket>,
    /// Buckets only cover this many recent days, when limited.
    pub window_days: Option<u32>,
}
