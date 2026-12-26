//! Search hits and response shapes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// A sample in search results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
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
    /// libmagic file type description.
    pub magic: String,
    /// File type of the latest artifact with this hash, such as
    /// `executable/windows/pe32`.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// When the sample was first stored (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    /// Sample verdict over all its reports: `clean`, `unknown`, `suspicious`
    /// or `malicious`. Instance-wide, including tasks you can't see.
    pub verdict: Option<String>,
    /// Sample score over all its reports. Instance-wide.
    pub score: Option<i16>,
    /// Number of tasks that analysed this sample.
    pub task_count: i32,
    /// Number of indicators over all reports.
    pub indicator_count: i32,
    /// Plugins that reported on this sample.
    pub plugins: Vec<String>,
}

/// A task in search results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct TaskHit {
    /// Task id.
    pub id: i64,
    /// Task status: `pending`, `running`, `completed`, `failed` or `canceled`.
    pub status: String,
    /// Submitted target (file name or URL).
    pub target: String,
    /// Requested detonation platform: `windows`, `linux` or `null`.
    pub platform: Option<String>,
    /// Task owner, as recorded on the task.
    pub owner: Option<String>,
    /// Task tags.
    pub tags: Vec<String>,
    /// When the task was created (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    /// When the task completed (RFC 3339), or `null`.
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed: Option<OffsetDateTime>,
    /// Task verdict: `clean`, `unknown`, `suspicious` or `malicious`.
    pub verdict: Option<String>,
    /// Task score.
    pub score: Option<i16>,
    /// SHA-256 of the submitted sample.
    pub sha256: Option<String>,
    /// The task completed as partial: some analysis failed or was skipped.
    pub partial: bool,
    /// Number of failed jobs.
    pub error_count: i32,
    /// Number of analysed artifacts.
    pub artifact_count: i32,
}

/// One indicator of a result hit, as the plugin reported it (not normalized).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct IndicatorRef {
    /// Dotted indicator kind, such as `network.domain`.
    pub kind: String,
    /// Indicator value.
    pub value: String,
}

/// A plugin report in search results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ResultHit {
    /// Report ID.
    pub id: i64,
    /// Task ID.
    pub task_id: i64,
    /// ID of the analysed artifact.
    pub artifact_id: i64,
    /// SHA-256 of the analysed artifact.
    pub sha256: String,
    /// File type of the analysed artifact.
    #[serde(rename = "type")]
    pub kind: String,
    /// Plugin name.
    pub plugin: String,
    /// Plugin version.
    pub plugin_version: String,
    /// Report verdict: `clean`, `unknown`, `suspicious` or `malicious`.
    pub verdict: Option<String>,
    /// Report score.
    pub score: Option<i16>,
    /// Report confidence: `low`, `medium` or `high`.
    pub confidence: Option<String>,
    /// Report labels.
    pub labels: Vec<String>,
    /// Report summary.
    pub summary: Option<String>,
    /// MITRE ATT&CK technique IDs, uppercased.
    pub ttps: Vec<String>,
    /// `static` (host plugin) or `dynamic` (detonation).
    pub source: String,
    /// When the report was stored (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    /// Total number of indicators.
    pub indicator_count: i32,
    /// The first indicators (at most 50).
    pub indicators: Vec<IndicatorRef>,
}

/// An indicator in search results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct IndicatorHit {
    /// Indicator id.
    pub id: i64,
    /// Dotted indicator kind, such as `network.domain`.
    pub kind: String,
    /// Canonical indicator value.
    pub value: String,
    /// Worst classification of the stored found answers: `clean`,
    /// `unknown`, `suspicious` or `malicious`.
    pub verdict: Option<String>,
    /// Highest score of the stored found answers.
    pub score: Option<i16>,
    /// Labels of the stored answers.
    pub labels: Vec<String>,
    /// Indicator connectors with a found answer, by name.
    pub connectors: Vec<String>,
    /// Number of reports it was seen in. Instance-wide.
    pub sightings: i64,
    /// First sighting (RFC 3339), or `null`.
    #[serde(with = "time::serde::rfc3339::option")]
    pub first_seen: Option<OffsetDateTime>,
    /// Latest sighting (RFC 3339), or `null`.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_seen: Option<OffsetDateTime>,
    /// When the indicator was first stored (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
}

/// One search hit; its shape depends on the index searched.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(untagged)]
pub enum Hit {
    /// From the samples index.
    Sample(SampleHit),
    /// From the tasks index.
    Task(TaskHit),
    /// From the results index.
    Result(ResultHit),
    /// From the indicators index.
    Indicator(IndicatorHit),
}

impl Hit {
    /// The entity id.
    pub fn id(&self) -> i64 {
        match self {
            Self::Sample(h) => h.id,
            Self::Task(h) => h.id,
            Self::Result(h) => h.id,
            Self::Indicator(h) => h.id,
        }
    }
}

/// Number of matching documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Total {
    /// The count, capped at 10000.
    pub value: u64,
    /// `eq` when `value` is exact, `gte` when it is capped.
    pub relation: &'static str,
}

/// One page of search results.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct SearchPage {
    /// Hits, newest first. Each item is a sample, task or result hit,
    /// matching the index searched.
    pub items: Vec<Hit>,
    /// Pass as `cursor`, with the same `q`, to get the next page; `null` on
    /// the last page.
    pub next_cursor: Option<String>,
    /// Whether more results follow.
    pub has_more: bool,
    /// Total number of matches.
    pub total: Total,
}

/// One facet value and its document count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct FacetBucket {
    /// The field value.
    pub value: String,
    /// Number of matching documents.
    pub count: u64,
}

/// Facet counts per requested field.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct FacetResult {
    /// Buckets per requested field name, largest count first.
    pub facets: BTreeMap<String, Vec<FacetBucket>>,
    /// On the PostgreSQL backend, the counts only cover items created in
    /// this many recent days. `null` on OpenSearch.
    pub window_days: Option<u32>,
}

/// One histogram bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct HistogramBucket {
    /// Bucket start, in UTC (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub start: OffsetDateTime,
    /// Number of matching documents.
    pub count: u64,
}

/// Matches over time.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct Histogram {
    /// `day`, `week` or `month`.
    pub interval: &'static str,
    /// Non-empty buckets, oldest first; empty buckets are left out.
    pub buckets: Vec<HistogramBucket>,
    /// On the PostgreSQL backend, the buckets only cover items created in
    /// this many recent days. `null` on OpenSearch.
    pub window_days: Option<u32>,
}
