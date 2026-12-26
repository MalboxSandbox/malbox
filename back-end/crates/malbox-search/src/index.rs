//! The searchable indices.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::SearchError;

/// A searchable index: `samples` (one entry per unique SHA-256, with
/// aggregated verdicts and indicators), `tasks` (one entry per task),
/// `results` (one entry per plugin report) or `indicators` (one entry per
/// indicator, with its stored enrichment).
#[non_exhaustive]
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    utoipa::ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum SearchIndex {
    /// Unique samples (files), with aggregated verdicts and indicators.
    Samples,
    /// Analysis tasks.
    Tasks,
    /// Individual plugin reports.
    Results,
    /// Indicators of compromise with their stored enrichment.
    Indicators,
}

impl SearchIndex {
    /// Every index.
    pub const ALL: [SearchIndex; 4] = [Self::Samples, Self::Tasks, Self::Results, Self::Indicators];

    /// URL / index-name form.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Samples => "samples",
            Self::Tasks => "tasks",
            Self::Results => "results",
            Self::Indicators => "indicators",
        }
    }
}

impl fmt::Display for SearchIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SearchIndex {
    type Err = SearchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|i| i.as_str() == s)
            .ok_or_else(|| SearchError::UnknownIndex(s.to_owned()))
    }
}
