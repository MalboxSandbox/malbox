//! What an `indicator` connector knows about one indicator, and the answers
//! it returns for a batch.

use serde::{Deserialize, Serialize};

use crate::report::{Classification, Indicator, Ttp};

/// What a service knows about one indicator.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrichment {
    /// The service's classification of the indicator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<Classification>,
    /// The service's score (0-100); larger values are read as 100.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "clamped_score"
    )]
    pub score: Option<u8>,
    /// One line on what the service knows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Labels (families, tags).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// Key/values shown in the indicator's section, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<(String, String)>,
    /// Indicators the service relates to this one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<Indicator>,
    /// Techniques the service associates with the indicator.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ttps: Vec<Ttp>,
}

/// A score, read as at most 100: the answers come from plugins.
fn clamped_score<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u8>, D::Error> {
    Option::<u8>::deserialize(d).map(|score| score.map(|s| s.min(100)))
}

impl Enrichment {
    /// An enrichment that says nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The service's classification of the indicator, and its score (0-100).
    #[must_use]
    pub fn verdict(mut self, classification: Classification, score: Option<u8>) -> Self {
        self.classification = Some(classification);
        self.score = score.map(|s| s.min(100));
        self
    }

    /// One line on what the service knows.
    #[must_use]
    pub fn summary(mut self, text: impl Into<String>) -> Self {
        self.summary = Some(text.into());
        self
    }

    /// A label (family, tag) for the report's verdict.
    #[must_use]
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.labels.push(label.into());
        self
    }

    /// A key/value shown in the indicator's section, in call order.
    #[must_use]
    pub fn field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.push((key.into(), value.into()));
        self
    }

    /// An indicator the service relates to this one (a resolved address, a
    /// sample hash), added to the report's indicators.
    #[must_use]
    pub fn related(mut self, indicator: Indicator) -> Self {
        self.related.push(indicator);
        self
    }

    /// A technique the service associates with the indicator.
    #[must_use]
    pub fn ttp(mut self, ttp: Ttp) -> Self {
        self.ttps.push(ttp);
        self
    }
}

/// Everything an `indicator` connector answers for one batch (`answers` outcome JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answers {
    /// One answer per looked-up indicator, in batch order.
    pub answers: Vec<IndicatorAnswer>,
    /// Set when the connector stopped early on a transient failure; unanswered
    /// indicators are asked again after `after_secs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry: Option<AnswerRetry>,
}

/// The answer for one indicator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndicatorAnswer {
    /// The indicator asked about, as given in the batch.
    pub indicator: Indicator,
    /// What the service answered.
    #[serde(flatten)]
    pub answer: Answer,
}

/// What a service answered for one indicator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[expect(
    clippy::exhaustive_enums,
    reason = "the host stores each status; a new one is a contract change"
)]
pub enum Answer {
    /// The service knows the indicator.
    Found {
        /// What it knows.
        enrichment: Enrichment,
    },
    /// The service does not know the indicator.
    NotFound,
    /// The lookup of this indicator failed.
    Failed {
        /// Why.
        error: String,
    },
}

/// A request to ask the unanswered indicators again later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerRetry {
    /// Seconds to wait before asking again.
    pub after_secs: u32,
    /// Why the connector stopped.
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::{Answer, AnswerRetry, Answers, Enrichment, IndicatorAnswer};
    use crate::report::{Classification, Indicator, IndicatorKind};

    #[test]
    fn answers_round_trip() {
        let answers = Answers {
            answers: vec![
                IndicatorAnswer {
                    indicator: Indicator::new(IndicatorKind::NetworkDomain, "evil.example"),
                    answer: Answer::Found {
                        enrichment: Enrichment::new()
                            .verdict(Classification::Malicious, Some(80))
                            .label("c2"),
                    },
                },
                IndicatorAnswer {
                    indicator: Indicator::new(IndicatorKind::NetworkDomain, "a.example"),
                    answer: Answer::NotFound,
                },
                IndicatorAnswer {
                    indicator: Indicator::new(IndicatorKind::NetworkDomain, "b.example"),
                    answer: Answer::Failed {
                        error: "boom".into(),
                    },
                },
            ],
            retry: Some(AnswerRetry {
                after_secs: 5,
                reason: "rate limited".into(),
            }),
        };
        let json = serde_json::to_value(&answers).unwrap();
        assert_eq!(json["answers"][0]["status"], "found");
        assert_eq!(json["answers"][0]["indicator"]["value"], "evil.example");
        assert_eq!(
            json["answers"][0]["enrichment"]["classification"],
            "malicious"
        );
        assert_eq!(json["answers"][1]["status"], "not_found");
        assert_eq!(json["answers"][2]["error"], "boom");
        assert_eq!(json["retry"]["after_secs"], 5);
        let back: Answers = serde_json::from_value(json).unwrap();
        assert_eq!(back, answers);
    }

    #[test]
    fn scores_above_100_read_as_100() {
        let read = |json| serde_json::from_value::<Enrichment>(json).unwrap().score;
        assert_eq!(read(serde_json::json!({"score": 255})), Some(100));
        assert_eq!(read(serde_json::json!({"score": 42})), Some(42));
        assert_eq!(read(serde_json::json!({})), None);
    }
}
