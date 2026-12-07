//! What an `indicator` connector knows about one indicator, and how the
//! answers of a job become one report.

use serde::{Deserialize, Serialize};

use crate::report::{Classification, Confidence, Indicator, KvPair, Report, ReportBuilder, Ttp};

/// What a service knows about one indicator.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrichment {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    classification: Option<Classification>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    score: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    summary: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    fields: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    related: Vec<Indicator>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ttps: Vec<Ttp>,
}

impl Enrichment {
    /// An enrichment that says nothing yet.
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

/// One report from the `found` answers among `looked_up` indicators.
///
/// The verdict takes the worst classification, the highest score and low
/// confidence, with the labels; there is none when no answer has a
/// classification. Related indicators (by kind and value), techniques (by
/// id) and labels are unions in first-seen order. Each answer gets an
/// `intel` section with its summary and fields.
pub(crate) fn merge(
    builder: ReportBuilder,
    found: &[(Indicator, Enrichment)],
    looked_up: usize,
) -> Report {
    let mut builder = builder.summary(format!("{} of {looked_up} indicators known", found.len()));

    let worst = found
        .iter()
        .filter_map(|(_, e)| e.classification)
        .max_by_key(|c| c.severity());
    if let Some(classification) = worst {
        let score = found.iter().filter_map(|(_, e)| e.score).max();
        let mut labels: Vec<&str> = Vec::new();
        for label in found.iter().flat_map(|(_, e)| &e.labels) {
            if !labels.contains(&label.as_str()) {
                labels.push(label);
            }
        }
        builder = builder
            .verdict(classification, score, Some(Confidence::Low))
            .labels(labels);
    }

    let mut related: Vec<&Indicator> = Vec::new();
    for indicator in found.iter().flat_map(|(_, e)| &e.related) {
        if !related
            .iter()
            .any(|r| r.kind == indicator.kind && r.value == indicator.value)
        {
            related.push(indicator);
        }
    }
    for indicator in related {
        builder = builder.indicator(indicator.clone());
    }

    let mut ttps: Vec<&Ttp> = Vec::new();
    for ttp in found.iter().flat_map(|(_, e)| &e.ttps) {
        if !ttps.iter().any(|t| t.id == ttp.id) {
            ttps.push(ttp);
        }
    }
    for ttp in ttps {
        builder = builder.ttp(ttp.clone());
    }

    for (n, (indicator, enrichment)) in found.iter().enumerate() {
        let pairs: Vec<KvPair> = enrichment
            .summary
            .iter()
            .map(|summary| ("summary", summary.as_str()))
            .chain(
                enrichment
                    .fields
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str())),
            )
            .map(|(key, value)| KvPair {
                key: key.to_owned(),
                value: value.to_owned(),
                mono: false,
            })
            .collect();
        builder = builder.section(
            format!("indicator-{n}"),
            format!("{}: {}", indicator.kind, indicator.value),
            |s| {
                let s = s.topic("intel");
                if pairs.is_empty() { s } else { s.kv(pairs) }
            },
        );
    }
    builder.build()
}

#[cfg(test)]
mod tests {
    use super::{Enrichment, merge};
    use crate::report::{
        Block, Classification, Confidence, Indicator, IndicatorKind, ReportBuilder, Ttp,
    };

    #[test]
    fn answers_merge_into_one_report() {
        let domain = Indicator::new(IndicatorKind::NetworkDomain, "evil.example");
        let ip = Indicator::new(IndicatorKind::NetworkIpv4, "192.0.2.1");
        let resolved = Indicator::new(IndicatorKind::NetworkIpv4, "192.0.2.7");
        let found = [
            (
                domain,
                Enrichment::new()
                    .verdict(Classification::Suspicious, Some(90))
                    .summary("seen in phishing")
                    .label("phishing")
                    .field("first seen", "2024-01-01")
                    .related(resolved.clone())
                    .ttp(Ttp::new("T1566", "Phishing")),
            ),
            (
                ip,
                Enrichment::new()
                    .verdict(Classification::Malicious, Some(40))
                    .label("phishing")
                    .label("c2")
                    .related(resolved)
                    .ttp(Ttp::new("T1566", "Phishing")),
            ),
        ];
        let report = merge(ReportBuilder::new("intel", "1.0.0"), &found, 3);

        assert_eq!(report.summary.as_deref(), Some("2 of 3 indicators known"));
        let verdict = report.verdict.unwrap();
        assert_eq!(verdict.classification, Classification::Malicious);
        assert_eq!(verdict.score, Some(90));
        assert_eq!(verdict.confidence, Some(Confidence::Low));
        assert_eq!(verdict.labels, ["phishing", "c2"]);
        assert_eq!(report.indicators.len(), 1);
        assert_eq!(report.ttps.len(), 1);

        assert_eq!(report.sections.len(), 2);
        let first = &report.sections[0];
        assert_eq!(first.id, "indicator-0");
        assert_eq!(first.title, "network.domain: evil.example");
        assert_eq!(first.topic.as_deref(), Some("intel"));
        let [Block::Kv { pairs }] = first.blocks.as_slice() else {
            panic!("expected one kv block, got {:?}", first.blocks);
        };
        let pairs: Vec<_> = pairs
            .iter()
            .map(|p| (p.key.as_str(), p.value.as_str(), p.mono))
            .collect();
        assert_eq!(
            pairs,
            [
                ("summary", "seen in phishing", false),
                ("first seen", "2024-01-01", false)
            ]
        );
        let second = &report.sections[1];
        assert_eq!(second.id, "indicator-1");
        assert_eq!(second.topic.as_deref(), Some("intel"));
        assert!(second.blocks.is_empty());
    }

    #[test]
    fn no_classification_means_no_verdict() {
        let found = [(
            Indicator::new(IndicatorKind::NetworkDomain, "a.example"),
            Enrichment::new().label("parked").field("registrar", "x"),
        )];
        let report = merge(ReportBuilder::new("intel", "1.0.0"), &found, 1);
        assert!(report.verdict.is_none());
        assert_eq!(report.summary.as_deref(), Some("1 of 1 indicators known"));
    }
}
