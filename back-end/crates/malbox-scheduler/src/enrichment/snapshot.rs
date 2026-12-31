//! The report an indicator connector's job writes: a snapshot of the stored
//! answers at task time, never rewritten later.

use malbox_plugin_core::report::{
    Confidence, Enrichment, Gap, GapCode, Indicator, KvPair, Report, ReportBuilder, Ttp,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// A found answer as the snapshot shows it.
pub(crate) struct Known<'a> {
    pub(crate) indicator: &'a Indicator,
    pub(crate) enrichment: &'a Enrichment,
    /// When the answer was fetched.
    pub(crate) fetched_on: OffsetDateTime,
}

/// One report from the `known` answers among `looked_up` indicators, with a
/// gap for the `failed` ones the connector could not answer.
///
/// The verdict takes the worst classification, the highest score and low
/// confidence, with the labels; there is none when no answer has a
/// classification. Techniques (by id) and labels are unions in first-seen
/// order. Each answer gets an `intel` section with its summary, fields,
/// related indicators and fetch time.
///
/// Related indicators are never report indicators: those are sightings of
/// the task, and the input of later indicator connectors, so a relation
/// would look up an indicator the task never contained.
pub(crate) fn snapshot_report(
    name: &str,
    version: &str,
    known: &[Known<'_>],
    looked_up: usize,
    failed: usize,
) -> Report {
    let mut builder = ReportBuilder::new(name, version)
        .summary(format!("{} of {looked_up} indicators known", known.len()));
    if failed > 0 {
        builder = builder.gap(
            Gap::new(
                GapCode::ToolFailed,
                format!("The lookup of {failed} of {looked_up} indicators failed"),
            )
            .count(u64::try_from(failed).unwrap_or(u64::MAX)),
        );
    }

    let worst = known
        .iter()
        .filter_map(|k| k.enrichment.classification)
        .max_by_key(|c| c.severity());
    if let Some(classification) = worst {
        let score = known.iter().filter_map(|k| k.enrichment.score).max();
        let mut labels: Vec<&str> = Vec::new();
        for label in known.iter().flat_map(|k| &k.enrichment.labels) {
            if !labels.contains(&label.as_str()) {
                labels.push(label);
            }
        }
        builder = builder
            .verdict(classification, score, Some(Confidence::Low))
            .labels(labels);
    }

    let mut ttps: Vec<&Ttp> = Vec::new();
    for ttp in known.iter().flat_map(|k| &k.enrichment.ttps) {
        if !ttps.iter().any(|t| t.id == ttp.id) {
            ttps.push(ttp);
        }
    }
    for ttp in ttps {
        builder = builder.ttp(ttp.clone());
    }

    for (n, k) in known.iter().enumerate() {
        let fetched = k
            .fetched_on
            .format(&Rfc3339)
            .unwrap_or_else(|_| k.fetched_on.to_string());
        let related: Vec<String> = k.enrichment.related.iter().map(related_line).collect();
        let pairs: Vec<KvPair> = k
            .enrichment
            .summary
            .iter()
            .map(|summary| ("summary", summary.as_str()))
            .chain(
                k.enrichment
                    .fields
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.as_str())),
            )
            .chain(related.iter().map(|line| ("related", line.as_str())))
            .chain(std::iter::once(("fetched", fetched.as_str())))
            .map(|(key, value)| KvPair {
                key: key.to_owned(),
                value: value.to_owned(),
                mono: false,
            })
            .collect();
        builder = builder.section(
            format!("indicator-{n}"),
            format!("{}: {}", k.indicator.kind, k.indicator.value),
            |s| s.topic("intel").kv(pairs),
        );
    }
    builder.build()
}

/// `kind: value`, with the connector's context in parentheses.
fn related_line(indicator: &Indicator) -> String {
    match &indicator.context {
        Some(context) => format!("{}: {} ({context})", indicator.kind, indicator.value),
        None => format!("{}: {}", indicator.kind, indicator.value),
    }
}

#[cfg(test)]
mod tests {
    use super::{Known, snapshot_report};
    use malbox_plugin_core::report::{
        Block, Classification, Confidence, Enrichment, Indicator, IndicatorKind, Ttp,
    };
    use time::OffsetDateTime;

    #[test]
    fn answers_merge_into_one_report() {
        let domain = Indicator::new(IndicatorKind::NetworkDomain, "evil.example");
        let ip = Indicator::new(IndicatorKind::NetworkIpv4, "192.0.2.1");
        let resolved = Indicator::new(IndicatorKind::NetworkIpv4, "192.0.2.7");
        let first = Enrichment::new()
            .verdict(Classification::Suspicious, Some(90))
            .summary("seen in phishing")
            .label("phishing")
            .field("first seen", "2024-01-01")
            .related(resolved.clone())
            .ttp(Ttp::new("T1566", "Phishing"));
        let second = Enrichment::new()
            .verdict(Classification::Malicious, Some(40))
            .label("phishing")
            .label("c2")
            .related(resolved)
            .ttp(Ttp::new("T1566", "Phishing"));
        let fetched_on = OffsetDateTime::UNIX_EPOCH;
        let known = [
            Known {
                indicator: &domain,
                enrichment: &first,
                fetched_on,
            },
            Known {
                indicator: &ip,
                enrichment: &second,
                fetched_on,
            },
        ];
        let report = snapshot_report("intel", "1.0.0", &known, 3, 0);

        assert_eq!(report.plugin.id, "intel");
        assert_eq!(report.summary.as_deref(), Some("2 of 3 indicators known"));
        let verdict = report.verdict.unwrap();
        assert_eq!(verdict.classification, Classification::Malicious);
        assert_eq!(verdict.score, Some(90));
        assert_eq!(verdict.confidence, Some(Confidence::Low));
        assert_eq!(verdict.labels, ["phishing", "c2"]);
        assert!(
            report.indicators.is_empty(),
            "related indicators are not report indicators"
        );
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
                ("first seen", "2024-01-01", false),
                ("related", "network.ipv4: 192.0.2.7", false),
                ("fetched", "1970-01-01T00:00:00Z", false),
            ]
        );
        let second = &report.sections[1];
        assert_eq!(second.id, "indicator-1");
        assert_eq!(second.topic.as_deref(), Some("intel"));
        let [Block::Kv { pairs }] = second.blocks.as_slice() else {
            panic!("expected one kv block, got {:?}", second.blocks);
        };
        let keys: Vec<&str> = pairs.iter().map(|p| p.key.as_str()).collect();
        assert_eq!(keys, ["related", "fetched"]);
    }

    #[test]
    fn no_classification_means_no_verdict() {
        let indicator = Indicator::new(IndicatorKind::NetworkDomain, "a.example");
        let enrichment = Enrichment::new().label("parked").field("registrar", "x");
        let known = [Known {
            indicator: &indicator,
            enrichment: &enrichment,
            fetched_on: OffsetDateTime::UNIX_EPOCH,
        }];
        let report = snapshot_report("intel", "1.0.0", &known, 1, 0);
        assert!(report.verdict.is_none());
        assert_eq!(report.summary.as_deref(), Some("1 of 1 indicators known"));
    }
}
