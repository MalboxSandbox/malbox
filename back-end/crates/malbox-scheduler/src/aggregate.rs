//! Cross-plugin rollup of plugin reports, shared by the report API and task
//! connectors.

use std::collections::{BTreeMap, BTreeSet};

use malbox_database::repositories::plugin_reports::{DbClassification, PluginReport};
use malbox_plugin_core::report::{Indicator, IndicatorKind, Ttp};

/// What a set of plugin reports says together.
#[derive(Debug, Default)]
pub struct ReportRollup {
    /// Worst classification.
    pub verdict: Option<DbClassification>,
    /// Highest score.
    pub score: Option<u8>,
    /// Number of reports per classification label.
    pub classifications: BTreeMap<String, u32>,
    /// Indicators of every report, deduplicated by (kind, value).
    pub indicators: Vec<Indicator>,
    /// Techniques of every report, deduplicated by id.
    pub ttps: Vec<Ttp>,
    /// Reports folded in.
    pub report_count: u32,
}

/// Fold a set of plugin reports into a rollup. Consumes the reports so each
/// row's `indicators`/`ttps` JSONB is moved out and parsed once (no clone).
pub fn rollup_plugin_reports(reports: Vec<PluginReport>) -> ReportRollup {
    let mut out = ReportRollup::default();
    let mut seen_iocs: BTreeSet<(IndicatorKind, String)> = BTreeSet::new();
    let mut seen_ttps: BTreeSet<String> = BTreeSet::new();

    for mut r in reports {
        out.report_count += 1;

        if let Some(c) = r.classification {
            *out.classifications
                .entry(c.label().to_string())
                .or_insert(0) += 1;
            out.verdict = Some(match out.verdict {
                Some(w) if w.severity() >= c.severity() => w,
                _ => c,
            });
        }

        if let Some(s) = r.score {
            // Scores are 0..=100; clamp anything out of range into `u8`.
            let s = u8::try_from(s.clamp(0, i16::from(u8::MAX))).unwrap_or(u8::MAX);
            out.score = Some(out.score.map_or(s, |m| m.max(s)));
        }

        let indicators = std::mem::take(&mut r.indicators);
        if let Ok(inds) = serde_json::from_value::<Vec<Indicator>>(indicators) {
            for ind in inds {
                if seen_iocs.insert((ind.kind.clone(), ind.value.clone())) {
                    out.indicators.push(ind);
                }
            }
        }

        let ttps = std::mem::take(&mut r.ttps);
        if let Ok(ts) = serde_json::from_value::<Vec<Ttp>>(ttps) {
            for ttp in ts {
                if seen_ttps.insert(ttp.id.clone()) {
                    out.ttps.push(ttp);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;

    fn make_report(
        plugin: &str,
        classification: Option<DbClassification>,
        score: Option<i16>,
        indicators: &[Indicator],
        ttps: &[Ttp],
    ) -> PluginReport {
        PluginReport {
            id: 0,
            task_id: 1,
            artifact_id: 1,
            job_id: None,
            report_path: String::new(),
            plugin_name: plugin.to_string(),
            display_name: None,
            plugin_version: "1".to_string(),
            classification,
            score,
            confidence: None,
            labels: vec![],
            indicators: serde_json::to_value(indicators).unwrap(),
            ttps: serde_json::to_value(ttps).unwrap(),
            summary: None,
            section_count: 0,
            artifact_count: 0,
            created_on: OffsetDateTime::now_utc(),
        }
    }

    #[test]
    fn aggregate_picks_worst_verdict() {
        let reports = vec![
            make_report("a", Some(DbClassification::Clean), Some(10), &[], &[]),
            make_report("b", Some(DbClassification::Malicious), Some(80), &[], &[]),
            make_report("c", Some(DbClassification::Suspicious), Some(50), &[], &[]),
        ];
        let agg = rollup_plugin_reports(reports);
        assert_eq!(agg.verdict, Some(DbClassification::Malicious));
        assert_eq!(agg.score, Some(80));
        assert_eq!(agg.classifications.get("malicious"), Some(&1));
        assert_eq!(agg.classifications.get("clean"), Some(&1));
        assert_eq!(agg.classifications.get("suspicious"), Some(&1));
        assert_eq!(agg.report_count, 3);
    }

    #[test]
    fn aggregate_dedupes_indicators_and_ttps() {
        let reports = vec![
            make_report(
                "a",
                None,
                None,
                &[
                    Indicator::new(IndicatorKind::HashSha256, "deadbeef"),
                    Indicator::new(IndicatorKind::NetworkIpv4, "1.2.3.4"),
                ],
                &[Ttp::new("T1055", "Process Injection")],
            ),
            make_report(
                "b",
                None,
                None,
                &[
                    Indicator::new(IndicatorKind::HashSha256, "deadbeef"), // dup
                    Indicator::new(IndicatorKind::NetworkDomain, "evil.tld"),
                ],
                &[
                    Ttp::new("T1055", "Process Injection (dup)"), // dup by id
                    Ttp::new("T1027", "Obfuscated Files"),
                ],
            ),
        ];
        let agg = rollup_plugin_reports(reports);
        assert_eq!(agg.indicators.len(), 3);
        assert_eq!(agg.ttps.len(), 2);
        let ttp_ids: BTreeSet<_> = agg.ttps.iter().map(|t| t.id.as_str()).collect();
        assert!(ttp_ids.contains("T1055"));
        assert!(ttp_ids.contains("T1027"));
    }

    #[test]
    fn aggregate_handles_no_verdicts() {
        let reports = vec![make_report("a", None, None, &[], &[])];
        let agg = rollup_plugin_reports(reports);
        assert_eq!(agg.verdict, None);
        assert!(agg.score.is_none());
        assert_eq!(agg.report_count, 1);
    }
}
