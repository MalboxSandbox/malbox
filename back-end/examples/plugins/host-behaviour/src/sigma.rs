//! SigmaHQ rules, evaluated with rsigma on every route of every event.

use crate::event::Event;
use crate::scope::Scope;
use crate::score::Level;
use malbox::prelude::warn;
use rsigma_eval::Engine;
use rsigma_eval::event::JsonEvent;
use rsigma_parser::{FilterRule, LogSource, SigmaRule};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::Path;

/// One rule matching one event.
#[derive(Debug, Clone, Serialize)]
pub struct SigmaHit {
    pub rule_id: String,
    pub title: String,
    pub level: Level,
    pub tags: Vec<String>,
    pub event_seq: u64,
    pub pid: Option<u32>,
    pub ts_ms: i64,
    /// From the sample's process set (and the set was identified).
    pub in_scope: bool,
}

const SIGMA_HIT_LIMIT: usize = 10_000;

/// Keep per-rule scoring and report counts independent of the detail cap.
/// Only the pinned rule set determines the number of summaries.
#[derive(Debug, Default)]
pub struct SigmaMatches {
    pub hits: Vec<SigmaHit>,
    pub total: usize,
    pub in_scope: usize,
    pub rules: BTreeMap<String, RuleMatches>,
}

#[derive(Debug)]
pub struct RuleMatches {
    pub first: SigmaHit,
    pub count: u64,
}

impl SigmaMatches {
    fn record(&mut self, hit: SigmaHit) {
        self.total += 1;
        if hit.in_scope {
            self.in_scope += 1;
            if let Some(summary) = self.rules.get_mut(&hit.rule_id) {
                summary.count += 1;
                if hit.ts_ms < summary.first.ts_ms {
                    summary.first.ts_ms = hit.ts_ms;
                    summary.first.pid = hit.pid;
                    summary.first.event_seq = hit.event_seq;
                }
            } else {
                self.rules.insert(
                    hit.rule_id.clone(),
                    RuleMatches {
                        first: hit.clone(),
                        count: 1,
                    },
                );
            }
        }
        if self.hits.len() < SIGMA_HIT_LIMIT {
            self.hits.push(hit);
        }
    }
}

/// What loading the rule set did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct LoadStats {
    /// Rule files read.
    pub files: usize,
    /// Detection rules in the engine.
    pub loaded: usize,
    /// Files, documents or rules that could not be used.
    pub failed: usize,
    /// Correlation rules, which v1 does not evaluate.
    pub correlation_skipped: usize,
}

/// The loaded rule set.
pub struct SigmaRules {
    engine: Engine,
    pub stats: LoadStats,
}

impl std::fmt::Debug for SigmaRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigmaRules")
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

/// Collects parsed rule files; [`Loader::finish`] compiles them in one
/// batch, so the engine's index is built once.
#[derive(Default)]
pub struct Loader {
    rules: Vec<SigmaRule>,
    filters: Vec<FilterRule>,
    stats: LoadStats,
}

impl Loader {
    /// Parse one Sigma file.
    fn add_yaml(&mut self, name: &str, text: &str) {
        self.stats.files += 1;
        let mut collection = match rsigma_parser::parse_sigma_yaml(text) {
            Ok(collection) => collection,
            Err(error) => {
                warn!(file = name, %error, "cannot parse Sigma file");
                self.stats.failed += 1;
                return;
            }
        };
        for error in collection.errors() {
            warn!(file = name, %error, "cannot parse Sigma document");
            self.stats.failed += 1;
        }
        // rsigma's strict matcher only checks the three standard dimensions.
        // Our routes cannot satisfy any additional required dimension.
        collection.rules.retain(|rule| {
            if rule.logsource.custom.is_empty() {
                return true;
            }
            warn!(file = name, rule = %rule.title, "unsupported custom Sigma log source");
            self.stats.failed += 1;
            false
        });
        self.stats.correlation_skipped += collection.correlations.len();
        self.rules.extend(collection.rules);
        self.filters.extend(collection.filters);
    }

    fn finish(self) -> SigmaRules {
        let mut engine = Engine::new();
        let mut stats = self.stats;
        let errors = engine.add_rules(&self.rules);
        stats.failed += errors.len();
        stats.loaded += self.rules.len() - errors.len();
        for (index, error) in errors {
            warn!(rule = %self.rules[index].title, %error, "cannot compile Sigma rule");
        }
        for filter in &self.filters {
            if let Err(error) = engine.apply_filter(filter) {
                warn!(%error, "cannot apply Sigma filter");
                stats.failed += 1;
            }
        }
        SigmaRules { engine, stats }
    }
}

impl SigmaRules {
    /// The rules of the single `.zip` in `dir` (the `sigma` dataset).
    pub fn load_dir(dir: &Path) -> Result<Self, String> {
        let mut zips = std::fs::read_dir(dir)
            .map_err(|e| format!("cannot list {}: {e}", dir.display()))?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "zip"));
        let zip = zips
            .next()
            .ok_or_else(|| format!("no rule archive (.zip) in {}", dir.display()))?;
        if zips.next().is_some() {
            return Err(format!("more than one .zip in {}", dir.display()));
        }
        let file =
            std::fs::File::open(&zip).map_err(|e| format!("cannot open {}: {e}", zip.display()))?;
        Self::load_zip(file).map_err(|e| format!("{}: {e}", zip.display()))
    }

    /// Every `.yml` member of a zip archive.
    pub fn load_zip(reader: impl Read + std::io::Seek) -> Result<Self, String> {
        let mut archive = zip::ZipArchive::new(reader).map_err(|e| e.to_string())?;
        let mut loader = Loader::default();
        let mut text = String::new();
        for index in 0..archive.len() {
            let mut member = archive.by_index(index).map_err(|e| e.to_string())?;
            let name = member.name().map_err(|e| format!("member {index}: {e}"))?;
            if !member.is_file() || !name.ends_with(".yml") {
                continue;
            }
            let name = name.to_string();
            text.clear();
            if let Err(error) = member.read_to_string(&mut text) {
                warn!(file = %name, %error, "cannot read Sigma file");
                loader.stats.files += 1;
                loader.stats.failed += 1;
                continue;
            }
            loader.add_yaml(&name, &text);
        }
        Ok(loader.finish())
    }

    /// Matches of every event on each of its routes, one per rule and event.
    pub fn evaluate(&self, events: &[Event], scope: &Scope) -> SigmaMatches {
        let mut hits = SigmaMatches::default();
        let mut seen = HashSet::new();
        for (index, event) in events.iter().enumerate() {
            if event.routes.is_empty() {
                continue;
            }
            seen.clear();
            let fields = JsonEvent::borrow(&event.fields);
            for route in &event.routes {
                let logsource = LogSource {
                    product: Some(event.product.into()),
                    category: route.category.map(str::to_owned),
                    service: route.service.map(str::to_owned),
                    ..LogSource::default()
                };
                for result in self.engine.evaluate_with_logsource(&fields, &logsource) {
                    let header = result.header;
                    let rule_id = header.rule_id.unwrap_or_else(|| header.rule_title.clone());
                    if event.routes.len() > 1 && !seen.insert(rule_id.clone()) {
                        continue;
                    }
                    hits.record(SigmaHit {
                        rule_id,
                        title: header.rule_title,
                        level: header.level.map_or(Level::Medium, level),
                        tags: header.tags,
                        event_seq: event.seq,
                        pid: event.pid,
                        ts_ms: event.ts_ms,
                        in_scope: !scope.fallback && scope.contains(index),
                    });
                }
            }
        }
        hits
    }
}

fn level(level: rsigma_parser::Level) -> Level {
    match level {
        rsigma_parser::Level::Informational => Level::Informational,
        rsigma_parser::Level::Low => Level::Low,
        rsigma_parser::Level::Medium => Level::Medium,
        rsigma_parser::Level::High => Level::High,
        rsigma_parser::Level::Critical => Level::Critical,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Kind, Route};
    use crate::scope::tests::event;
    use serde_json::json;

    const EVIL: &str = r"
title: Evil Image
id: 5b3c3e2e-0000-4000-8000-000000000001
status: test
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\evil.exe'
    condition: selection
level: high
tags:
    - attack.execution
    - attack.t1204.002
";

    const CORRELATION: &str = r"
title: Many
correlation:
    type: event_count
    rules:
        - 5b3c3e2e-0000-4000-8000-000000000001
    group-by:
        - Image
    timespan: 1m
    condition:
        gte: 3
level: high
";

    fn rules() -> SigmaRules {
        let mut loader = Loader::default();
        loader.add_yaml("process.yml", EVIL);
        loader.add_yaml("correlation.yml", CORRELATION);
        loader.add_yaml("broken.yml", "title: [broken");
        loader.finish()
    }

    #[test]
    fn counts_loaded_failed_and_correlation_rules() {
        let stats = rules().stats;
        assert_eq!(stats.loaded, 1);
        assert_eq!(stats.correlation_skipped, 1);
        assert_eq!(stats.failed, 1);
    }

    #[test]
    fn process_rule_matches_only_process_creation_routes() {
        let rules = rules();
        let mut process = event(
            0,
            Kind::ProcessCreation,
            7,
            json!({"Image": "C:\\x\\evil.exe"}),
        );
        process.routes = vec![Route::both("process_creation", "sysmon")];
        let mut registry = event(
            1,
            Kind::RegistryEvent,
            7,
            json!({"Image": "C:\\x\\evil.exe", "TargetObject": "HKLM\\x"}),
        );
        registry.routes = vec![
            Route::category("registry_event"),
            Route::category("registry_set"),
        ];
        let scope = Scope {
            in_scope: vec![true, true],
            fallback: false,
            members: vec![],
        };
        let hits = rules.evaluate(&[process, registry], &scope).hits;
        assert_eq!(hits.len(), 1);
        let hit = &hits[0];
        assert_eq!(hit.title, "Evil Image");
        assert_eq!(hit.event_seq, 0);
        assert_eq!(hit.level, Level::High);
        assert!(hit.in_scope);
        assert!(hit.tags.iter().any(|t| t == "attack.t1204.002"));
    }

    #[test]
    fn recording_event_id_matches_only_a_compatible_logsource() {
        let mut loader = Loader::default();
        for source in [
            "service: security",
            "category: process_creation",
            "service: system",
        ] {
            loader.add_yaml("event.yml", &format!(
                "title: {source:?}\nlogsource:\n    product: windows\n    {source}\ndetection:\n    selection:\n        EventID: 4624\n    condition: selection\n"
            ));
        }
        let files = crate::bundle::Files::from([
            ("malbox.json".into(), b"{}".to_vec()),
            ("rec.ndjson".into(), br#"{"timestamp":"2026-01-01T00:00:00Z","platform":"windows","category":"Security","event_id":4624,"opcode":0,"fields":{"category":"process_creation"}}"#.to_vec()),
        ]);
        let bundle = crate::rustinel::normalize(&files).unwrap();
        let scope = crate::scope::compute(&bundle);
        let matches = loader.finish().evaluate(&bundle.events, &scope);
        assert_eq!(matches.total, 1);
        assert_eq!(matches.hits[0].title, "service: security");
        assert_eq!(matches.in_scope, 0);
    }

    #[test]
    fn late_matches_still_score_after_detail_limit() {
        let mut matches = SigmaMatches::default();
        let mut hit = SigmaHit {
            rule_id: "early".into(),
            title: "early".into(),
            tags: vec![],
            level: Level::Low,
            event_seq: 0,
            pid: None,
            ts_ms: 0,
            in_scope: true,
        };
        for seq in 0..SIGMA_HIT_LIMIT {
            hit.event_seq = seq as u64;
            matches.record(hit.clone());
        }
        hit.rule_id = "late".into();
        hit.level = Level::Critical;
        matches.record(hit);
        assert_eq!(matches.total, SIGMA_HIT_LIMIT + 1);
        assert_eq!(matches.hits.len(), SIGMA_HIT_LIMIT);
        assert_eq!(matches.rules["early"].count, SIGMA_HIT_LIMIT as u64);
        let score = crate::score::score(matches.rules.values().map(|r| &r.first), &[], false);
        assert_eq!(score.score, 90);
    }

    #[test]
    fn one_hit_per_rule_and_event_across_routes() {
        let rules = rules();
        let mut process = event(
            0,
            Kind::ProcessCreation,
            7,
            json!({"Image": "C:\\evil.exe"}),
        );
        process.routes = vec![
            Route::both("process_creation", "sysmon"),
            Route::category("process_creation"),
        ];
        let scope = Scope {
            in_scope: vec![false],
            fallback: false,
            members: vec![],
        };
        let hits = rules.evaluate(&[process], &scope).hits;
        assert_eq!(hits.len(), 1);
        assert!(!hits[0].in_scope);
    }

    /// Loads the pinned SigmaHQ release when `SIGMA_ZIP` names it:
    /// `SIGMA_ZIP=/path/sigma_core+.zip cargo test -- --ignored --nocapture`.
    #[test]
    #[ignore = "needs the downloaded SigmaHQ release in SIGMA_ZIP"]
    fn loads_the_pinned_sigmahq_release() {
        let path = std::env::var("SIGMA_ZIP").expect("SIGMA_ZIP");
        let started = std::time::Instant::now();
        let rules = SigmaRules::load_zip(std::fs::File::open(path).unwrap()).unwrap();
        println!("{:?} in {:?}", rules.stats, started.elapsed());
        assert!(rules.stats.loaded > 1000, "{:?}", rules.stats);

        let mut run_key = event(
            0,
            Kind::RegistryEvent,
            7,
            json!({
                "TargetObject": "HKU\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
                "Details": "C:\\Users\\Public\\updater.exe",
                "Image": "C:\\Users\\admin\\AppData\\Local\\Temp\\sample.exe",
                "EventType": "SetValue",
            }),
        );
        run_key.routes = vec![
            Route::category("registry_event"),
            Route::category("registry_set"),
        ];
        let scope = Scope {
            in_scope: vec![true],
            fallback: false,
            members: vec![],
        };
        let hits = rules.evaluate(&[run_key], &scope).hits;
        println!("{:?}", hits.iter().map(|h| &h.title).collect::<Vec<_>>());
        assert!(
            !hits.is_empty(),
            "a Run key pointing at C:\\Users\\Public matches SigmaHQ"
        );
    }
}
