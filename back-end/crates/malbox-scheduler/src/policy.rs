//! Per-submission artifact rules (`params.artifact_rules`), compiled once per
//! task and applied to every edge a plugin emits: first match wins.

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use malbox_plugin_core::artifact::ArtifactRelation;
use regex::Regex;

use crate::params::{ArtifactAction, ArtifactRule, ChildDetonate};
use crate::routing::anchored;

/// Most rules a submission may carry.
pub(crate) const MAX_ARTIFACT_RULES: usize = 64;
/// Most `match.name` patterns one rule may carry.
pub(crate) const MAX_NAME_PATTERNS: usize = 32;

/// What happens to one child edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disposition {
    /// Analysed as a sample (admission limits still apply).
    Analyze,
    /// Blob stored, not analysed.
    Store,
    /// No blob; the artifact is listed as dropped.
    Discard,
}

/// Outcome of the rules for one child edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Decision {
    pub(crate) disposition: Disposition,
    /// Index of the deciding rule; `None` when no rule matched.
    pub(crate) rule: Option<i16>,
}

/// What the rules can see of a child edge.
pub(crate) struct ArtifactFacts<'a> {
    pub(crate) relation: &'a str,
    pub(crate) source: Option<&'a str>,
    pub(crate) name: Option<&'a str>,
    pub(crate) artifact_type: &'a str,
    pub(crate) depth: i32,
    pub(crate) size_bytes: i64,
    /// The emitting plugin's own analyze flag.
    pub(crate) requested: bool,
}

#[derive(Debug)]
struct CompiledRule {
    relations: Vec<&'static str>,
    sources: Vec<String>,
    names: Option<GlobSet>,
    artifact_type: Option<Regex>,
    max_depth: Option<u32>,
    max_size: Option<u64>,
    requested: Option<bool>,
    action: ArtifactAction,
}

impl CompiledRule {
    /// Telemetry is the sandbox's own output, not a file of the sample: only
    /// a rule naming a relation or a type can apply to it.
    fn matches(&self, f: &ArtifactFacts<'_>) -> bool {
        let can_name_telemetry = !self.relations.is_empty() || self.artifact_type.is_some();
        (can_name_telemetry || f.relation != ArtifactRelation::Telemetry.as_str())
            && (self.relations.is_empty() || self.relations.contains(&f.relation))
            && (self.sources.is_empty()
                || f.source
                    .is_some_and(|s| self.sources.iter().any(|x| x == s)))
            && self
                .names
                .as_ref()
                .is_none_or(|set| f.name.is_some_and(|n| name_matches(set, n)))
            && self
                .artifact_type
                .as_ref()
                .is_none_or(|re| re.is_match(f.artifact_type))
            && self
                .max_depth
                .is_none_or(|max| u32::try_from(f.depth).is_ok_and(|d| d <= max))
            && self
                .max_size
                .is_none_or(|max| u64::try_from(f.size_bytes).is_ok_and(|s| s <= max))
            && self.requested.is_none_or(|r| r == f.requested)
    }
}

/// A task's compiled artifact rules; the default has none.
#[derive(Debug, Default)]
pub(crate) struct ArtifactPolicy {
    rules: Vec<CompiledRule>,
    /// Some rule detonates with the submission's settings.
    picks: bool,
}

impl ArtifactPolicy {
    /// Compile `rules`.
    ///
    /// # Errors
    ///
    /// Every `(field, message)` problem: too many rules or patterns, unknown
    /// relations, invalid globs and invalid regexes.
    pub(crate) fn compile(rules: &[ArtifactRule]) -> Result<Self, Vec<(String, String)>> {
        let mut errors = Vec::new();
        if rules.len() > MAX_ARTIFACT_RULES {
            errors.push((
                "params.artifact_rules".to_string(),
                format!("at most {MAX_ARTIFACT_RULES} rules"),
            ));
        }
        let mut compiled = Vec::with_capacity(rules.len());
        for (i, rule) in rules.iter().enumerate() {
            let m = &rule.matches;
            let field = |suffix: &str| format!("params.artifact_rules.{i}.match.{suffix}");
            let mut relations = Vec::with_capacity(m.relation.len());
            for r in &m.relation {
                match r
                    .parse::<ArtifactRelation>()
                    .ok()
                    .filter(|r| r.is_emittable())
                {
                    Some(r) => relations.push(r.as_str()),
                    None => errors.push((field("relation"), format!("unknown relation {r}"))),
                }
            }
            let names = if m.name.is_empty() {
                None
            } else {
                if m.name.len() > MAX_NAME_PATTERNS {
                    errors.push((
                        field("name"),
                        format!("at most {MAX_NAME_PATTERNS} patterns"),
                    ));
                }
                let mut builder = GlobSetBuilder::new();
                for p in &m.name {
                    match name_glob(p) {
                        Ok(glob) => {
                            builder.add(glob);
                        }
                        Err(e) => errors.push((field("name"), format!("invalid pattern {p}: {e}"))),
                    }
                }
                match builder.build() {
                    Ok(set) => Some(set),
                    Err(e) => {
                        errors.push((field("name"), format!("invalid patterns: {e}")));
                        None
                    }
                }
            };
            let artifact_type = match m.artifact_type.as_deref().map(anchored).transpose() {
                Ok(re) => re,
                Err(e) => {
                    errors.push((field("type"), format!("invalid regex: {e}")));
                    None
                }
            };
            compiled.push(CompiledRule {
                relations,
                sources: m.source.clone(),
                names,
                artifact_type,
                max_depth: m.max_depth,
                max_size: m.max_size,
                requested: m.requested,
                action: rule.action,
            });
        }
        if errors.is_empty() {
            Ok(Self {
                rules: compiled,
                picks: rules
                    .iter()
                    .any(|r| r.detonate == ChildDetonate::Submission),
            })
        } else {
            Err(errors)
        }
    }

    /// Whether some rule detonates with the submission's settings (pick
    /// mode): the submitted sample is then not detonated, and archives do not
    /// hand their detonation to their members.
    pub(crate) fn picks(&self) -> bool {
        self.picks
    }

    /// What happens to the edge `f` describes: the first matching rule
    /// decides, else the plugin's own flag.
    pub(crate) fn decide(&self, f: &ArtifactFacts<'_>) -> Decision {
        let plugin = if f.requested {
            Disposition::Analyze
        } else {
            Disposition::Store
        };
        let Some((i, rule)) = self.rules.iter().enumerate().find(|(_, r)| r.matches(f)) else {
            return Decision {
                disposition: plugin,
                rule: None,
            };
        };
        let disposition = match rule.action {
            ArtifactAction::Analyze => Disposition::Analyze,
            ArtifactAction::Store => Disposition::Store,
            ArtifactAction::Discard => Disposition::Discard,
            ArtifactAction::Plugin => plugin,
        };
        Decision {
            disposition,
            // `compile` caps the list at `MAX_ARTIFACT_RULES`.
            rule: i16::try_from(i).ok(),
        }
    }
}

fn name_glob(pattern: &str) -> Result<Glob, globset::Error> {
    GlobBuilder::new(pattern)
        .case_insensitive(true)
        .literal_separator(false)
        .build()
}

/// Whether a member path is selected by `set`: its full path or its base
/// name matches.
pub(crate) fn name_matches(set: &GlobSet, path: &str) -> bool {
    set.is_match(path)
        || path
            .rsplit(['/', '\\'])
            .next()
            .is_some_and(|b| set.is_match(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::ArtifactMatch;

    fn facts<'a>() -> ArtifactFacts<'a> {
        ArtifactFacts {
            relation: "extracted",
            source: Some("zip"),
            name: Some("dir/a.exe"),
            artifact_type: "executable/windows/pe",
            depth: 1,
            size_bytes: 100,
            requested: true,
        }
    }

    fn rule(matches: ArtifactMatch, action: ArtifactAction) -> ArtifactRule {
        ArtifactRule {
            matches,
            action,
            ..Default::default()
        }
    }

    fn policy(rules: &[ArtifactRule]) -> ArtifactPolicy {
        ArtifactPolicy::compile(rules).expect("valid rules")
    }

    fn decision(disposition: Disposition, rule: Option<i16>) -> Decision {
        Decision { disposition, rule }
    }

    #[test]
    fn first_match_wins() {
        let p = policy(&[
            rule(ArtifactMatch::default(), ArtifactAction::Store),
            rule(ArtifactMatch::default(), ArtifactAction::Discard),
        ]);
        assert_eq!(p.decide(&facts()), decision(Disposition::Store, Some(0)));
    }

    #[test]
    fn plugin_action_follows_the_plugin_flag() {
        let p = policy(&[rule(ArtifactMatch::default(), ArtifactAction::Plugin)]);
        assert_eq!(p.decide(&facts()), decision(Disposition::Analyze, Some(0)));
        let unrequested = ArtifactFacts {
            requested: false,
            ..facts()
        };
        assert_eq!(
            p.decide(&unrequested),
            decision(Disposition::Store, Some(0))
        );
    }

    #[test]
    fn no_match_keeps_the_plugin_flag_without_a_rule() {
        let p = policy(&[rule(
            ArtifactMatch {
                relation: vec!["memdump".into()],
                ..Default::default()
            },
            ArtifactAction::Discard,
        )]);
        assert_eq!(p.decide(&facts()), decision(Disposition::Analyze, None));
        let unrequested = ArtifactFacts {
            requested: false,
            ..facts()
        };
        assert_eq!(
            ArtifactPolicy::default().decide(&unrequested),
            decision(Disposition::Store, None)
        );
    }

    #[test]
    fn only_a_rule_naming_its_relation_or_type_applies_to_telemetry() {
        let recording = ArtifactFacts {
            relation: "telemetry",
            source: Some("rustinel"),
            artifact_type: "metadata/sandbox/rustinel-recording",
            ..facts()
        };
        let sample_rules = [
            rule(
                ArtifactMatch {
                    artifact_type: Some("executable/windows/.*".into()),
                    ..Default::default()
                },
                ArtifactAction::Discard,
            ),
            rule(ArtifactMatch::default(), ArtifactAction::Store),
            rule(
                ArtifactMatch {
                    max_size: Some(1000),
                    ..Default::default()
                },
                ArtifactAction::Discard,
            ),
        ];
        assert_eq!(
            policy(&sample_rules).decide(&recording),
            decision(Disposition::Analyze, None)
        );
        for named in [
            ArtifactMatch {
                relation: vec!["telemetry".into()],
                ..Default::default()
            },
            ArtifactMatch {
                artifact_type: Some("metadata/sandbox/.*".into()),
                ..Default::default()
            },
        ] {
            assert_eq!(
                policy(&[rule(named, ArtifactAction::Store)]).decide(&recording),
                decision(Disposition::Store, Some(0))
            );
        }
    }

    #[test]
    fn each_matcher_field_narrows() {
        let narrowing = [
            ArtifactMatch {
                relation: vec!["dropped".into()],
                ..Default::default()
            },
            ArtifactMatch {
                source: vec!["other".into()],
                ..Default::default()
            },
            ArtifactMatch {
                name: vec!["*.dll".into()],
                ..Default::default()
            },
            ArtifactMatch {
                artifact_type: Some("executable".into()),
                ..Default::default()
            },
            ArtifactMatch {
                max_depth: Some(0),
                ..Default::default()
            },
            ArtifactMatch {
                max_size: Some(99),
                ..Default::default()
            },
            ArtifactMatch {
                requested: Some(false),
                ..Default::default()
            },
        ];
        for m in narrowing {
            let p = policy(&[rule(m.clone(), ArtifactAction::Discard)]);
            assert_eq!(p.decide(&facts()).rule, None, "{m:?} must not match");
        }
        let matching = ArtifactMatch {
            relation: vec!["extracted".into()],
            source: vec!["zip".into()],
            name: vec!["*.exe".into()],
            artifact_type: Some("executable/.*".into()),
            max_depth: Some(1),
            max_size: Some(100),
            requested: Some(true),
        };
        let p = policy(&[rule(matching, ArtifactAction::Discard)]);
        assert_eq!(p.decide(&facts()), decision(Disposition::Discard, Some(0)));
    }

    #[test]
    fn picks_only_with_a_submission_rule() {
        let submission = ArtifactRule {
            detonate: ChildDetonate::Submission,
            ..Default::default()
        };
        assert!(policy(&[ArtifactRule::default(), submission]).picks());
        assert!(!policy(&[ArtifactRule::default()]).picks());
        assert!(!ArtifactPolicy::default().picks());
    }

    #[test]
    fn source_and_name_fail_without_the_fact() {
        let anonymous = ArtifactFacts {
            source: None,
            name: None,
            ..facts()
        };
        for m in [
            ArtifactMatch {
                source: vec!["zip".into()],
                ..Default::default()
            },
            ArtifactMatch {
                name: vec!["*".into()],
                ..Default::default()
            },
        ] {
            let p = policy(&[rule(m, ArtifactAction::Discard)]);
            assert_eq!(p.decide(&anonymous).rule, None);
        }
    }

    fn names(patterns: &[&str]) -> GlobSet {
        let mut builder = GlobSetBuilder::new();
        for p in patterns {
            builder.add(name_glob(p).expect("valid glob"));
        }
        builder.build().expect("glob set")
    }

    #[test]
    fn name_matches_full_path_or_base_name() {
        let set = names(&["b.exe", "sub/c.*"]);
        assert!(name_matches(&set, "sub/B.EXE"));
        assert!(name_matches(&set, "b.exe"));
        assert!(name_matches(&set, "sub\\b.exe"));
        assert!(name_matches(&set, "sub/c.dll"));
        assert!(!name_matches(&set, "c.dll"));
        assert!(!name_matches(&set, "sub/ab.exe"));
    }

    #[test]
    fn name_matches_case_insensitively_across_dirs() {
        let set = names(&["*.exe"]);
        assert!(name_matches(&set, "dir/SETUP.EXE"));
        assert!(!name_matches(&set, "lib.dll"));
    }

    fn compile_errors(rules: &[ArtifactRule]) -> Vec<(String, String)> {
        ArtifactPolicy::compile(rules).expect_err("invalid rules")
    }

    fn error(field: &str, message: &str) -> (String, String) {
        (field.to_string(), message.to_string())
    }

    #[test]
    fn compile_reports_each_problem_with_its_field() {
        let bad = |m: ArtifactMatch| rule(m, ArtifactAction::Plugin);
        assert_eq!(
            compile_errors(&[bad(ArtifactMatch {
                relation: vec!["root".into(), "extracted".into(), "bogus".into()],
                ..Default::default()
            })]),
            vec![
                error(
                    "params.artifact_rules.0.match.relation",
                    "unknown relation root"
                ),
                error(
                    "params.artifact_rules.0.match.relation",
                    "unknown relation bogus"
                ),
            ]
        );
        let glob = compile_errors(&[
            ArtifactRule::default(),
            bad(ArtifactMatch {
                name: vec!["[".into()],
                ..Default::default()
            }),
        ]);
        assert_eq!(glob.len(), 1);
        assert_eq!(glob[0].0, "params.artifact_rules.1.match.name");
        assert!(glob[0].1.starts_with("invalid pattern ["), "{}", glob[0].1);
        let regex = compile_errors(&[bad(ArtifactMatch {
            artifact_type: Some("(".into()),
            ..Default::default()
        })]);
        assert_eq!(regex.len(), 1);
        assert_eq!(regex[0].0, "params.artifact_rules.0.match.type");
        assert!(regex[0].1.starts_with("invalid regex: "), "{}", regex[0].1);
        assert_eq!(
            compile_errors(&[bad(ArtifactMatch {
                name: (0..33).map(|i| format!("{i}.exe")).collect(),
                ..Default::default()
            })]),
            vec![error(
                "params.artifact_rules.0.match.name",
                "at most 32 patterns"
            )]
        );
        assert_eq!(
            compile_errors(&vec![ArtifactRule::default(); 65]),
            vec![error("params.artifact_rules", "at most 64 rules")]
        );
    }
}
