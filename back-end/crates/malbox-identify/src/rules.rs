//! YARA identification rules: the stock AL4 rules (namespace
//! `stock`) and user rule files (namespace `default`) compiled as one set.
//!
//! A rule with `type` metadata assigns that type when it matches; rules
//! without it are helpers. Without `applies_to` a typed rule only replaces
//! `unknown` or `text/plain`; with `applies_to` (a regex fully matching the
//! current type) it refines exactly the types it names. The highest integer
//! `score` (default 0) wins, then the earliest declared rule. Rules read the
//! string externals `mime`, `magic` (description), `type` (current type) and
//! `extension` (lowercase, no dot; empty when unknown).

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

use regex::Regex;
use tracing::warn;

use crate::error::SourceError;
use crate::stock;

/// Origin (and namespace) of the stock rules in errors and the trace.
pub(crate) const STOCK_NAMESPACE: &str = "stock";
/// Namespace of user rule files.
pub(crate) const USER_NAMESPACE: &str = "default";

/// Longest a scan may run; on timeout the current type is kept.
const SCAN_TIMEOUT: Duration = Duration::from_secs(5);

/// External variables rules can read; all strings.
const EXTERNALS: [&str; 4] = ["mime", "magic", "type", "extension"];

/// Whether `path` names a rule file: `*.yar` or `*.yara`, not hidden (editor
/// lock and swap files start with a dot).
pub(crate) fn is_rule_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    !name.starts_with('.') && path.extension().is_some_and(|e| e == "yar" || e == "yara")
}

/// What a listing shows about one compiled rule.
#[derive(Debug, Clone)]
pub(crate) struct RuleInfo {
    pub(crate) namespace: &'static str,
    pub(crate) name: String,
    pub(crate) artifact_type: Option<String>,
    pub(crate) score: i64,
    pub(crate) applies_to: Option<String>,
    pub(crate) private: bool,
    pub(crate) enabled: bool,
    /// User file declaring the rule; `None` for stock rules.
    pub(crate) file: Option<String>,
}

/// What a matching typed rule contributes, resolved at compile time.
#[derive(Debug)]
struct TypedRule {
    /// Declaration position (stock first); the lower wins a score tie.
    index: usize,
    score: i64,
    artifact_type: String,
    applies_to: Option<Regex>,
    enabled: bool,
}

impl TypedRule {
    fn eligible(&self, current: &str) -> bool {
        self.enabled
            && match &self.applies_to {
                None => crate::refinable(current),
                Some(r) => r.is_match(current),
            }
    }
}

/// Result of the YARA stage.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ScanOutcome {
    /// No enabled typed rule applies to the current type; nothing scanned.
    NotApplicable,
    /// Scanned; no eligible typed rule matched.
    NoMatch,
    /// The winning rule.
    Matched {
        /// `namespace:identifier`.
        key: String,
        score: i64,
        artifact_type: String,
    },
    /// The scan failed (e.g. timed out).
    Failed(String),
}

/// Compiled stock and user rules.
pub(crate) struct CompiledRules {
    rules: yara_x::Rules,
    /// Typed rules by `namespace:identifier`.
    typed: HashMap<String, TypedRule>,
    infos: Vec<RuleInfo>,
}

impl std::fmt::Debug for CompiledRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRules")
            .field("typed_rules", &self.typed.len())
            .finish_non_exhaustive()
    }
}

/// Validated metadata of one rule.
struct RuleMeta<'r> {
    artifact_type: Option<&'r str>,
    score: i64,
    applies_to: Option<(&'r str, Regex)>,
}

fn rule_meta<'r>(rule: &yara_x::Rule<'_, 'r>) -> Result<RuleMeta<'r>, &'static str> {
    let mut meta = RuleMeta {
        artifact_type: None,
        score: 0,
        applies_to: None,
    };
    for (key, value) in rule.metadata() {
        match (key, value) {
            ("type", yara_x::MetaValue::String(t)) if crate::valid_type(t) => {
                meta.artifact_type = Some(t);
            }
            ("type", _) => return Err("`type` must be a non-empty string without whitespace"),
            ("score", yara_x::MetaValue::Integer(s)) => meta.score = s,
            ("score", _) => return Err("`score` must be an integer"),
            ("applies_to", yara_x::MetaValue::String(p)) => {
                let re = Regex::new(&format!("^(?:{p})$"))
                    .map_err(|_| "`applies_to` must be a valid regex")?;
                meta.applies_to = Some((p, re));
            }
            ("applies_to", _) => return Err("`applies_to` must be a valid regex"),
            _ => {}
        }
    }
    Ok(meta)
}

/// Rule identifiers declared in `source`, in order (syntax errors are left
/// to the compiler).
fn declared_rules(source: &[u8]) -> Vec<String> {
    let ast = yara_x_parser::ast::AST::from(yara_x_parser::Parser::new(source));
    ast.rules().map(|r| r.identifier.name.to_string()).collect()
}

/// Logs compiler warnings about user rules. Warnings about the vendored
/// stock rules are not actionable and would repeat on every reload.
fn log_user_warnings(warnings: &[yara_x::warnings::Warning]) {
    for warning in warnings
        .iter()
        .filter(|w| !w.labels().any(|l| l.origin() == Some(STOCK_NAMESPACE)))
    {
        warn!("identification rules: {warning}");
    }
}

/// A compiler error keyed by the source it points at.
fn compile_error(e: &yara_x::errors::CompileError) -> SourceError {
    let origin = e
        .labels()
        .find_map(|l| l.origin().map(str::to_string))
        .unwrap_or_else(|| "rules".to_string());
    SourceError::new(origin, e.to_string())
}

/// The source of a rule file name in errors: `rules/<name>`.
pub(crate) fn user_origin(name: &str) -> String {
    format!("rules/{name}")
}

/// Compiles the stock rules (namespace `stock`) and the user files
/// (namespace `default`) into one rule set, reporting every compile error.
///
/// # Panics
///
/// Never in practice: the external variable names are fixed, valid
/// identifiers, each defined once.
fn build_rules(user: &[(&str, &[u8])]) -> Result<yara_x::Rules, Vec<SourceError>> {
    let mut compiler = yara_x::Compiler::new();
    // Accept libyara's looser regex syntax (unescaped `{`, unknown escapes)
    // so most libyara rule sets compile as they are.
    compiler.relaxed_re_syntax(true);
    for name in EXTERNALS {
        compiler
            .define_global(name, "")
            .expect("each external is a valid identifier defined once");
    }
    compiler.new_namespace(STOCK_NAMESPACE);
    // The compiler records every error and keeps going; they are reported
    // together below so one reload shows all of them.
    let _ =
        compiler.add_source(yara_x::SourceCode::from(stock::RULES).with_origin(STOCK_NAMESPACE));
    compiler.new_namespace(USER_NAMESPACE);
    for (name, source) in user {
        let origin = user_origin(name);
        let _ = compiler.add_source(yara_x::SourceCode::from(*source).with_origin(&origin));
    }
    if !compiler.errors().is_empty() {
        return Err(compiler.errors().iter().map(compile_error).collect());
    }
    log_user_warnings(compiler.warnings());
    Ok(compiler.build())
}

impl CompiledRules {
    /// Compiles the stock rules and the user files (`(name, source)`, in
    /// order). `disabled` names stock rules that never assign a type.
    pub(crate) fn compile(
        user: &[(&str, &[u8])],
        disabled: &[String],
    ) -> Result<Self, Vec<SourceError>> {
        let rules = build_rules(user)?;

        let file_of: HashMap<String, &str> = user
            .iter()
            .flat_map(|(name, source)| declared_rules(source).into_iter().map(move |r| (r, *name)))
            .collect();
        let disabled_set: HashSet<&str> = disabled.iter().map(String::as_str).collect();
        let mut stock_names = HashSet::new();
        let mut typed = HashMap::new();
        let mut infos = Vec::new();
        let mut errors = Vec::new();
        // `Rules::iter` yields rules in declaration order (rule id order).
        for (index, rule) in rules.iter().enumerate() {
            let stock = rule.namespace() == STOCK_NAMESPACE;
            let name = rule.identifier();
            let file = (!stock)
                .then(|| file_of.get(name).map(|f| (*f).to_string()))
                .flatten();
            if stock {
                stock_names.insert(name);
            }
            let origin = if stock {
                STOCK_NAMESPACE.to_string()
            } else {
                file.as_deref()
                    .map_or_else(|| "rules".to_string(), user_origin)
            };
            let meta = match rule_meta(&rule) {
                Ok(m) => m,
                Err(reason) => {
                    errors.push(SourceError::new(origin, format!("rule `{name}`: {reason}")));
                    continue;
                }
            };
            // Private rules never appear among the matching rules.
            if meta.artifact_type.is_some() && rule.is_private() {
                errors.push(SourceError::new(
                    origin,
                    format!("rule `{name}`: private rules cannot assign a `type`"),
                ));
                continue;
            }
            let enabled = !(stock && disabled_set.contains(name));
            infos.push(RuleInfo {
                namespace: if stock {
                    STOCK_NAMESPACE
                } else {
                    USER_NAMESPACE
                },
                name: name.to_string(),
                artifact_type: meta.artifact_type.map(str::to_string),
                score: meta.score,
                applies_to: meta.applies_to.as_ref().map(|(p, _)| (*p).to_string()),
                private: rule.is_private(),
                enabled,
                file,
            });
            if let Some(artifact_type) = meta.artifact_type {
                typed.insert(
                    format!("{}:{name}", rule.namespace()),
                    TypedRule {
                        index,
                        score: meta.score,
                        artifact_type: artifact_type.to_string(),
                        applies_to: meta.applies_to.map(|(_, re)| re),
                        enabled,
                    },
                );
            }
        }
        for name in disabled {
            if !stock_names.contains(name.as_str()) {
                errors.push(SourceError::new(
                    crate::snapshot::CONFIG_FILE,
                    format!("disabled_stock_rules: no stock rule named `{name}`"),
                ));
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(Self {
            rules,
            typed,
            infos,
        })
    }

    /// Every rule, in declaration order.
    pub(crate) fn infos(&self) -> &[RuleInfo] {
        &self.infos
    }

    /// Runs the eligible typed rules against `data`. `current` is the type
    /// so far, `ext` the lowercase extension.
    ///
    /// # Panics
    ///
    /// Never in practice: the externals are defined as strings at compile
    /// time.
    pub(crate) fn scan(
        &self,
        data: &[u8],
        current: &str,
        mime: &str,
        description: &str,
        ext: Option<&str>,
    ) -> ScanOutcome {
        if !self.typed.values().any(|t| t.eligible(current)) {
            return ScanOutcome::NotApplicable;
        }
        // A fresh scanner costs ~10 µs next to libmagic's identification;
        // caching one per thread would need a self-referential type.
        let mut scanner = yara_x::Scanner::new(&self.rules);
        scanner.set_timeout(SCAN_TIMEOUT);
        let values = [mime, description, current, ext.unwrap_or("")];
        for (name, value) in EXTERNALS.into_iter().zip(values) {
            scanner
                .set_global(name, value)
                .expect("externals are defined as strings at compile time");
        }
        let results = match scanner.scan(data) {
            Ok(r) => r,
            Err(e) => return ScanOutcome::Failed(e.to_string()),
        };
        // `matching_rules` yields rules in arbitrary order, so the tie-break
        // uses the declaration index recorded at compile time.
        let best = results
            .matching_rules()
            .filter_map(|rule| {
                let key = format!("{}:{}", rule.namespace(), rule.identifier());
                let typed = self.typed.get(&key)?;
                typed.eligible(current).then_some((key, typed))
            })
            .max_by_key(|(_, t)| (t.score, Reverse(t.index)));
        match best {
            Some((key, t)) => ScanOutcome::Matched {
                key,
                score: t.score,
                artifact_type: t.artifact_type.clone(),
            },
            None => ScanOutcome::NoMatch,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(source: &str) -> CompiledRules {
        CompiledRules::compile(&[("test.yar", source.as_bytes())], &[]).expect("test rules compile")
    }

    fn matched(outcome: ScanOutcome) -> Option<String> {
        match outcome {
            ScanOutcome::Matched { artifact_type, .. } => Some(artifact_type),
            _ => None,
        }
    }

    const FOO_RULE: &str = r#"
        rule foo { meta: type = "archive/foo" strings: $m = "FOO1" condition: $m at 0 }
    "#;

    #[test]
    fn stock_rules_compile() {
        let r = CompiledRules::compile(&[], &[]).expect("stock rules compile");
        assert!(r.infos().iter().any(|i| i.name == "code_javascript"));
        assert!(r.typed.contains_key("stock:code_javascript"));
    }

    #[test]
    fn rules_without_applies_to_refine_only_unknown_and_text() {
        let r = rules(FOO_RULE);
        let data = b"FOO1 payload";
        for current in ["unknown", "text/plain"] {
            assert_eq!(
                matched(r.scan(data, current, "application/octet-stream", "data", None)).as_deref(),
                Some("archive/foo"),
                "{current}"
            );
        }
        assert_eq!(
            r.scan(data, "executable/windows/pe32", "", "", None),
            ScanOutcome::NotApplicable
        );
        assert_eq!(matched(r.scan(b"BAR", "unknown", "", "", None)), None);
    }

    #[test]
    fn applies_to_selects_types() {
        let r = rules(
            r#"rule pe_foo { meta: type = "executable/windows/foo" applies_to = "executable/windows/pe(32|64)"
               strings: $m = "FOO1" condition: $m }"#,
        );
        let got = r.scan(b"MZ FOO1", "executable/windows/pe32", "", "", None);
        assert_eq!(matched(got).as_deref(), Some("executable/windows/foo"));
        // Full match only, and not eligible for unknown.
        assert_eq!(
            r.scan(b"FOO1", "executable/windows/pe32x", "", "", None),
            ScanOutcome::NotApplicable
        );
        assert_eq!(matched(r.scan(b"FOO1", "unknown", "", "", None)), None);
    }

    #[test]
    fn highest_score_wins_then_earliest_rule() {
        let r = rules(
            r#"
            rule low { meta: type = "t/low" condition: true }
            rule high_a { meta: type = "t/high-a" score = 50 condition: true }
            rule high_b { meta: type = "t/high-b" score = 50 condition: true }
            rule helper { meta: score = 99 condition: true }
            "#,
        );
        let got = r.scan(b"x", "unknown", "", "", None);
        assert_eq!(
            got,
            ScanOutcome::Matched {
                key: "default:high_a".into(),
                score: 50,
                artifact_type: "t/high-a".into()
            }
        );
    }

    #[test]
    fn externals_expose_libmagic_output_and_extension() {
        let r = rules(
            r#"
            rule ext { meta: type = "code/custom" score = 100 condition:
                extension == "foo" and mime == "text/plain" and type == "text/plain"
                and magic matches /^ASCII text/ }
            "#,
        );
        let hit = r.scan(b"x", "text/plain", "text/plain", "ASCII text", Some("foo"));
        assert_eq!(matched(hit).as_deref(), Some("code/custom"));
        let miss = r.scan(b"x", "text/plain", "text/plain", "ASCII text", Some("bar"));
        assert_eq!(matched(miss), None);
    }

    #[test]
    fn disabled_stock_rules_never_win() {
        let js = b"var a = 1; document.write(a);".repeat(10);
        let on = CompiledRules::compile(&[], &[]).expect("compile");
        let off = CompiledRules::compile(&[], &["code_javascript".to_string()]).expect("compile");
        assert_eq!(
            matched(on.scan(&js, "text/plain", "text/plain", "ASCII text", None)).as_deref(),
            Some("code/javascript")
        );
        assert_ne!(
            matched(off.scan(&js, "text/plain", "text/plain", "ASCII text", None)).as_deref(),
            Some("code/javascript")
        );
        let err = CompiledRules::compile(&[], &["no_such_rule".to_string()]).expect_err("unknown");
        assert_eq!(err[0].source, "identify.toml");
    }

    #[test]
    fn bad_metadata_is_rejected_with_its_file() {
        for source in [
            r#"rule a { meta: type = "" condition: true }"#,
            r#"rule a { meta: type = "two words" condition: true }"#,
            r"rule a { meta: type = 1 condition: true }",
            r#"rule a { meta: type = "t/a" score = "high" condition: true }"#,
            r#"rule a { meta: type = "t/a" applies_to = "(" condition: true }"#,
            r#"private rule a { meta: type = "t/a" condition: true }"#,
        ] {
            let err =
                CompiledRules::compile(&[("x.yar", source.as_bytes())], &[]).expect_err(source);
            assert_eq!(err[0].source, "rules/x.yar", "{source}: {err:?}");
        }
    }

    #[test]
    fn compile_errors_from_every_file_are_reported() {
        let err = CompiledRules::compile(
            &[
                ("a.yar", b"rule {"),
                ("b.yar", b"rule ok { condition: true }"),
                ("c.yar", b"rule c { condition: undefined_identifier }"),
            ],
            &[],
        )
        .expect_err("two broken files");
        let sources: Vec<_> = err.iter().map(|e| e.source.as_str()).collect();
        assert!(
            sources.contains(&"rules/a.yar") && sources.contains(&"rules/c.yar"),
            "{err:?}"
        );
    }

    #[test]
    fn files_share_one_namespace_and_rules_know_their_file() {
        let r = CompiledRules::compile(
            &[
                (
                    "a.yar",
                    b"private rule magic_foo { strings: $m = \"FOO1\" condition: $m at 0 }",
                ),
                (
                    "b.yara",
                    br#"rule foo { meta: type = "archive/foo" condition: magic_foo }"#,
                ),
            ],
            &[],
        )
        .expect("rules compile");
        assert_eq!(
            matched(r.scan(b"FOO1", "unknown", "", "", None)).as_deref(),
            Some("archive/foo")
        );
        let foo = r.infos().iter().find(|i| i.name == "foo").expect("foo");
        assert_eq!(foo.file.as_deref(), Some("b.yara"));
    }
}
