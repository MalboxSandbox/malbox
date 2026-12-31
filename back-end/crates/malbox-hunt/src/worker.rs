//! The scan worker: a child process that compiles rules and scans files, so
//! that hostile rules and files cannot harm the daemon.

use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use std::time::Duration;

use yara_x::{Compiler, Rule, Rules, ScanError, ScanResults, Scanner};

use crate::protocol::{
    Diagnostic, LoadedSet, Outcome, Reply, Request, RuleCheck, RuleInfo, RuleMatch, RuleSet,
    StringMatch,
};

/// First argument that makes a program linking this crate a scan worker.
pub const WORKER_ARG: &str = "hunt-worker";

/// Compiler errors, and warnings, reported per set.
const MAX_DIAGNOSTICS: usize = 50;
/// Matching strings reported per rule.
const MAX_STRINGS_PER_RULE: usize = 20;
/// Matching strings reported per pattern.
const MAX_STRINGS_PER_PATTERN: usize = 3;
/// Bytes of a matching string that are reported.
const MAX_PREVIEW_BYTES: usize = 64;
/// Matching rules of a file reported with their strings; the others are
/// reported without, which bounds the size of a reply.
const MAX_RULES_WITH_STRINGS: usize = 200;
/// Added to the worker's niceness: analyses go before hunts.
#[cfg(unix)]
const NICENESS: i32 = 10;

/// Serves scan requests from stdin until it closes.
pub fn worker_main() -> ExitCode {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, nice, setrlimit};
        // Both only spare the host, so the worker runs without them too.
        let _ = nice(NICENESS);
        let _ = setrlimit(
            Resource::Core,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        );
    }
    match serve(io::stdin().lock(), io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(io::stderr(), "hunt worker: {e}");
            ExitCode::FAILURE
        }
    }
}

fn malformed(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Answers the requests of `input` until it ends.
///
/// # Errors
///
/// Fails when a request is malformed or a reply cannot be written.
fn serve(input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    let mut lines = input.lines();
    let Some(line) = lines.next() else {
        return Ok(());
    };
    let Request::Load {
        sets,
        scan_timeout_secs,
    } = serde_json::from_str(&line?)?
    else {
        return Err(malformed("the first request must load rules"));
    };
    let timeout = Duration::from_secs(scan_timeout_secs);

    let mut loaded = Vec::with_capacity(sets.len());
    let mut compiled = Vec::with_capacity(sets.len());
    for RuleSet { id, source } in sets {
        let (check, rules) = compile(&source);
        loaded.push(LoadedSet { id, check });
        compiled.extend(rules.map(|rules| (id, rules)));
    }
    send(&mut output, &Reply::Loaded { sets: loaded })?;

    let mut scanners: Vec<(i64, &Rules, Scanner<'_>)> = compiled
        .iter()
        .map(|(id, rules)| (*id, rules, scanner(rules, timeout)))
        .collect();
    for line in lines {
        let Request::Scan { path, sets } = serde_json::from_str(&line?)? else {
            return Err(malformed("rules can be loaded only once"));
        };
        let data = match std::fs::read(&path) {
            Ok(data) => data,
            Err(e) => {
                let error = e.to_string();
                send(&mut output, &Reply::Unreadable { error })?;
                continue;
            }
        };
        for set in sets {
            let (_, rules, scanner_of_set) = scanners
                .iter_mut()
                .find(|(id, ..)| *id == set)
                .ok_or_else(|| malformed(format!("no loaded rules with id {set}")))?;
            let outcome = match scanner_of_set.scan(&data) {
                Ok(results) => Outcome::Done {
                    matches: rule_matches(&results),
                },
                Err(ScanError::Timeout) => Outcome::Timeout,
                Err(e) => Outcome::Failed {
                    error: e.to_string(),
                },
            };
            if outcome == Outcome::Timeout {
                // An interrupted scanner may keep state of the aborted scan.
                *scanner_of_set = scanner(rules, timeout);
            }
            send(&mut output, &Reply::Scanned { set, outcome })?;
        }
    }
    Ok(())
}

fn send(output: &mut impl Write, reply: &Reply) -> io::Result<()> {
    let mut line = serde_json::to_vec(reply)?;
    line.push(b'\n');
    output.write_all(&line)?;
    output.flush()
}

fn scanner(rules: &Rules, timeout: Duration) -> Scanner<'_> {
    let mut scanner = Scanner::new(rules);
    scanner.set_timeout(timeout);
    scanner
}

/// Compiles one set by itself; the rules are `None` when it has errors.
fn compile(source: &str) -> (RuleCheck, Option<Rules>) {
    let mut compiler = Compiler::new();
    compiler
        // Accept libyara's looser regex syntax, like identification rules do.
        .relaxed_re_syntax(true)
        // An include would read files of the daemon's host.
        .enable_includes(false)
        .max_warnings(MAX_DIAGNOSTICS);
    // The compiler records every error; they are reported together below.
    let _ = compiler.add_source(source);

    let errors: Vec<Diagnostic> = compiler
        .errors()
        .iter()
        .take(MAX_DIAGNOSTICS)
        .map(|e| Diagnostic {
            code: e.code().to_owned(),
            title: e.title().to_owned(),
            report: e.to_string(),
        })
        .collect();
    let warnings = compiler
        .warnings()
        .iter()
        .map(|w| Diagnostic {
            code: w.code().to_owned(),
            title: w.title().to_owned(),
            report: w.to_string(),
        })
        .collect();
    let rules = errors.is_empty().then(|| compiler.build());
    let infos = rules
        .iter()
        .flat_map(Rules::iter)
        .filter(|r| !r.is_private())
        .map(|r| RuleInfo {
            name: r.identifier().to_owned(),
            tags: tags(&r),
        })
        .collect();
    let check = RuleCheck {
        rules: infos,
        errors,
        warnings,
    };
    (check, rules)
}

fn tags(rule: &Rule<'_, '_>) -> Vec<String> {
    rule.tags().map(|t| t.identifier().to_owned()).collect()
}

/// The matching rules that are not private, by name.
fn rule_matches(results: &ScanResults<'_, '_>) -> Vec<RuleMatch> {
    let mut rules: Vec<Rule<'_, '_>> = results.matching_rules().collect();
    rules.sort_unstable_by_key(Rule::identifier);
    rules
        .iter()
        .enumerate()
        .map(|(i, rule)| RuleMatch {
            rule: rule.identifier().to_owned(),
            tags: tags(rule),
            strings: if i < MAX_RULES_WITH_STRINGS {
                string_matches(rule)
            } else {
                Vec::new()
            },
        })
        .collect()
}

fn string_matches(rule: &Rule<'_, '_>) -> Vec<StringMatch> {
    rule.patterns()
        .flat_map(|pattern| {
            pattern
                .matches()
                .take(MAX_STRINGS_PER_PATTERN)
                .map(move |m| {
                    let range = m.range();
                    let data = m.data();
                    StringMatch {
                        id: pattern.identifier().to_owned(),
                        offset: u64::try_from(range.start).unwrap_or(u64::MAX),
                        length: u64::try_from(range.len()).unwrap_or(u64::MAX),
                        preview_hex: hex::encode(&data[..data.len().min(MAX_PREVIEW_BYTES)]),
                    }
                })
        })
        .take(MAX_STRINGS_PER_RULE)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::path::PathBuf;

    use super::*;

    const NEEDLE: &str = r#"rule r : tag1 { strings: $a = "NEEDLE" condition: $a }"#;

    /// Loads `sources` as sets 1, 2, …, then scans each content with all sets
    /// that compiled.
    fn run(sources: &[&str], contents: &[&[u8]]) -> Vec<Reply> {
        let dir = tempfile::tempdir().unwrap();
        let paths: Vec<PathBuf> = contents
            .iter()
            .enumerate()
            .map(|(i, content)| {
                let path = dir.path().join(i.to_string());
                std::fs::write(&path, content).unwrap();
                path
            })
            .collect();
        exchange(sources, paths)
    }

    fn exchange(sources: &[&str], paths: Vec<PathBuf>) -> Vec<Reply> {
        let sets: Vec<RuleSet> = (1..)
            .zip(sources)
            .map(|(id, source)| RuleSet {
                id,
                source: (*source).to_owned(),
            })
            .collect();
        let valid: Vec<i64> = sets
            .iter()
            .filter(|s| compile(&s.source).1.is_some())
            .map(|s| s.id)
            .collect();
        let mut requests = vec![Request::Load {
            sets,
            scan_timeout_secs: 5,
        }];
        requests.extend(paths.into_iter().map(|path| Request::Scan {
            path,
            sets: valid.clone(),
        }));
        let mut input = Vec::new();
        for request in &requests {
            serde_json::to_writer(&mut input, request).unwrap();
            input.push(b'\n');
        }
        let mut output = Vec::new();
        serve(input.as_slice(), &mut output).unwrap();
        output
            .lines()
            .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
            .collect()
    }

    fn checks(reply: &Reply) -> Vec<&RuleCheck> {
        match reply {
            Reply::Loaded { sets } => sets.iter().map(|s| &s.check).collect(),
            other => panic!("not a load reply: {other:?}"),
        }
    }

    fn matches(reply: &Reply) -> (i64, &[RuleMatch]) {
        match reply {
            Reply::Scanned {
                set,
                outcome: Outcome::Done { matches },
            } => (*set, matches),
            other => panic!("not a finished scan: {other:?}"),
        }
    }

    #[test]
    fn a_match_carries_offset_and_preview() {
        let replies = run(&[NEEDLE], &[b"aaNEEDLEbb", b"clean"]);
        assert_eq!(
            checks(&replies[0])[0].rules,
            [RuleInfo {
                name: "r".into(),
                tags: vec!["tag1".into()]
            }]
        );
        assert_eq!(
            matches(&replies[1]),
            (
                1,
                &[RuleMatch {
                    rule: "r".into(),
                    tags: vec!["tag1".into()],
                    strings: vec![StringMatch {
                        id: "$a".into(),
                        offset: 2,
                        length: 6,
                        preview_hex: "4e4545444c45".into(),
                    }],
                }][..]
            )
        );
        assert_eq!(matches(&replies[2]), (1, &[][..]));
    }

    #[test]
    fn strings_are_capped_but_rule_names_are_not() {
        let mut source = String::from("rule many { strings:\n");
        for i in 0..10 {
            writeln!(source, "$s{i} = \"A{i}\"").unwrap();
        }
        source.push_str("$long = /B{100}/ condition: any of them }\n");
        for i in 0..MAX_RULES_WITH_STRINGS {
            writeln!(
                source,
                "rule n{i:03} {{ strings: $a = \"A1\" condition: $a }}"
            )
            .unwrap();
        }
        let content = ["B".repeat(100), "A0A1A2A3A4A5A6A7A8A9".repeat(5)].concat();

        let replies = run(&[&source], &[content.as_bytes()]);
        let (_, found) = matches(&replies[1]);
        assert_eq!(found.len(), MAX_RULES_WITH_STRINGS + 1);
        assert_eq!(found[0].rule, "many");
        assert_eq!(found[0].strings.len(), MAX_STRINGS_PER_RULE);
        assert_eq!(
            found[0].strings.iter().filter(|s| s.id == "$s0").count(),
            MAX_STRINGS_PER_PATTERN
        );
        assert_eq!(found[1].strings.len(), MAX_STRINGS_PER_PATTERN);
        assert!(
            found[MAX_RULES_WITH_STRINGS].strings.is_empty(),
            "rules beyond the limit are reported by name only"
        );

        let long = run(
            &["rule l { strings: $l = /B{100}/ condition: $l }"],
            &[content.as_bytes()],
        );
        let strings = &matches(&long[1]).1[0].strings;
        assert_eq!(strings[0].length, 100);
        assert_eq!(strings[0].preview_hex, "42".repeat(MAX_PREVIEW_BYTES));
    }

    #[test]
    fn includes_are_rejected_without_reading_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        std::fs::write(&secret, "s3cret").unwrap();
        let source = format!("include \"{}\"\n{NEEDLE}", secret.display());

        let replies = exchange(&[&source], vec![]);
        let check = checks(&replies[0])[0];
        assert_eq!(check.rules, []);
        assert_eq!(check.errors.len(), 1, "{:?}", check.errors);
        assert!(!check.errors[0].report.contains("s3cret"));
    }

    #[test]
    fn sets_are_independent() {
        let blocking = "global rule never { condition: false } rule hidden { condition: true }";
        let broken = "rule x { condition: nope }";
        let replies = run(&[blocking, broken, NEEDLE], &[b"NEEDLE"]);
        let checks = checks(&replies[0]);
        assert_eq!(checks[1].errors.len(), 1);
        assert!(checks[0].errors.is_empty() && checks[2].errors.is_empty());
        assert_eq!(matches(&replies[1]), (1, &[][..]));
        let (set, found) = matches(&replies[2]);
        assert_eq!((set, found[0].rule.as_str()), (3, "r"));
    }

    #[test]
    fn private_rules_are_neither_listed_nor_reported() {
        let source = "private rule p { condition: true } rule q { condition: p }";
        let replies = run(&[source], &[b"x"]);
        let listed = &checks(&replies[0])[0].rules;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "q");
        let (_, found) = matches(&replies[1]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule, "q");
    }

    #[test]
    fn a_missing_file_is_unreadable_and_scanning_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let present = dir.path().join("present");
        std::fs::write(&present, "NEEDLE").unwrap();
        let replies = exchange(&[NEEDLE, NEEDLE], vec![dir.path().join("absent"), present]);
        assert!(matches!(replies[1], Reply::Unreadable { .. }));
        assert_eq!(matches(&replies[2]).0, 1);
        assert_eq!(matches(&replies[3]).0, 2);
    }

    #[test]
    fn malformed_requests_end_the_worker() {
        for input in ["nonsense\n", r#"{"Scan":{"path":"/x","sets":[1]}}"#] {
            assert!(serve(input.as_bytes(), Vec::new()).is_err(), "{input}");
        }
        serve(&b""[..], Vec::new()).unwrap();
    }
}
