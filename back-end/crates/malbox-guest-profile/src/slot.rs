//! Slot values: patterns and generators, compiled from a template and frozen
//! into guest profile instances.

use malbox_plugin_transport::rng::SplitMix64;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Tokens naming a guest folder; resolved from the agent's `GetFolders`
/// answer, only as the first token of `[stage] dir` and `[sample] dir`.
pub(crate) const FOLDER_TOKENS: [&str; 8] = [
    "temp",
    "home",
    "downloads",
    "desktop",
    "appdata",
    "localappdata",
    "programdata",
    "sample_dir",
];

/// Character set of a `random` generator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum CharClass {
    /// `[a-z]`
    Lower,
    /// `[A-Z]`
    Upper,
    /// `[a-zA-Z]`
    Alpha,
    /// `[0-9]`
    Digit,
    /// `[a-z0-9]`
    Alnum,
    /// `[0-9a-f]`
    Hex,
}

impl CharClass {
    fn alphabet(self) -> &'static [u8] {
        match self {
            Self::Lower => b"abcdefghijklmnopqrstuvwxyz",
            Self::Upper => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            Self::Alpha => b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
            Self::Digit => b"0123456789",
            Self::Alnum => b"abcdefghijklmnopqrstuvwxyz0123456789",
            Self::Hex => b"0123456789abcdef",
        }
    }

    fn draw(self, len: usize, rng: &mut SplitMix64) -> String {
        let alphabet = self.alphabet();
        (0..len)
            .map(|_| char::from(alphabet[pick(rng, alphabet.len())]))
            .collect()
    }
}

/// Uniform index in `0..len` (`len > 0`).
fn pick(rng: &mut SplitMix64, len: usize) -> usize {
    let len = u64::try_from(len).expect("usize fits u64");
    usize::try_from(rng.below(len)).expect("below(len) fits usize")
}

/// Uniform integer in `min..=max` (`min <= max`).
fn between(rng: &mut SplitMix64, min: i64, max: i64) -> i64 {
    let span = max.abs_diff(min);
    let offset = match span.checked_add(1) {
        Some(n) => rng.below(n),
        None => rng.next_u64(),
    };
    min.wrapping_add_unsigned(offset)
}

/// A compiled slot value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "from", rename_all = "lowercase")]
#[non_exhaustive]
pub enum Slot {
    /// A pattern with `{...}` tokens.
    Pattern {
        /// Pattern source.
        pattern: String,
    },
    /// A fixed number (`port_base` only).
    Number {
        /// The number.
        value: i64,
    },
    /// Random characters of `class`, `min..=max` long.
    Random {
        /// Character set.
        class: CharClass,
        /// Shortest length.
        min: usize,
        /// Longest length.
        max: usize,
    },
    /// One entry of a word list (inlined at template load).
    Words {
        /// The non-empty list.
        words: Vec<String>,
    },
    /// A decimal integer in `min..=max`.
    Range {
        /// Lower bound.
        min: i64,
        /// Upper bound.
        max: i64,
    },
    /// A literal, without pattern expansion.
    Fixed {
        /// The literal.
        value: String,
    },
}

#[derive(Deserialize)]
#[serde(tag = "from", rename_all = "lowercase", deny_unknown_fields)]
enum GeneratorSpec {
    Random { class: CharClass, len: Len },
    Wordlist { list: String },
    Range { min: i64, max: i64 },
    Fixed { value: String },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Len {
    One(usize),
    Between([usize; 2]),
}

impl Slot {
    /// Compile a TOML slot value (integers are handled by the `port_base` caller).
    pub(crate) fn compile(value: &toml::Value, wordlist_dir: &Path) -> Result<Self, String> {
        match value {
            toml::Value::String(pattern) => {
                tokenize(pattern)?;
                Ok(Self::Pattern {
                    pattern: pattern.clone(),
                })
            }
            toml::Value::Integer(_) => Err("only port_base takes an integer".to_string()),
            toml::Value::Table(_) => {
                let spec: GeneratorSpec = value.clone().try_into().map_err(|e| e.to_string())?;
                Self::from_generator(spec, wordlist_dir)
            }
            other => Err(format!(
                "expected a pattern string or a generator table, got {}",
                other.type_str()
            )),
        }
    }

    fn from_generator(spec: GeneratorSpec, wordlist_dir: &Path) -> Result<Self, String> {
        match spec {
            GeneratorSpec::Random { class, len } => {
                let (min, max) = match len {
                    Len::One(n) => (n, n),
                    Len::Between([min, max]) => (min, max),
                };
                if min == 0 || min > max || max > 256 {
                    return Err(format!(
                        "random len must be 1..=256 with min <= max, got {min}..{max}"
                    ));
                }
                Ok(Self::Random { class, min, max })
            }
            GeneratorSpec::Wordlist { list } => {
                if Path::new(&list).is_absolute()
                    || Path::new(&list)
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    return Err(format!(
                        "wordlist {list} must be relative to profiles_dir without .."
                    ));
                }
                let path = wordlist_dir.join(&list);
                let text = std::fs::read_to_string(&path)
                    .map_err(|e| format!("cannot read wordlist {}: {e}", path.display()))?;
                let words: Vec<String> = text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(str::to_string)
                    .collect();
                if words.is_empty() {
                    return Err(format!("wordlist {} is empty", path.display()));
                }
                Ok(Self::Words { words })
            }
            GeneratorSpec::Range { min, max } => {
                if min > max {
                    return Err(format!("range min {min} is above max {max}"));
                }
                Ok(Self::Range { min, max })
            }
            GeneratorSpec::Fixed { value } => Ok(Self::Fixed { value }),
        }
    }

    /// Whether this slot is exactly the pattern `{token}`.
    pub(crate) fn is_only(&self, token: &str) -> bool {
        matches!(self, Self::Pattern { pattern } if pattern.strip_prefix('{').and_then(|p| p.strip_suffix('}')) == Some(token))
    }

    /// Render this slot in `scope`.
    pub(crate) fn render(
        &self,
        scope: &Scope<'_>,
        rng: &mut SplitMix64,
    ) -> Result<String, RenderError> {
        Ok(match self {
            Self::Pattern { pattern } => expand(pattern, scope, rng)?,
            Self::Number { value } => value.to_string(),
            Self::Random { class, min, max } => {
                if *min == 0 || min > max || *max > 256 {
                    return Err(RenderError::Invalid(format!(
                        "random len must be 1..=256 with min <= max, got {min}..{max}"
                    )));
                }
                let len = min + pick(rng, max - min + 1);
                class.draw(len, rng)
            }
            Self::Words { words } => {
                if words.is_empty() {
                    return Err(RenderError::Invalid("word list is empty".to_string()));
                }
                words[pick(rng, words.len())].clone()
            }
            Self::Range { min, max } if min > max => {
                return Err(RenderError::Invalid(format!(
                    "range min {min} is above max {max}"
                )));
            }
            Self::Range { min, max } => between(rng, *min, *max).to_string(),
            Self::Fixed { value } => value.clone(),
        })
    }
}

/// Why a slot failed to render.
#[derive(Debug)]
pub(crate) enum RenderError {
    /// Malformed or disallowed token.
    Invalid(String),
    /// Reference to a variable not in scope.
    UnknownVar(String),
    /// Folder token the guest did not report.
    Folder(String),
}

impl From<String> for RenderError {
    fn from(message: String) -> Self {
        Self::Invalid(message)
    }
}

/// Variables visible to a slot.
#[derive(Debug)]
pub(crate) struct Scope<'a> {
    /// Resolved `[vars]`.
    pub(crate) vars: &'a BTreeMap<String, String>,
    /// Built-ins (`machine_label`, `plugin`, ...); shadow nothing (names are reserved).
    pub(crate) extra: &'a [(&'static str, String)],
    /// Guest folders; `Some` admits a leading folder token.
    pub(crate) folders: Option<&'a BTreeMap<String, String>>,
}

impl Scope<'_> {
    fn lookup(&self, name: &str) -> Option<&str> {
        self.extra
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.as_str())
            .or_else(|| self.vars.get(name).map(String::as_str))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filter {
    Lower,
    Compact,
    Dns,
}

impl Filter {
    fn apply(self, value: &str) -> String {
        match self {
            Self::Lower => value.to_lowercase(),
            Self::Compact => value.chars().filter(char::is_ascii_alphanumeric).collect(),
            Self::Dns => {
                let mut out = String::with_capacity(value.len());
                for c in value.to_lowercase().chars() {
                    let c = if c.is_ascii_lowercase() || c.is_ascii_digit() {
                        c
                    } else {
                        '-'
                    };
                    if !(c == '-' && out.ends_with('-')) {
                        out.push(c);
                    }
                }
                out.trim_matches('-').to_string()
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Token<'p> {
    Lit(String),
    Var { name: &'p str, filters: Vec<Filter> },
    Random(usize),
    Int(i64, i64),
    Folder(&'p str),
}

/// Whether `name` is a valid variable identifier.
pub(crate) fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_token(inner: &str) -> Result<Token<'_>, String> {
    if let Some(n) = inner.strip_prefix("random:") {
        return match n.parse::<usize>() {
            Ok(n @ 1..=256) => Ok(Token::Random(n)),
            _ => Err(format!("{{{inner}}}: random length must be 1..=256")),
        };
    }
    if let Some(range) = inner.strip_prefix("int:") {
        let bounds = range
            .split_once('-')
            .and_then(|(a, b)| Some((a.parse::<i64>().ok()?, b.parse::<i64>().ok()?)));
        return match bounds {
            Some((a, b)) if a <= b => Ok(Token::Int(a, b)),
            _ => Err(format!("{{{inner}}}: expected {{int:A-B}} with A <= B")),
        };
    }
    if let Some(folder) = FOLDER_TOKENS.iter().find(|t| **t == inner) {
        return Ok(Token::Folder(folder));
    }
    let mut parts = inner.split('|');
    let name = parts.next().unwrap_or_default();
    if !is_identifier(name) {
        return Err(format!("unknown token {{{inner}}}"));
    }
    let filters = parts
        .map(|f| match f {
            "lower" => Ok(Filter::Lower),
            "compact" => Ok(Filter::Compact),
            "dns" => Ok(Filter::Dns),
            other => Err(format!("{{{inner}}}: unknown filter '{other}'")),
        })
        .collect::<Result<_, _>>()?;
    Ok(Token::Var { name, filters })
}

fn tokenize(pattern: &str) -> Result<Vec<Token<'_>>, String> {
    let mut out = Vec::new();
    let mut lit = String::new();
    let mut rest = pattern;
    while let Some(i) = rest.find(['{', '}']) {
        lit.push_str(&rest[..i]);
        let brace = &rest[i..=i];
        let after = &rest[i + 1..];
        if let Some(tail) = after.strip_prefix(brace) {
            lit.push_str(brace);
            rest = tail;
            continue;
        }
        if brace == "}" {
            return Err(format!(
                "unmatched '}}' in '{pattern}'; write '}}}}' for a literal brace"
            ));
        }
        let end = after
            .find('}')
            .ok_or_else(|| format!("unclosed '{{' in '{pattern}'"))?;
        if !lit.is_empty() {
            out.push(Token::Lit(std::mem::take(&mut lit)));
        }
        out.push(parse_token(&after[..end])?);
        rest = &after[end + 1..];
    }
    lit.push_str(rest);
    if !lit.is_empty() {
        out.push(Token::Lit(lit));
    }
    Ok(out)
}

fn expand(pattern: &str, scope: &Scope<'_>, rng: &mut SplitMix64) -> Result<String, RenderError> {
    let mut out = String::new();
    for (i, token) in tokenize(pattern)?.into_iter().enumerate() {
        match token {
            Token::Lit(text) => out.push_str(&text),
            Token::Var { name, filters } => {
                let value = scope
                    .lookup(name)
                    .ok_or_else(|| RenderError::UnknownVar(name.to_string()))?;
                let value = filters
                    .iter()
                    .fold(value.to_string(), |value, filter| filter.apply(&value));
                out.push_str(&value);
            }
            Token::Random(len) => out.push_str(&CharClass::Alnum.draw(len, rng)),
            Token::Int(min, max) => out.push_str(&between(rng, min, max).to_string()),
            Token::Folder(name) => {
                let Some(folders) = scope.folders.filter(|_| i == 0) else {
                    return Err(RenderError::Invalid(format!(
                        "folder token {{{name}}} is only allowed at the start of [stage] dir and [sample] dir"
                    )));
                };
                let value = folders
                    .get(name)
                    .ok_or_else(|| RenderError::Folder(name.to_string()))?;
                out.push_str(value.trim_end_matches(['/', '\\']));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(pattern: &str, vars: &[(&str, &str)]) -> Result<String, RenderError> {
        let vars: BTreeMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let scope = Scope {
            vars: &vars,
            extra: &[],
            folders: None,
        };
        expand(pattern, &scope, &mut SplitMix64::new(1))
    }

    #[test]
    fn filters_apply() {
        let vars = [("n", "My Host_01..X")];
        assert_eq!(render("{n|lower}", &vars).unwrap(), "my host_01..x");
        assert_eq!(render("{n|compact}", &vars).unwrap(), "MyHost01X");
        assert_eq!(render("{n|dns}", &vars).unwrap(), "my-host-01-x");
        assert_eq!(render("{n|compact|lower}", &vars).unwrap(), "myhost01x");
        assert_eq!(render("{{{n|dns}}}", &vars).unwrap(), "{my-host-01-x}");
    }

    #[test]
    fn tokens_are_validated() {
        assert!(tokenize("{random:8}-{int:3-9}").is_ok());
        for bad in [
            "{nope:1}",
            "{a|upper}",
            "x}",
            "{x",
            "{random:0}",
            "{int:9-3}",
        ] {
            assert!(tokenize(bad).is_err(), "{bad}");
        }
        let generated = render("{random:12}", &[]).unwrap();
        assert!(
            generated.len() == 12
                && generated
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        );
        let n: i64 = render("{int:3-9}", &[]).unwrap().parse().unwrap();
        assert!((3..=9).contains(&n));
    }

    #[test]
    fn malformed_deserialised_slots_error() {
        let vars = BTreeMap::new();
        let scope = Scope {
            vars: &vars,
            extra: &[],
            folders: None,
        };
        for json in [
            r#"{"from":"words","words":[]}"#,
            r#"{"from":"random","class":"lower","min":5,"max":2}"#,
            r#"{"from":"random","class":"lower","min":0,"max":0}"#,
        ] {
            let slot: Slot = serde_json::from_str(json).unwrap();
            assert!(
                matches!(
                    slot.render(&scope, &mut SplitMix64::new(1)),
                    Err(RenderError::Invalid(_))
                ),
                "{json}"
            );
        }
    }
}
