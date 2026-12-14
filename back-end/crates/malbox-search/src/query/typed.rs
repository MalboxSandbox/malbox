//! Field resolution and predicate typing.

use std::ops::Bound;

use malbox_database::Viewer;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{Date, Duration, OffsetDateTime, Time};

use super::ast::{Predicate, Query};
use crate::error::SearchError;
use crate::fields::{
    ANY_INDICATOR, FieldDef, FieldType, Normalize, default_fields, resolve, withheld,
};
use crate::index::SearchIndex;

/// Query operators that only some backends support.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operator {
    /// `term~d` fuzzy matching.
    Fuzzy,
    /// `"a b"~n` phrase proximity.
    Proximity,
}

/// A query with every field resolved and every value typed.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum TypedQuery {
    /// Matches every document.
    MatchAll,
    /// All sub-queries match.
    And(Vec<TypedQuery>),
    /// At least one sub-query matches.
    Or(Vec<TypedQuery>),
    /// The sub-query does not match.
    Not(Box<TypedQuery>),
    /// A predicate on one field.
    Field {
        /// Resolved field.
        field: FieldDef,
        /// Typed predicate.
        pred: TypedPredicate,
    },
    /// Bare term: any indicator value equals the raw value (compared as-is and lowercased).
    IndicatorAny(String),
    /// Bare wildcard: any indicator value matches the Lucene-style pattern as typed.
    /// Patterns with uppercase letters are paired with a lowercased copy in an `Or`.
    IndicatorAnyWildcard(String),
    /// Access filter: the document's task is visible to the viewer; injected by
    /// `SearchService`, never produced by the parser.
    Visible(Viewer),
}

/// A predicate whose value has been checked against the field type.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum TypedPredicate {
    /// Keyword equality on the normalized value.
    KeywordEq(String),
    /// Keyword wildcard: unescaped `*`/`?` are metacharacters, `\*`/`\?`/`\\` literals.
    KeywordWildcard(String),
    /// Keyword full-match regular expression.
    KeywordRegex {
        /// The pattern, without anchors (the whole value must match).
        pattern: String,
        /// Match letters regardless of case: set for fields whose values are
        /// stored case-normalized, since the pattern itself is not rewritten.
        case_insensitive: bool,
    },
    /// Keyword fuzzy match with an edit distance.
    KeywordFuzzy(String, u8),
    /// Text contains all tokens.
    TextMatch(String),
    /// Text contains the phrase, with optional slop.
    TextPhrase(String, Option<u32>),
    /// Text contains a token starting with this (lowercased) prefix.
    TextPrefix(String),
    /// Text fuzzy match with an edit distance.
    TextFuzzy(String, u8),
    /// Integer equality.
    IntEq(i64),
    /// Integer range.
    IntRange(Bound<i64>, Bound<i64>),
    /// Date equality.
    DateEq(OffsetDateTime),
    /// Date range.
    DateRange(Bound<OffsetDateTime>, Bound<OffsetDateTime>),
    /// Enum equality on the canonical value.
    EnumEq(&'static str),
    /// Boolean equality.
    BoolEq(bool),
    /// The field has at least one value.
    Exists,
}

struct Typer<'a> {
    index: SearchIndex,
    viewer: &'a Viewer,
    supports: &'a dyn Fn(Operator) -> bool,
    now: OffsetDateTime,
}

fn invalid(message: impl Into<String>) -> SearchError {
    SearchError::invalid_query(message)
}

/// `foo*` with `foo` made of `[A-Za-z0-9_]`: the prefix.
fn trailing_prefix(pattern: &str) -> Option<&str> {
    let prefix = pattern.strip_suffix('*')?;
    (!prefix.is_empty()
        && prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then_some(prefix)
}

/// A parsed date value: an instant, or a whole UTC day.
enum DateValue {
    Instant(OffsetDateTime),
    Day(OffsetDateTime),
}

impl Typer<'_> {
    fn require(&self, op: Operator) -> Result<(), SearchError> {
        if (self.supports)(op) {
            return Ok(());
        }
        Err(SearchError::Unsupported(
            match op {
                Operator::Fuzzy => "fuzzy queries require the OpenSearch backend",
                Operator::Proximity => "phrase proximity requires the OpenSearch backend",
            }
            .to_owned(),
        ))
    }

    fn query(&self, q: &Query) -> Result<TypedQuery, SearchError> {
        Ok(match q {
            Query::MatchAll => TypedQuery::MatchAll,
            Query::And(items) => TypedQuery::And(
                items
                    .iter()
                    .map(|q| self.query(q))
                    .collect::<Result<_, _>>()?,
            ),
            Query::Or(items) => TypedQuery::Or(
                items
                    .iter()
                    .map(|q| self.query(q))
                    .collect::<Result<_, _>>()?,
            ),
            Query::Not(q) => TypedQuery::Not(Box::new(self.query(q)?)),
            Query::Exists(name) => TypedQuery::Field {
                field: self.resolve(name)?,
                pred: TypedPredicate::Exists,
            },
            Query::Field { field, pred } => {
                let field = self.resolve(field)?;
                let pred = self.predicate(&field, pred)?;
                TypedQuery::Field { field, pred }
            }
            Query::Bare(pred) => self.bare(pred)?,
        })
    }

    fn resolve(&self, name: &str) -> Result<FieldDef, SearchError> {
        let field = resolve(self.index, name)
            .ok_or_else(|| invalid(format!("unknown field `{name}` for index {}", self.index)))?;
        match withheld(self.index, self.viewer, &field) {
            Some(message) => Err(invalid(message)),
            None => Ok(field),
        }
    }

    fn predicate(&self, field: &FieldDef, pred: &Predicate) -> Result<TypedPredicate, SearchError> {
        match field.ty {
            FieldType::Keyword => self.keyword(field, pred),
            FieldType::Text => self.text(field, pred),
            FieldType::Integer => integer(field, pred),
            FieldType::Date => self.date(field, pred),
            FieldType::Enum(values) => enumeration(field, values, pred),
            FieldType::Boolean => boolean(field, pred),
        }
    }

    fn keyword(&self, field: &FieldDef, pred: &Predicate) -> Result<TypedPredicate, SearchError> {
        let n = field.normalize;
        Ok(match pred {
            Predicate::Term(v)
            | Predicate::Phrase {
                text: v,
                slop: None,
            } => TypedPredicate::KeywordEq(n.apply(v)),
            Predicate::Phrase { slop: Some(_), .. } => {
                return Err(invalid(format!(
                    "phrase proximity is not supported on keyword field `{}`",
                    field.name
                )));
            }
            Predicate::Wildcard(p) => TypedPredicate::KeywordWildcard(n.apply(p)),
            Predicate::Regex(r) => {
                check_regex(field, r)?;
                TypedPredicate::KeywordRegex {
                    pattern: r.clone(),
                    case_insensitive: n != Normalize::AsIs,
                }
            }
            Predicate::Range { .. } => {
                return Err(invalid(format!(
                    "range queries are not supported on keyword field `{}`",
                    field.name
                )));
            }
            Predicate::Fuzzy { term, distance } => {
                self.require(Operator::Fuzzy)?;
                TypedPredicate::KeywordFuzzy(n.apply(term), *distance)
            }
        })
    }

    fn text(&self, field: &FieldDef, pred: &Predicate) -> Result<TypedPredicate, SearchError> {
        Ok(match pred {
            Predicate::Term(v) => TypedPredicate::TextMatch(v.clone()),
            Predicate::Phrase { text, slop } => {
                if slop.is_some() {
                    self.require(Operator::Proximity)?;
                }
                TypedPredicate::TextPhrase(text.clone(), *slop)
            }
            Predicate::Wildcard(p) => match trailing_prefix(p) {
                Some(prefix) => TypedPredicate::TextPrefix(prefix.to_lowercase()),
                None => {
                    return Err(invalid(format!(
                        "only trailing `*` prefix wildcards (`foo*`) are supported on text field `{}`",
                        field.name
                    )));
                }
            },
            Predicate::Regex(_) => {
                return Err(invalid(format!(
                    "regular expressions are not supported on text field `{}`",
                    field.name
                )));
            }
            Predicate::Range { .. } => {
                return Err(invalid(format!(
                    "range queries are not supported on text field `{}`",
                    field.name
                )));
            }
            Predicate::Fuzzy { term, distance } => {
                self.require(Operator::Fuzzy)?;
                TypedPredicate::TextFuzzy(term.clone(), *distance)
            }
        })
    }

    fn parse_date(&self, field: &FieldDef, v: &str) -> Result<DateValue, SearchError> {
        let bad = || {
            invalid(format!(
                "`{v}` is not a valid date for field `{}` (use YYYY-MM-DD, RFC 3339, `now` or `now-7d`)",
                field.name
            ))
        };
        if v == "now" {
            return Ok(DateValue::Instant(self.now));
        }
        if let Some(rel) = v.strip_prefix("now-") {
            let Some((at, unit)) = rel.char_indices().last() else {
                return Err(bad());
            };
            let n: i64 = rel[..at].parse().map_err(|_| bad())?;
            let unit_secs: i64 = match unit {
                'd' => 86_400,
                'h' => 3_600,
                'm' => 60,
                _ => return Err(bad()),
            };
            let secs = n.checked_mul(unit_secs).ok_or_else(bad)?;
            return self
                .now
                .checked_sub(Duration::seconds(secs))
                .map(DateValue::Instant)
                .ok_or_else(bad);
        }
        if let Ok(date) = Date::parse(v, format_description!("[year]-[month]-[day]")) {
            return Ok(DateValue::Day(date.with_time(Time::MIDNIGHT).assume_utc()));
        }
        OffsetDateTime::parse(v, &Rfc3339)
            .map(DateValue::Instant)
            .map_err(|_| bad())
    }

    fn date(&self, field: &FieldDef, pred: &Predicate) -> Result<TypedPredicate, SearchError> {
        let next_day = |d: OffsetDateTime| {
            d.checked_add(Duration::days(1))
                .ok_or_else(|| invalid(format!("date is out of range for field `{}`", field.name)))
        };
        match pred {
            Predicate::Term(v)
            | Predicate::Phrase {
                text: v,
                slop: None,
            } => Ok(match self.parse_date(field, v)? {
                DateValue::Instant(t) => TypedPredicate::DateEq(t),
                DateValue::Day(d) => {
                    TypedPredicate::DateRange(Bound::Included(d), Bound::Excluded(next_day(d)?))
                }
            }),
            Predicate::Range { lower, upper } => {
                let lower = match lower {
                    Bound::Unbounded => Bound::Unbounded,
                    Bound::Included(v) => match self.parse_date(field, v)? {
                        DateValue::Instant(t) | DateValue::Day(t) => Bound::Included(t),
                    },
                    Bound::Excluded(v) => match self.parse_date(field, v)? {
                        DateValue::Instant(t) => Bound::Excluded(t),
                        DateValue::Day(d) => Bound::Included(next_day(d)?),
                    },
                };
                let upper = match upper {
                    Bound::Unbounded => Bound::Unbounded,
                    Bound::Included(v) => match self.parse_date(field, v)? {
                        DateValue::Instant(t) => Bound::Included(t),
                        DateValue::Day(d) => Bound::Excluded(next_day(d)?),
                    },
                    Bound::Excluded(v) => match self.parse_date(field, v)? {
                        DateValue::Instant(t) | DateValue::Day(t) => Bound::Excluded(t),
                    },
                };
                Ok(TypedPredicate::DateRange(lower, upper))
            }
            _ => Err(unsupported_on(field, pred, "date")),
        }
    }

    fn bare(&self, pred: &Predicate) -> Result<TypedQuery, SearchError> {
        if matches!(
            pred,
            Predicate::Regex(_) | Predicate::Range { .. } | Predicate::Fuzzy { .. }
        ) {
            return Err(invalid("a field is required for this query type"));
        }
        if let Predicate::Phrase { slop: Some(_), .. } = pred {
            self.require(Operator::Proximity)?;
        }
        let mut items = Vec::new();
        for &name in default_fields(self.index, self.viewer) {
            if name == ANY_INDICATOR {
                items.push(match pred {
                    Predicate::Wildcard(p) => {
                        let lower = p.to_lowercase();
                        if lower == *p {
                            TypedQuery::IndicatorAnyWildcard(lower)
                        } else {
                            TypedQuery::Or(vec![
                                TypedQuery::IndicatorAnyWildcard(p.clone()),
                                TypedQuery::IndicatorAnyWildcard(lower),
                            ])
                        }
                    }
                    Predicate::Term(v) | Predicate::Phrase { text: v, .. } => {
                        TypedQuery::IndicatorAny(v.clone())
                    }
                    _ => continue,
                });
                continue;
            }
            let Some(field) = resolve(self.index, name) else {
                continue;
            };
            let typed = match (field.ty, pred) {
                (FieldType::Keyword, Predicate::Term(v) | Predicate::Phrase { text: v, .. }) => {
                    TypedPredicate::KeywordEq(field.normalize.apply(v))
                }
                (FieldType::Keyword, Predicate::Wildcard(p)) => {
                    TypedPredicate::KeywordWildcard(field.normalize.apply(p))
                }
                (FieldType::Text, Predicate::Term(v)) => TypedPredicate::TextMatch(v.clone()),
                (FieldType::Text, Predicate::Phrase { text, slop }) => {
                    TypedPredicate::TextPhrase(text.clone(), *slop)
                }
                (FieldType::Text, Predicate::Wildcard(p)) => match trailing_prefix(p) {
                    Some(prefix) => TypedPredicate::TextPrefix(prefix.to_lowercase()),
                    None => continue,
                },
                _ => continue,
            };
            items.push(TypedQuery::Field { field, pred: typed });
        }
        match items.len() {
            0 => Err(invalid("no default field accepts this value")),
            1 => Ok(items.remove(0)),
            _ => Ok(TypedQuery::Or(items)),
        }
    }
}

/// `PostgreSQL`'s largest regular-expression repetition count (`DUPMAX`).
const MAX_REPETITION: u16 = 255;

/// Check that `r` stays in the regular-expression subset that `PostgreSQL`
/// `~` and Lucene `regexp` read the same way: literals, `.`, classes,
/// groups, `|`, `* + ?`, `{n}`/`{n,}`/`{n,m}` (counts up to 255) and
/// `\d \s \w` (plus negations).
fn check_regex(field: &FieldDef, r: &str) -> Result<(), SearchError> {
    let bad = |what: String| {
        invalid(format!(
            "unsupported regular expression for field `{}`: {what}",
            field.name
        ))
    };
    let mut chars = r.chars().peekable();
    // Inside `[...]`; `class_start` while no member has been read yet.
    let mut in_class = false;
    let mut class_start = false;
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                None => return Err(bad("trailing backslash".into())),
                Some(n) if n.is_ascii_alphanumeric() && !"dDsSwW".contains(n) => {
                    return Err(bad(format!("escape `\\{n}`")));
                }
                Some(_) => {}
            }
            class_start = false;
            continue;
        }
        if in_class {
            match c {
                ']' if class_start => return Err(bad("empty character class".into())),
                ']' => in_class = false,
                '[' => return Err(bad("nested character class".into())),
                '-' | '&' | '~' if chars.peek() == Some(&c) => {
                    return Err(bad(format!("`{c}{c}` in a character class")));
                }
                _ => {}
            }
            class_start = false;
            continue;
        }
        match c {
            '[' => {
                in_class = true;
                class_start = true;
                chars.next_if_eq(&'^');
            }
            '^' | '$' => {
                return Err(bad(format!(
                    "`{c}` (the whole value must match; anchors are implicit)"
                )));
            }
            '#' | '@' | '&' | '<' | '>' | '~' | '"' => {
                return Err(bad(format!("`{c}` must be escaped")));
            }
            '(' if chars.peek() == Some(&'?') => {
                return Err(bad("`(?` groups and flags".into()));
            }
            '{' => {
                let mut body = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(d) if d.is_ascii_digit() || d == ',' => body.push(d),
                        _ => return Err(bad("malformed `{...}` repetition".into())),
                    }
                }
                let (min, max) = body.split_once(',').unwrap_or((&body, ""));
                if min.is_empty() || max.contains(',') {
                    return Err(bad("malformed `{...}` repetition".into()));
                }
                for count in [min, max] {
                    if !count.is_empty()
                        && count.parse::<u16>().ok().is_none_or(|n| n > MAX_REPETITION)
                    {
                        return Err(bad(format!(
                            "repetition count `{count}` exceeds {MAX_REPETITION}"
                        )));
                    }
                }
            }
            _ => {}
        }
    }
    if in_class {
        return Err(bad("unterminated character class".into()));
    }
    regex::Regex::new(&format!("^(?:{r})$")).map_err(|e| bad(e.to_string()))?;
    Ok(())
}

fn kind_name(pred: &Predicate) -> &'static str {
    match pred {
        Predicate::Term(_) => "terms",
        Predicate::Phrase { slop: None, .. } => "phrases",
        Predicate::Phrase { slop: Some(_), .. } => "phrase proximity",
        Predicate::Wildcard(_) => "wildcards",
        Predicate::Regex(_) => "regular expressions",
        Predicate::Range { .. } => "range queries",
        Predicate::Fuzzy { .. } => "fuzzy queries",
    }
}

fn unsupported_on(field: &FieldDef, pred: &Predicate, ty: &str) -> SearchError {
    invalid(format!(
        "{} are not supported on {ty} field `{}`",
        kind_name(pred),
        field.name
    ))
}

fn integer(field: &FieldDef, pred: &Predicate) -> Result<TypedPredicate, SearchError> {
    let parse = |v: &str| {
        v.parse::<i64>().map_err(|_| {
            invalid(format!(
                "`{v}` is not a valid integer for field `{}`",
                field.name
            ))
        })
    };
    let bound = |b: &Bound<String>| -> Result<Bound<i64>, SearchError> {
        Ok(match b {
            Bound::Included(v) => Bound::Included(parse(v)?),
            Bound::Excluded(v) => Bound::Excluded(parse(v)?),
            Bound::Unbounded => Bound::Unbounded,
        })
    };
    match pred {
        Predicate::Term(v)
        | Predicate::Phrase {
            text: v,
            slop: None,
        } => Ok(TypedPredicate::IntEq(parse(v)?)),
        Predicate::Range { lower, upper } => {
            Ok(TypedPredicate::IntRange(bound(lower)?, bound(upper)?))
        }
        _ => Err(unsupported_on(field, pred, "integer")),
    }
}

fn enumeration(
    field: &FieldDef,
    values: &'static [&'static str],
    pred: &Predicate,
) -> Result<TypedPredicate, SearchError> {
    match pred {
        Predicate::Term(v)
        | Predicate::Phrase {
            text: v,
            slop: None,
        } => values
            .iter()
            .find(|allowed| allowed.eq_ignore_ascii_case(v))
            .map(|&allowed| TypedPredicate::EnumEq(allowed))
            .ok_or_else(|| invalid(format!("`{v}` must be one of: {}", values.join(", ")))),
        _ => Err(unsupported_on(field, pred, "enum")),
    }
}

fn boolean(field: &FieldDef, pred: &Predicate) -> Result<TypedPredicate, SearchError> {
    match pred {
        Predicate::Term(v)
        | Predicate::Phrase {
            text: v,
            slop: None,
        } => {
            if v.eq_ignore_ascii_case("true") {
                Ok(TypedPredicate::BoolEq(true))
            } else if v.eq_ignore_ascii_case("false") {
                Ok(TypedPredicate::BoolEq(false))
            } else {
                Err(invalid(format!(
                    "`{v}` must be `true` or `false` for field `{}`",
                    field.name
                )))
            }
        }
        _ => Err(unsupported_on(field, pred, "boolean")),
    }
}

/// Resolve fields and type the predicates of `q` against `index` as `viewer`
/// may search it.
///
/// `supports` reports which optional [`Operator`]s the backend implements;
/// `now` anchors relative dates (`now-7d`). Bare terms skip report content
/// that [`crate::fields::searches_reports`] denies `viewer`.
///
/// # Errors
///
/// [`SearchError::InvalidParam`] (on `q`) for unknown fields, report-content
/// fields denied to `viewer` and values the field type rejects, and
/// [`SearchError::Unsupported`] for operators the backend lacks.
pub fn type_query(
    index: SearchIndex,
    viewer: &Viewer,
    q: &Query,
    supports: &dyn Fn(Operator) -> bool,
    now: OffsetDateTime,
) -> Result<TypedQuery, SearchError> {
    Typer {
        index,
        viewer,
        supports,
        now,
    }
    .query(q)
}
