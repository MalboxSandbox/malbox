//! [`TypedQuery`] to `OpenSearch` query DSL.

use std::ops::Bound;

use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::SearchError;
use crate::fields::{ACL, ANY_INDICATOR, CUSTOM_INDICATORS, FieldDef, custom_indicator_term};
use crate::query::{TypedPredicate, TypedQuery};

fn rfc3339(t: &OffsetDateTime) -> Result<Value, SearchError> {
    t.format(&Rfc3339)
        .map(Value::from)
        .map_err(|e| SearchError::invalid_query(format!("date out of range: {e}")))
}

/// `range` on `path`; both bounds open means the field merely exists.
fn range<T>(
    path: &str,
    lower: &Bound<T>,
    upper: &Bound<T>,
    value: impl Fn(&T) -> Result<Value, SearchError>,
) -> Result<Value, SearchError> {
    let mut bounds = Map::new();
    match lower {
        Bound::Included(v) => {
            bounds.insert("gte".into(), value(v)?);
        }
        Bound::Excluded(v) => {
            bounds.insert("gt".into(), value(v)?);
        }
        Bound::Unbounded => {}
    }
    match upper {
        Bound::Included(v) => {
            bounds.insert("lte".into(), value(v)?);
        }
        Bound::Excluded(v) => {
            bounds.insert("lt".into(), value(v)?);
        }
        Bound::Unbounded => {}
    }
    if bounds.is_empty() {
        return Ok(json!({ "exists": { "field": path } }));
    }
    Ok(json!({ "range": { path: bounds } }))
}

fn term(path: &str, value: impl Into<Value>) -> Value {
    json!({ "term": { path: value.into() } })
}

fn predicate(path: &str, pred: &TypedPredicate) -> Result<Value, SearchError> {
    use TypedPredicate::{
        BoolEq, DateEq, DateRange, EnumEq, Exists, IntEq, IntRange, KeywordEq, KeywordFuzzy,
        KeywordRegex, KeywordWildcard, TextFuzzy, TextMatch, TextPhrase, TextPrefix,
    };
    Ok(match pred {
        KeywordEq(v) => term(path, v.as_str()),
        KeywordWildcard(p) => json!({ "wildcard": { path: { "value": p } } }),
        KeywordRegex {
            pattern,
            case_insensitive,
        } => {
            json!({ "regexp": { path: { "value": pattern, "case_insensitive": case_insensitive } } })
        }
        KeywordFuzzy(t, d) => json!({ "fuzzy": { path: { "value": t, "fuzziness": d } } }),
        TextMatch(v) => json!({ "match": { path: { "query": v, "operator": "and" } } }),
        TextPhrase(v, slop) => {
            json!({ "match_phrase": { path: { "query": v, "slop": slop.unwrap_or(0) } } })
        }
        TextPrefix(p) => json!({ "prefix": { path: p } }),
        TextFuzzy(t, d) => {
            json!({ "match": { path: { "query": t, "operator": "and", "fuzziness": d } } })
        }
        IntEq(v) => term(path, *v),
        IntRange(lower, upper) => range(path, lower, upper, |v| Ok(Value::from(*v)))?,
        DateEq(t) => term(path, rfc3339(t)?),
        DateRange(lower, upper) => range(path, lower, upper, rfc3339)?,
        EnumEq(v) => term(path, *v),
        BoolEq(v) => term(path, *v),
        Exists => json!({ "exists": { "field": path } }),
    })
}

/// `s` as a Lucene regular expression matching it literally.
fn regex_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for c in s.chars() {
        if !c.is_ascii_alphanumeric() && c != '_' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `pred` on custom kind `name`, whose values are the `name`-tagged terms of
/// [`CUSTOM_INDICATORS`]: every pattern is anchored behind the tag, so it
/// only ever matches values of this kind.
fn custom_predicate(name: &str, pred: &TypedPredicate) -> Result<Value, SearchError> {
    let tag = custom_indicator_term(name, "");
    Ok(match pred {
        TypedPredicate::KeywordEq(v) => term(CUSTOM_INDICATORS, custom_indicator_term(name, v)),
        TypedPredicate::KeywordWildcard(p) => {
            json!({ "wildcard": { CUSTOM_INDICATORS: { "value": format!("{tag}{p}") } } })
        }
        TypedPredicate::KeywordRegex {
            pattern,
            case_insensitive,
        } => json!({ "regexp": { CUSTOM_INDICATORS: {
            "value": format!("{}({pattern})", regex_literal(&tag)),
            "case_insensitive": case_insensitive,
        } } }),
        TypedPredicate::KeywordFuzzy(t, d) => json!({ "fuzzy": { CUSTOM_INDICATORS: {
            "value": format!("{tag}{t}"),
            "fuzziness": d,
            "prefix_length": tag.chars().count(),
        } } }),
        TypedPredicate::Exists => json!({ "prefix": { CUSTOM_INDICATORS: tag } }),
        other => {
            return Err(SearchError::Internal(format!(
                "{other:?} on custom indicator kind `{name}`"
            )));
        }
    })
}

/// `pred` on `field`, at its `os_path` or, for custom kinds, in [`CUSTOM_INDICATORS`].
fn field_predicate(field: &FieldDef, pred: &TypedPredicate) -> Result<Value, SearchError> {
    if field.os_path != CUSTOM_INDICATORS {
        return predicate(&field.os_path, pred);
    }
    let name = field.name.strip_prefix("custom.").ok_or_else(|| {
        SearchError::Internal(format!("`{}` is not a custom indicator kind", field.name))
    })?;
    custom_predicate(name, pred)
}

fn list(items: &[TypedQuery]) -> Result<Vec<Value>, SearchError> {
    items.iter().map(compile).collect()
}

/// Compile `q` into a query clause; field paths are the registry's `os_path`,
/// with custom kinds matched as tagged terms of [`CUSTOM_INDICATORS`].
///
/// # Errors
///
/// [`SearchError::InvalidParam`] on `q` for dates that cannot be formatted;
/// [`SearchError::Internal`] for a predicate no keyword field produces on a custom kind.
pub(crate) fn compile(q: &TypedQuery) -> Result<Value, SearchError> {
    Ok(match q {
        TypedQuery::MatchAll => json!({ "match_all": {} }),
        TypedQuery::And(items) => json!({ "bool": { "filter": list(items)? } }),
        TypedQuery::Or(items) => {
            json!({ "bool": { "should": list(items)?, "minimum_should_match": 1 } })
        }
        TypedQuery::Not(inner) => json!({ "bool": { "must_not": [compile(inner)?] } }),
        TypedQuery::Field { field, pred } => field_predicate(field, pred)?,
        TypedQuery::IndicatorAny(v) => {
            let lower = v.to_lowercase();
            let values = if lower == *v {
                vec![v.clone()]
            } else {
                vec![v.clone(), lower]
            };
            json!({ "terms": { ANY_INDICATOR: values } })
        }
        TypedQuery::IndicatorAnyWildcard(p) => {
            json!({ "wildcard": { ANY_INDICATOR: { "value": p } } })
        }
        TypedQuery::Visible(viewer) => match viewer.audience() {
            None => json!({ "match_all": {} }),
            Some(tokens) => json!({ "terms": { ACL: tokens } }),
        },
    })
}

#[cfg(test)]
mod tests {
    use malbox_database::Viewer;
    use time::macros::datetime;

    use super::*;
    use crate::index::SearchIndex;
    use crate::query::{parse, type_query};

    fn compiled(index: SearchIndex, q: &str) -> Value {
        let parsed = parse(q).expect("parse");
        let typed = type_query(
            index,
            &Viewer::All,
            &parsed,
            &|_| true,
            datetime!(2026-11-28 12:00 UTC),
        )
        .expect("type");
        compile(&typed).expect("compile")
    }

    #[test]
    fn visibility_filters_on_audience_tokens() {
        let user = uuid::Uuid::from_u128(7);
        assert_eq!(
            compile(&TypedQuery::Visible(Viewer::User(user))).expect("compile"),
            json!({ "terms": { "acl": ["instance", format!("u:{user}")] } })
        );
        assert_eq!(
            compile(&TypedQuery::Visible(Viewer::All)).expect("compile"),
            json!({ "match_all": {} })
        );
    }

    #[test]
    fn and_with_negation() {
        assert_eq!(
            compiled(SearchIndex::Samples, "verdict:malicious AND -label:x"),
            json!({ "bool": { "filter": [
                { "term": { "verdict": "malicious" } },
                { "bool": { "must_not": [{ "term": { "labels": "x" } }] } },
            ] } })
        );
    }

    #[test]
    fn half_open_integer_range() {
        assert_eq!(
            compiled(SearchIndex::Samples, "score:[50 TO *]"),
            json!({ "range": { "score": { "gte": 50 } } })
        );
        assert_eq!(
            compiled(SearchIndex::Samples, "score:[* TO *]"),
            json!({ "exists": { "field": "score" } })
        );
    }

    #[test]
    fn indicator_wildcard_uses_kind_path() {
        assert_eq!(
            compiled(SearchIndex::Results, "network.domain:evil*"),
            json!({ "wildcard": { "network.domain": { "value": "evil*" } } })
        );
    }

    #[test]
    fn bare_term_on_results() {
        assert_eq!(
            compiled(SearchIndex::Results, "evil.example"),
            json!({ "bool": { "should": [
                { "match": { "summary": { "query": "evil.example", "operator": "and" } } },
                { "term": { "labels": "evil.example" } },
                { "terms": { "indicator_values": ["evil.example"] } },
            ], "minimum_should_match": 1 } })
        );
    }

    #[test]
    fn bare_term_matches_raw_and_lowercased_indicator() {
        assert_eq!(
            compiled(SearchIndex::Samples, "Evil.Example")["bool"]["should"][4],
            json!({ "terms": { "indicator_values": ["Evil.Example", "evil.example"] } })
        );
    }

    #[test]
    fn bare_wildcard_matches_typed_and_lowercased_indicator() {
        assert_eq!(
            compiled(SearchIndex::Results, r"Evil\*X*")["bool"]["should"][1],
            json!({ "bool": { "should": [
                { "wildcard": { "indicator_values": { "value": r"Evil\*X*" } } },
                { "wildcard": { "indicator_values": { "value": r"evil\*x*" } } },
            ], "minimum_should_match": 1 } })
        );
    }

    #[test]
    fn regex_on_normalized_fields_ignores_case() {
        assert_eq!(
            compiled(SearchIndex::Samples, "sha256:/ABC.*/"),
            json!({ "regexp": { "sha256": { "value": "ABC.*", "case_insensitive": true } } })
        );
        assert_eq!(
            compiled(SearchIndex::Results, "type:/[a-z]+/"),
            json!({ "regexp": { "type": { "value": "[a-z]+", "case_insensitive": false } } })
        );
    }

    #[test]
    fn dates_fuzzy_and_phrases() {
        assert_eq!(
            compiled(SearchIndex::Tasks, "created:>now-1d"),
            json!({ "range": { "created": { "gt": "2026-11-27T12:00:00Z" } } })
        );
        assert_eq!(
            compiled(SearchIndex::Results, "summary:comand~1"),
            json!({ "match": { "summary": { "query": "comand", "operator": "and", "fuzziness": 1 } } })
        );
        assert_eq!(
            compiled(SearchIndex::Results, "summary:\"command server\"~2"),
            json!({ "match_phrase": { "summary": { "query": "command server", "slop": 2 } } })
        );
        assert_eq!(
            compiled(SearchIndex::Tasks, "partial:true"),
            json!({ "term": { "partial": true } })
        );
    }

    #[test]
    fn custom_kinds_query_their_tagged_terms() {
        assert_eq!(
            compiled(SearchIndex::Samples, "custom.my_tag.sub:Mixed"),
            json!({ "term": { "custom_indicators": "my_tag.sub\u{1f}Mixed" } })
        );
        assert_eq!(
            compiled(SearchIndex::Results, "custom.my_tag:ev*l"),
            json!({ "wildcard": { "custom_indicators": { "value": "my_tag\u{1f}ev*l" } } })
        );
        assert_eq!(
            compiled(SearchIndex::Samples, "custom.my_tag.sub:/a|b+/"),
            json!({ "regexp": { "custom_indicators": {
                "value": "my_tag\\.sub\\\u{1f}(a|b+)",
                "case_insensitive": false,
            } } })
        );
        assert_eq!(
            compiled(SearchIndex::Samples, "custom.my_tag:abc~1"),
            json!({ "fuzzy": { "custom_indicators": {
                "value": "my_tag\u{1f}abc",
                "fuzziness": 1,
                "prefix_length": 7,
            } } })
        );
        assert_eq!(
            compiled(SearchIndex::Results, "-_exists_:custom.my_tag"),
            json!({ "bool": { "must_not": [
                { "prefix": { "custom_indicators": "my_tag\u{1f}" } },
            ] } })
        );
    }
}
