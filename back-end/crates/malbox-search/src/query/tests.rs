use std::ops::Bound;

use malbox_database::Viewer;
use time::macros::datetime;

use super::*;
use crate::error::SearchError;
use crate::index::SearchIndex;

fn field(name: &str, pred: Predicate) -> Query {
    Query::Field {
        field: name.into(),
        pred,
    }
}

fn term(v: &str) -> Predicate {
    Predicate::Term(v.into())
}

fn p(q: &str) -> Query {
    parse(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"))
}

#[test]
fn parses_and_of_fields() {
    assert_eq!(
        p("verdict:malicious AND network.domain:evil.example"),
        Query::And(vec![
            field("verdict", term("malicious")),
            field("network.domain", term("evil.example")),
        ])
    );
}

#[test]
fn juxtaposition_binds_tighter_than_or() {
    assert_eq!(
        p("a b OR c"),
        Query::Or(vec![
            Query::And(vec![Query::Bare(term("a")), Query::Bare(term("b"))]),
            Query::Bare(term("c")),
        ])
    );
}

#[test]
fn parses_operators_and_values() {
    assert_eq!(
        p("-label:x"),
        Query::Not(Box::new(field("label", term("x"))))
    );
    assert_eq!(
        p("NOT label:x"),
        Query::Not(Box::new(field("label", term("x"))))
    );
    assert_eq!(
        p("tag:(a OR b)"),
        Query::Or(vec![field("tag", term("a")), field("tag", term("b"))])
    );
    assert_eq!(
        p("tag:(a b)"),
        Query::Or(vec![field("tag", term("a")), field("tag", term("b"))])
    );
    assert_eq!(
        p("score:[50 TO *]"),
        field(
            "score",
            Predicate::Range {
                lower: Bound::Included("50".into()),
                upper: Bound::Unbounded,
            }
        )
    );
    assert_eq!(
        p("score:{1 TO 5}"),
        field(
            "score",
            Predicate::Range {
                lower: Bound::Excluded("1".into()),
                upper: Bound::Excluded("5".into()),
            }
        )
    );
    assert_eq!(
        p("score:>=70"),
        field(
            "score",
            Predicate::Range {
                lower: Bound::Included("70".into()),
                upper: Bound::Unbounded,
            }
        )
    );
    assert_eq!(
        p(r#""quoted \"phrase\"""#),
        Query::Bare(Predicate::Phrase {
            text: r#"quoted "phrase""#.into(),
            slop: None,
        })
    );
    assert_eq!(p("/ev.l/"), Query::Bare(Predicate::Regex("ev.l".into())));
    assert_eq!(
        p(r"/a\/b\./"),
        Query::Bare(Predicate::Regex(r"a/b\.".into()))
    );
    assert_eq!(p("foo*"), Query::Bare(Predicate::Wildcard("foo*".into())));
    assert_eq!(p(r"foo\*"), Query::Bare(term("foo*")));
    assert_eq!(
        p(r"f\?o*"),
        Query::Bare(Predicate::Wildcard(r"f\?o*".into()))
    );
    assert_eq!(
        p("foo~1"),
        Query::Bare(Predicate::Fuzzy {
            term: "foo".into(),
            distance: 1,
        })
    );
    assert_eq!(
        p("foo~"),
        Query::Bare(Predicate::Fuzzy {
            term: "foo".into(),
            distance: 2,
        })
    );
    assert_eq!(
        p(r#""a b"~3"#),
        Query::Bare(Predicate::Phrase {
            text: "a b".into(),
            slop: Some(3),
        })
    );
    assert_eq!(p("_exists_:summary"), Query::Exists("summary".into()));
    assert_eq!(p("*"), Query::MatchAll);
    assert_eq!(p("   "), Query::MatchAll);
    assert_eq!(p("foo-bar"), Query::Bare(term("foo-bar")));
}

fn parse_err(q: &str) -> QueryError {
    parse(q).expect_err(q)
}

#[test]
fn parse_errors() {
    let e = parse_err("verdict:");
    assert!(e.message.contains("missing value"), "{e}");
    assert_eq!(e.position, 8);
    let e = parse_err("(a");
    assert!(e.message.contains("unbalanced"), "{e}");
    assert_eq!(e.position, 0);
    let e = parse_err(&"a".repeat(4097));
    assert!(e.message.contains("longer than"), "{e}");
    let many = vec!["x"; 257].join(" ");
    let e = parse_err(&many);
    assert!(e.message.contains("more than 256"), "{e}");
    assert!(parse(&vec!["x"; 256].join(" ")).is_ok());
    let deep = format!("{}a{}", "(".repeat(33), ")".repeat(33));
    assert!(parse_err(&deep).message.contains("nests deeper"));
    assert!(parse_err("foo~3").message.contains("distance"));
    assert!(parse_err("\"open").message.contains("unterminated"));
    assert!(parse_err("score:[1 TO 5").message.contains("unterminated"));
    assert!(parse_err("score:[1 5]").message.contains("TO"));
    assert!(parse_err("a )").message.contains("unexpected"));
    assert_eq!(
        e.to_string(),
        format!("{} at position {}", e.message, e.position)
    );
}

fn typed_as(viewer: &Viewer, index: SearchIndex, q: &str) -> Result<TypedQuery, SearchError> {
    type_query(
        index,
        viewer,
        &p(q),
        &|_| false,
        datetime!(2026-11-28 12:00 UTC),
    )
}

fn typed(index: SearchIndex, q: &str) -> Result<TypedQuery, SearchError> {
    typed_as(&Viewer::All, index, q)
}

fn typed_ok(index: SearchIndex, q: &str) -> TypedQuery {
    typed(index, q).unwrap_or_else(|e| panic!("type `{q}`: {e}"))
}

fn pred_of(q: &TypedQuery) -> &TypedPredicate {
    match q {
        TypedQuery::Field { pred, .. } => pred,
        other => panic!("not a field query: {other:?}"),
    }
}

fn invalid_message(r: Result<TypedQuery, SearchError>) -> String {
    match r {
        Err(SearchError::InvalidParam {
            param: "q",
            message,
        }) => message,
        other => panic!("expected invalid q, got {other:?}"),
    }
}

#[test]
fn typing() {
    assert_eq!(
        pred_of(&typed_ok(SearchIndex::Samples, "verdict:MALICIOUS")),
        &TypedPredicate::EnumEq("malicious")
    );
    assert!(invalid_message(typed(SearchIndex::Samples, "size:abc")).contains("integer"));
    assert!(invalid_message(typed(SearchIndex::Samples, "type:[a TO b]")).contains("range"));
    assert!(invalid_message(typed(SearchIndex::Results, "summary:/x/")).contains("regular"));
    assert_eq!(
        pred_of(&typed_ok(SearchIndex::Samples, "created:2026-11-28")),
        &TypedPredicate::DateRange(
            Bound::Included(datetime!(2026-11-28 0:00 UTC)),
            Bound::Excluded(datetime!(2026-11-29 0:00 UTC)),
        )
    );
    assert_eq!(
        pred_of(&typed_ok(SearchIndex::Tasks, "created:>now-7d")),
        &TypedPredicate::DateRange(
            Bound::Excluded(datetime!(2026-11-21 12:00 UTC)),
            Bound::Unbounded,
        )
    );
    assert!(matches!(
        typed(SearchIndex::Results, "summary:foo~1"),
        Err(SearchError::Unsupported(_))
    ));
    assert!(matches!(
        typed(SearchIndex::Results, "summary:\"a b\"~2"),
        Err(SearchError::Unsupported(_))
    ));
    assert!(
        type_query(
            SearchIndex::Results,
            &Viewer::All,
            &p("summary:foo~1"),
            &|_| true,
            datetime!(2026-11-28 12:00 UTC)
        )
        .is_ok()
    );
    assert_eq!(
        pred_of(&typed_ok(SearchIndex::Samples, "hash.sha256:ABC")),
        &TypedPredicate::KeywordEq("abc".into())
    );
    let custom = typed_ok(SearchIndex::Samples, "custom.my_tag:x");
    let TypedQuery::Field { field, pred } = &custom else {
        panic!("custom field: {custom:?}");
    };
    assert!(field.indicator);
    assert_eq!(pred, &TypedPredicate::KeywordEq("x".into()));
    assert_eq!(
        invalid_message(typed(SearchIndex::Samples, "nonexistent:x")),
        "unknown field `nonexistent` for index samples"
    );
    assert_eq!(
        pred_of(&typed_ok(SearchIndex::Samples, "score:[50 TO *]")),
        &TypedPredicate::IntRange(Bound::Included(50), Bound::Unbounded)
    );
    assert_eq!(
        pred_of(&typed_ok(SearchIndex::Results, "summary:comm*")),
        &TypedPredicate::TextPrefix("comm".into())
    );
    assert!(invalid_message(typed(SearchIndex::Results, "summary:c*m")).contains("prefix"));
    assert!(invalid_message(typed(SearchIndex::Samples, "/x/")).contains("field is required"));
    assert!(invalid_message(typed(SearchIndex::Samples, "verdict:bad")).contains("one of"));
    assert_eq!(
        pred_of(&typed_ok(SearchIndex::Tasks, "partial:true")),
        &TypedPredicate::BoolEq(true)
    );
    assert_eq!(
        pred_of(&typed_ok(SearchIndex::Results, "_exists_:summary")),
        &TypedPredicate::Exists
    );
}

#[test]
fn sample_report_content_needs_every_task() {
    let user = Viewer::User(uuid::Uuid::nil());
    for q in [
        "network.domain:evil.example",
        "_exists_:label",
        "-ttp:T1059",
    ] {
        assert!(
            invalid_message(typed_as(&user, SearchIndex::Samples, q))
                .contains("search it on the results index"),
            "{q}"
        );
        typed_ok(SearchIndex::Samples, q);
        assert!(typed_as(&user, SearchIndex::Results, q).is_ok(), "{q}");
    }
}

#[test]
fn bare_terms_expand_over_default_fields() {
    let q = typed_ok(SearchIndex::Samples, "ABC");
    let TypedQuery::Or(items) = q else {
        panic!("expected Or");
    };
    assert_eq!(items.len(), 5);
    assert_eq!(pred_of(&items[0]), &TypedPredicate::KeywordEq("abc".into()));
    assert_eq!(items[4], TypedQuery::IndicatorAny("ABC".into()));

    let user = Viewer::User(uuid::Uuid::nil());
    let TypedQuery::Or(items) = typed_as(&user, SearchIndex::Samples, "ABC").expect("type") else {
        panic!("expected Or");
    };
    assert_eq!(items.len(), 4);
    assert!(
        items
            .iter()
            .all(|q| matches!(q, TypedQuery::Field { field, .. } if !field.indicator)),
        "{items:?}"
    );

    let TypedQuery::Or(items) = typed_ok(SearchIndex::Results, "comm*") else {
        panic!("expected Or");
    };
    assert_eq!(
        pred_of(&items[0]),
        &TypedPredicate::TextPrefix("comm".into())
    );
    assert_eq!(
        pred_of(&items[1]),
        &TypedPredicate::KeywordWildcard("comm*".into())
    );
    assert_eq!(items[2], TypedQuery::IndicatorAnyWildcard("comm*".into()));

    let TypedQuery::Or(items) = typed_ok(SearchIndex::Results, r"Evil\?Corp*") else {
        panic!("expected Or");
    };
    assert_eq!(
        items.last(),
        Some(&TypedQuery::Or(vec![
            TypedQuery::IndicatorAnyWildcard(r"Evil\?Corp*".into()),
            TypedQuery::IndicatorAnyWildcard(r"evil\?corp*".into()),
        ]))
    );
}

#[test]
fn out_of_range_dates_are_errors() {
    for q in [
        "created:>now-999999999999999d",
        "created:9999-12-31",
        "created:[* TO 9999-12-31]",
        "created:now-5é",
        "created:now-",
    ] {
        invalid_message(typed(SearchIndex::Tasks, q));
    }
}

#[test]
fn regexes_limited_to_the_shared_subset() {
    for q in [
        r"network.domain:/evil\..*/",
        "type:/[a-z]+(-[0-9]{2,3})?/",
        "type:/[^.]+|x{2}|y{1,}/",
        r"type:/\d+\s\w/",
        "type:/a{255}/",
        "type:/a{0,255}/",
    ] {
        assert!(
            matches!(
                pred_of(&typed_ok(SearchIndex::Results, q)),
                TypedPredicate::KeywordRegex { .. }
            ),
            "{q}"
        );
    }
    for q in [
        "type:/(?i)x/",
        "type:/a&b/",
        "type:/a~b/",
        "type:/<1-5>/",
        "type:/^a/",
        "type:/a$/",
        "type:/a(/",
        r"type:/\bfoo/",
        "type:/[[a]]/",
        "type:/[]/",
        "type:/[a--b]/",
        "type:/a{,2}/",
        "type:/[a/",
        "type:/a{256}/",
        "type:/a{1,256}/",
        "type:/a{99999999999999999999}/",
        "type:/a{1,2,3}/",
    ] {
        assert!(
            invalid_message(typed(SearchIndex::Results, q)).contains("regular expression"),
            "{q}"
        );
    }
}

#[test]
fn regexes_ignore_case_on_normalized_fields() {
    assert_eq!(
        pred_of(&typed_ok(SearchIndex::Samples, r"sha256:/ABC\D*/")),
        &TypedPredicate::KeywordRegex {
            pattern: r"ABC\D*".into(),
            case_insensitive: true,
        }
    );
    assert_eq!(
        pred_of(&typed_ok(SearchIndex::Results, "type:/PE.*/")),
        &TypedPredicate::KeywordRegex {
            pattern: "PE.*".into(),
            case_insensitive: false,
        }
    );
}
