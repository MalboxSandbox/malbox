//! `TypedQuery` → SQL `WHERE` clause over the base tables.

use std::ops::Bound;

use malbox_database::Viewer;
use sqlx::{Encode, Postgres, QueryBuilder, Type};

use crate::error::SearchError;
use crate::fields::FieldDef;
use crate::index::SearchIndex;
use crate::query::{TypedPredicate, TypedQuery};

/// The query builder used by the backend.
pub(crate) type Qb = QueryBuilder<Postgres>;

/// Per-index SQL fragments.
#[derive(Debug, Clone, Copy)]
pub(crate) struct IndexSql {
    /// `FROM` clause body.
    pub(crate) from: &'static str,
    /// Entity id expression (`bigint`).
    pub(crate) owner: &'static str,
    /// Creation time expression (`timestamptz`).
    pub(crate) created: &'static str,
    /// `search_indicators` column holding the entity id, if the index has indicators.
    pub(crate) indicator_col: Option<&'static str>,
}

pub(crate) fn index_sql(index: SearchIndex) -> IndexSql {
    match index {
        SearchIndex::Samples => IndexSql {
            from: "samples s LEFT JOIN sample_verdicts v ON v.sample_id = s.id \
                   LEFT JOIN LATERAL (SELECT ta.artifact_type FROM task_artifacts ta \
                   WHERE ta.sample_id = s.id ORDER BY ta.id DESC LIMIT 1) lt ON true",
            owner: "s.id::bigint",
            created: "s.created_at",
            indicator_col: Some("sample_id"),
        },
        SearchIndex::Tasks => IndexSql {
            from: "tasks t LEFT JOIN samples s ON s.id = t.sample_id",
            owner: "t.id::bigint",
            created: "(t.created_on AT TIME ZONE 'UTC')",
            indicator_col: None,
        },
        SearchIndex::Results => IndexSql {
            from: "plugin_reports pr JOIN task_artifacts ta ON ta.id = pr.artifact_id \
                   LEFT JOIN jobs j ON j.id = pr.job_id",
            owner: "pr.id::bigint",
            created: "pr.created_on",
            indicator_col: Some("report_id"),
        },
        SearchIndex::Indicators => IndexSql {
            from: "indicators i LEFT JOIN LATERAL (SELECT count(*)::bigint AS n, \
                   min(ss.seen_on) AS first, max(ss.seen_on) AS last FROM indicator_sightings ss \
                   WHERE ss.indicator_id = i.id) st ON true",
            owner: "i.id",
            created: "i.created_on",
            indicator_col: None,
        },
    }
}

/// How a field maps onto SQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PgField {
    /// A single-valued expression.
    Scalar(&'static str),
    /// An array expression.
    Array(&'static str),
    /// A full-text expression.
    Text(&'static str),
    /// Values from a correlated subquery: `FROM ... WHERE <correlation>`.
    Correlated {
        from_where: &'static str,
        value: &'static str,
    },
    /// An indicator kind, stored in `search_indicators`.
    Indicator,
}

const SAMPLE_LABELS: &str = "FROM plugin_reports pr JOIN task_artifacts ta ON ta.id = pr.artifact_id \
     CROSS JOIN LATERAL unnest(pr.labels) AS e(v) WHERE ta.sample_id = s.id";
const SAMPLE_TTPS: &str = "FROM plugin_reports pr JOIN task_artifacts ta ON ta.id = pr.artifact_id \
     CROSS JOIN LATERAL jsonb_array_elements(pr.ttps) AS e(t) WHERE ta.sample_id = s.id";
const TTP_VALUE: &str = "upper(e.t->>'id')";
const SOURCE: &str = "(CASE WHEN j.kind = 'detonation' THEN 'dynamic' ELSE 'static' END)";

pub(crate) fn pg_field(index: SearchIndex, field: &FieldDef) -> Result<PgField, SearchError> {
    use PgField::{Array, Correlated, Scalar, Text};
    if field.indicator {
        return Ok(PgField::Indicator);
    }
    let mapped = match (index, field.name.as_ref()) {
        (SearchIndex::Samples, "id") => Scalar("s.id::bigint"),
        (SearchIndex::Samples | SearchIndex::Tasks, "sha256") => Scalar("s.sha256"),
        (SearchIndex::Samples, "sha1") => Scalar("s.sha1"),
        (SearchIndex::Samples, "md5") => Scalar("s.md5"),
        (SearchIndex::Samples, "sha512") => Scalar("s.sha512"),
        (SearchIndex::Samples, "ssdeep") => Scalar("s.ssdeep"),
        (SearchIndex::Samples, "size") => Scalar("s.file_size::bigint"),
        (SearchIndex::Samples, "magic") => Text("s.file_type"),
        (SearchIndex::Samples, "type") => Scalar("lt.artifact_type"),
        (SearchIndex::Samples, "created") => Scalar("s.created_at"),
        (SearchIndex::Samples, "verdict") => Scalar("v.classification::text"),
        (SearchIndex::Samples, "score") => Scalar("v.score::bigint"),
        (SearchIndex::Samples, "task_count") => Scalar("coalesce(v.task_count, 0)::bigint"),
        (SearchIndex::Samples, "plugin") => Array("v.plugin_names"),
        (SearchIndex::Samples, "label") => Correlated {
            from_where: SAMPLE_LABELS,
            value: "e.v",
        },
        (SearchIndex::Samples, "ttp") => Correlated {
            from_where: SAMPLE_TTPS,
            value: TTP_VALUE,
        },
        (SearchIndex::Tasks, "id") => Scalar("t.id::bigint"),
        (SearchIndex::Tasks, "status") => Scalar("t.status::text"),
        (SearchIndex::Tasks, "target") => Scalar("t.target"),
        (SearchIndex::Tasks, "platform") => Scalar("t.platform::text"),
        (SearchIndex::Tasks, "owner") => Scalar("t.owner"),
        (SearchIndex::Tasks, "tag") => Array("t.tags"),
        (SearchIndex::Tasks, "created") => Scalar("(t.created_on AT TIME ZONE 'UTC')"),
        (SearchIndex::Tasks, "completed") => Scalar("(t.completed_on AT TIME ZONE 'UTC')"),
        (SearchIndex::Tasks, "verdict") => Scalar("t.verdict_classification::text"),
        (SearchIndex::Tasks, "score") => Scalar("t.verdict_score::bigint"),
        (SearchIndex::Tasks, "partial") => Scalar("t.partial"),
        (SearchIndex::Tasks, "error_count") => Scalar("t.error_count::bigint"),
        (SearchIndex::Tasks, "artifact_count") => Scalar("t.artifact_count::bigint"),
        (SearchIndex::Results, "id") => Scalar("pr.id::bigint"),
        (SearchIndex::Results, "task_id") => Scalar("pr.task_id::bigint"),
        (SearchIndex::Results, "artifact_id") => Scalar("pr.artifact_id"),
        (SearchIndex::Results, "sha256") => Scalar("ta.sha256"),
        (SearchIndex::Results, "type") => Scalar("ta.artifact_type"),
        (SearchIndex::Results, "plugin") => Scalar("pr.plugin_name"),
        (SearchIndex::Results, "plugin_version") => Scalar("pr.plugin_version"),
        (SearchIndex::Results, "verdict") => Scalar("pr.classification::text"),
        (SearchIndex::Results, "score") => Scalar("pr.score::bigint"),
        (SearchIndex::Results, "confidence") => Scalar("pr.confidence::text"),
        (SearchIndex::Results, "source") => Scalar(SOURCE),
        (SearchIndex::Results, "created") => Scalar("pr.created_on"),
        (SearchIndex::Results, "label") => Array("pr.labels"),
        (SearchIndex::Results, "summary") => Text("coalesce(pr.summary, '')"),
        (SearchIndex::Results, "ttp") => Correlated {
            from_where: "FROM jsonb_array_elements(pr.ttps) AS e(t) WHERE true",
            value: TTP_VALUE,
        },
        (SearchIndex::Indicators, "id") => Scalar("i.id"),
        (SearchIndex::Indicators, "kind") => Scalar("i.kind"),
        (SearchIndex::Indicators, "value") => Scalar("i.value"),
        (SearchIndex::Indicators, "verdict") => Scalar("i.classification::text"),
        (SearchIndex::Indicators, "score") => Scalar("i.score::bigint"),
        (SearchIndex::Indicators, "label") => Correlated {
            from_where: "FROM indicator_enrichments e CROSS JOIN LATERAL \
                jsonb_array_elements_text(coalesce(e.enrichment->'labels', '[]'::jsonb)) AS l(v) \
                WHERE e.indicator_id = i.id",
            value: "l.v",
        },
        (SearchIndex::Indicators, "connector") => Correlated {
            from_where: "FROM indicator_enrichments e WHERE e.indicator_id = i.id \
                AND e.answer = 'found'",
            value: "e.connector",
        },
        (SearchIndex::Indicators, "sightings") => Scalar("st.n"),
        (SearchIndex::Indicators, "first_seen") => Scalar("st.first"),
        (SearchIndex::Indicators, "last_seen") => Scalar("st.last"),
        (SearchIndex::Indicators, "created") => Scalar("i.created_on"),
        (index, name) => {
            return Err(SearchError::invalid_query(format!(
                "field `{name}` is not searchable on index {index}"
            )));
        }
    };
    Ok(mapped)
}

/// Translate a Lucene-style wildcard pattern into a `LIKE ... ESCAPE '\'` pattern.
pub(crate) fn like_pattern(p: &str) -> String {
    let mut out = String::with_capacity(p.len() + 4);
    let mut chars = p.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('\\') | None => out.push_str("\\\\"),
                Some(n @ ('%' | '_')) => {
                    out.push('\\');
                    out.push(n);
                }
                Some(n) => out.push(n),
            },
            '*' => out.push('%'),
            '?' => out.push('_'),
            '%' => out.push_str("\\%"),
            '_' => out.push_str("\\_"),
            c => out.push(c),
        }
    }
    out
}

fn push_range<T>(qb: &mut Qb, x: &str, lower: &Bound<T>, upper: &Bound<T>)
where
    T: for<'q> Encode<'q, Postgres> + Type<Postgres> + Clone,
{
    let mut first = true;
    let mut sep = |qb: &mut Qb| {
        if !first {
            qb.push(" AND ");
        }
        first = false;
    };
    match lower {
        Bound::Included(v) => {
            sep(qb);
            qb.push(x).push(" >= ").push_bind(v.clone());
        }
        Bound::Excluded(v) => {
            sep(qb);
            qb.push(x).push(" > ").push_bind(v.clone());
        }
        Bound::Unbounded => {}
    }
    match upper {
        Bound::Included(v) => {
            sep(qb);
            qb.push(x).push(" <= ").push_bind(v.clone());
        }
        Bound::Excluded(v) => {
            sep(qb);
            qb.push(x).push(" < ").push_bind(v.clone());
        }
        Bound::Unbounded => {}
    }
    if first {
        qb.push(x).push(" IS NOT NULL");
    }
}

fn unsupported(what: &str) -> SearchError {
    SearchError::Unsupported(format!("{what} requires the OpenSearch backend"))
}

/// Push a predicate on the value expression `x`.
fn push_pred(qb: &mut Qb, x: &str, pred: &TypedPredicate) -> Result<(), SearchError> {
    use TypedPredicate::{
        BoolEq, DateEq, DateRange, EnumEq, Exists, IntEq, IntRange, KeywordEq, KeywordFuzzy,
        KeywordRegex, KeywordWildcard, TextFuzzy, TextMatch, TextPhrase, TextPrefix,
    };
    match pred {
        KeywordEq(v) => {
            qb.push(x).push(" = ").push_bind(v.clone());
        }
        KeywordWildcard(p) => {
            qb.push(x)
                .push(" LIKE ")
                .push_bind(like_pattern(p))
                .push(" ESCAPE '\\'");
        }
        KeywordRegex {
            pattern,
            case_insensitive,
        } => {
            let op = if *case_insensitive { " ~* " } else { " ~ " };
            qb.push(x).push(op).push_bind(format!("^(?:{pattern})$"));
        }
        TextMatch(v) => {
            qb.push(format_args!(
                "to_tsvector('simple', {x}) @@ plainto_tsquery('simple', "
            ))
            .push_bind(v.clone())
            .push(")");
        }
        TextPhrase(v, None) => {
            qb.push(format_args!(
                "to_tsvector('simple', {x}) @@ phraseto_tsquery('simple', "
            ))
            .push_bind(v.clone())
            .push(")");
        }
        TextPrefix(p) => {
            qb.push(format_args!(
                "to_tsvector('simple', {x}) @@ to_tsquery('simple', "
            ))
            .push_bind(p.clone())
            .push(" || ':*')");
        }
        IntEq(v) => {
            qb.push(x).push(" = ").push_bind(*v);
        }
        IntRange(lower, upper) => push_range(qb, x, lower, upper),
        DateEq(v) => {
            qb.push(x).push(" = ").push_bind(*v);
        }
        DateRange(lower, upper) => push_range(qb, x, lower, upper),
        EnumEq(v) => {
            qb.push(x).push(" = ").push_bind(*v);
        }
        BoolEq(v) => {
            qb.push(x).push(" = ").push_bind(*v);
        }
        Exists => {
            qb.push(x).push(" IS NOT NULL");
        }
        TextPhrase(_, Some(_)) => return Err(unsupported("phrase proximity")),
        KeywordFuzzy(..) | TextFuzzy(..) => return Err(unsupported("fuzzy queries")),
    }
    Ok(())
}

fn push_leaf(
    qb: &mut Qb,
    index: SearchIndex,
    field: &FieldDef,
    pred: &TypedPredicate,
) -> Result<(), SearchError> {
    let sql = index_sql(index);
    let exists = matches!(pred, TypedPredicate::Exists);
    match pg_field(index, field)? {
        // Plain predicates keep the indexes usable; `NULL` (no value) is folded
        // to false once, under `NOT`, in `push_query`.
        PgField::Scalar(x) => {
            if exists {
                qb.push(format_args!("({x} IS NOT NULL)"));
            } else {
                qb.push("(");
                push_pred(qb, x, pred)?;
                qb.push(")");
            }
        }
        PgField::Text(x) => {
            if exists {
                qb.push(format_args!("({x} <> '')"));
            } else {
                qb.push("(");
                push_pred(qb, x, pred)?;
                qb.push(")");
            }
        }
        PgField::Array(arr) => {
            if exists {
                qb.push(format_args!("(coalesce(cardinality({arr}), 0) > 0)"));
            } else {
                qb.push(format_args!(
                    "EXISTS (SELECT 1 FROM unnest({arr}) AS e(v) WHERE "
                ));
                push_pred(qb, "e.v", pred)?;
                qb.push(")");
            }
        }
        PgField::Correlated { from_where, value } => {
            qb.push(format_args!("EXISTS (SELECT 1 {from_where}"));
            if !exists {
                qb.push(" AND ");
                push_pred(qb, value, pred)?;
            }
            qb.push(")");
        }
        PgField::Indicator => {
            let Some(col) = sql.indicator_col else {
                qb.push("FALSE");
                return Ok(());
            };
            qb.push(format_args!(
                "EXISTS (SELECT 1 FROM search_indicators i WHERE i.{col} = {} AND i.kind = ",
                sql.owner
            ))
            .push_bind(field.name.to_string());
            match pred {
                TypedPredicate::Exists => {}
                // `md5(value)` is what the index covers (values can be too long for btree).
                TypedPredicate::KeywordEq(v) => {
                    qb.push(" AND md5(i.value) = md5(")
                        .push_bind(v.clone())
                        .push(") AND i.value = ")
                        .push_bind(v.clone());
                }
                _ => {
                    qb.push(" AND ");
                    push_pred(qb, "i.value", pred)?;
                }
            }
            qb.push(")");
        }
    }
    Ok(())
}

fn push_list(
    qb: &mut Qb,
    index: SearchIndex,
    items: &[TypedQuery],
    op: &str,
    empty: &str,
) -> Result<(), SearchError> {
    if items.is_empty() {
        qb.push(empty);
        return Ok(());
    }
    qb.push("(");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            qb.push(op);
        }
        push_query(qb, index, item)?;
    }
    qb.push(")");
    Ok(())
}

/// Push the boolean SQL expression for `q` on `index`.
pub(crate) fn push_query(
    qb: &mut Qb,
    index: SearchIndex,
    q: &TypedQuery,
) -> Result<(), SearchError> {
    let sql = index_sql(index);
    match q {
        TypedQuery::MatchAll => {
            qb.push("TRUE");
        }
        TypedQuery::And(items) => push_list(qb, index, items, " AND ", "TRUE")?,
        TypedQuery::Or(items) => push_list(qb, index, items, " OR ", "FALSE")?,
        // Leaves may be `NULL` for missing values; `NOT NULL` is `NULL`, which
        // would drop rows the negation should keep.
        TypedQuery::Not(inner) => {
            qb.push("NOT coalesce((");
            push_query(qb, index, inner)?;
            qb.push("), false)");
        }
        TypedQuery::Field { field, pred } => push_leaf(qb, index, field, pred)?,
        TypedQuery::IndicatorAny(v) => match sql.indicator_col {
            Some(col) => {
                let lower = v.to_lowercase();
                qb.push(format_args!(
                    "EXISTS (SELECT 1 FROM search_indicators i WHERE i.{col} = {} \
                     AND md5(i.value) IN (md5(",
                    sql.owner
                ))
                .push_bind(v.clone())
                .push("), md5(")
                .push_bind(lower.clone())
                .push(")) AND i.value IN (")
                .push_bind(v.clone())
                .push(", ")
                .push_bind(lower)
                .push("))");
            }
            None => {
                qb.push("FALSE");
            }
        },
        TypedQuery::IndicatorAnyWildcard(p) => match sql.indicator_col {
            Some(col) => {
                qb.push(format_args!(
                    "EXISTS (SELECT 1 FROM search_indicators i WHERE i.{col} = {} AND i.value LIKE ",
                    sql.owner
                ))
                .push_bind(like_pattern(p))
                .push(" ESCAPE '\\')");
            }
            None => {
                qb.push("FALSE");
            }
        },
        TypedQuery::Visible(viewer) => match index {
            SearchIndex::Tasks => viewer.push_task_predicate(qb, "t"),
            SearchIndex::Results if *viewer == Viewer::All => {
                qb.push("TRUE");
            }
            SearchIndex::Results => {
                qb.push("EXISTS (SELECT 1 FROM tasks vt WHERE vt.id = pr.task_id AND ");
                viewer.push_task_predicate(qb, "vt");
                qb.push(")");
            }
            SearchIndex::Samples => viewer.push_sample_predicate(qb, "s.id"),
            // Lookup-only indicators are not searchable; sighting counts are
            // instance-wide, like a sample's task count.
            SearchIndex::Indicators => viewer.push_indicator_predicate(qb, "i.id"),
        },
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;
    use crate::query::{parse, type_query};

    fn sql(index: SearchIndex, q: &str) -> String {
        let typed = type_query(
            index,
            &Viewer::All,
            &parse(q).expect("parse"),
            &|_| false,
            datetime!(2026-11-28 0:00 UTC),
        )
        .expect("type");
        let mut qb = Qb::new("");
        push_query(&mut qb, index, &typed).expect("compile");
        qb.into_string()
    }

    fn visible_sql(index: SearchIndex, viewer: Viewer) -> String {
        let mut qb = Qb::new("");
        push_query(&mut qb, index, &TypedQuery::Visible(viewer)).expect("compile");
        qb.into_string()
    }

    #[test]
    fn visibility_compiles_per_index() {
        let user = Viewer::User(uuid::Uuid::nil());
        assert_eq!(
            visible_sql(SearchIndex::Tasks, user.clone()),
            "(t.visibility = 'instance' OR t.owner_id = $1)"
        );
        assert_eq!(
            visible_sql(SearchIndex::Results, user.clone()),
            "EXISTS (SELECT 1 FROM tasks vt WHERE vt.id = pr.task_id AND \
             (vt.visibility = 'instance' OR vt.owner_id = $1))"
        );
        assert_eq!(
            visible_sql(SearchIndex::Samples, user),
            "EXISTS (SELECT 1 FROM task_artifacts va JOIN tasks vt ON vt.id = va.task_id \
             WHERE va.sample_id = s.id AND (vt.visibility = 'instance' OR vt.owner_id = $1))"
        );
        assert_eq!(visible_sql(SearchIndex::Tasks, Viewer::All), "TRUE");
        assert_eq!(visible_sql(SearchIndex::Results, Viewer::All), "TRUE");
        assert_eq!(visible_sql(SearchIndex::Samples, Viewer::All), "TRUE");
    }

    #[test]
    fn like_patterns() {
        assert_eq!(like_pattern("ab*c?"), "ab%c_");
        assert_eq!(like_pattern(r"a\*b\?"), "a*b?");
        assert_eq!(like_pattern("50%_x"), r"50\%\_x");
        assert_eq!(like_pattern(r"a\\b"), r"a\\b");
    }

    #[test]
    fn compiles_fields() {
        assert_eq!(
            sql(SearchIndex::Results, "verdict:malicious AND -label:x"),
            "((pr.classification::text = $1) AND NOT coalesce((EXISTS (SELECT 1 FROM unnest(pr.labels) AS e(v) WHERE e.v = $2)), false))"
        );
        assert_eq!(
            sql(SearchIndex::Samples, "score:[50 TO *]"),
            "(v.score::bigint >= $1)"
        );
        assert_eq!(sql(SearchIndex::Samples, "sha256:ABC"), "(s.sha256 = $1)");
        assert_eq!(
            sql(SearchIndex::Results, "network.domain:evil*"),
            "EXISTS (SELECT 1 FROM search_indicators i WHERE i.report_id = pr.id::bigint AND i.kind = $1 AND i.value LIKE $2 ESCAPE '\\')"
        );
        assert_eq!(
            sql(SearchIndex::Results, "network.domain:evil.example"),
            "EXISTS (SELECT 1 FROM search_indicators i WHERE i.report_id = pr.id::bigint AND i.kind = $1 AND md5(i.value) = md5($2) AND i.value = $3)"
        );
        assert_eq!(sql(SearchIndex::Tasks, "*"), "TRUE");
    }

    #[test]
    fn negation_folds_missing_values_to_false() {
        assert_eq!(
            sql(SearchIndex::Samples, "-score:5"),
            "NOT coalesce(((v.score::bigint = $1)), false)"
        );
        assert_eq!(
            sql(SearchIndex::Samples, "-(score:5 OR -sha256:abc)"),
            "NOT coalesce((((v.score::bigint = $1) OR NOT coalesce(((s.sha256 = $2)), false))), false)"
        );
    }

    #[test]
    fn regex_on_normalized_fields_ignores_case() {
        assert_eq!(
            sql(SearchIndex::Samples, "sha256:/ABC.*/"),
            "(s.sha256 ~* $1)"
        );
        assert_eq!(
            sql(SearchIndex::Results, "type:/[a-z]+/"),
            "(ta.artifact_type ~ $1)"
        );
    }

    #[test]
    fn bare_wildcard_matches_typed_and_lowercased_indicators() {
        let q = sql(SearchIndex::Results, "Evil*");
        assert!(
            q.ends_with(
                "(EXISTS (SELECT 1 FROM search_indicators i WHERE i.report_id = pr.id::bigint AND i.value LIKE $3 ESCAPE '\\') \
                 OR EXISTS (SELECT 1 FROM search_indicators i WHERE i.report_id = pr.id::bigint AND i.value LIKE $4 ESCAPE '\\')))"
            ),
            "{q}"
        );
    }
}
