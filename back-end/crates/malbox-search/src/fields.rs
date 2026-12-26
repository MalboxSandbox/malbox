//! Field registry: which fields each index exposes, and how they behave.

use std::borrow::Cow;
use std::str::FromStr;

use malbox_database::Viewer;
use malbox_plugin_core::report::IndicatorKind;

use crate::index::SearchIndex;

/// Value type of a field; decides which predicates it accepts.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldType {
    /// Exact-match string.
    Keyword,
    /// Tokenized full text.
    Text,
    /// 64-bit integer.
    Integer,
    /// Instant in time.
    Date,
    /// `true` / `false`.
    Boolean,
    /// One of a fixed set of lowercase values.
    Enum(&'static [&'static str]),
}

impl FieldType {
    /// Lowercase type name as reported by the capabilities endpoint.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keyword => "keyword",
            Self::Text => "text",
            Self::Integer => "integer",
            Self::Date => "date",
            Self::Boolean => "boolean",
            Self::Enum(_) => "enum",
        }
    }
}

/// Normalization applied to values of a field, both at index and query time.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Normalize {
    /// Values are compared as given.
    AsIs,
    /// Values are lowercased.
    Lowercase,
    /// Values are uppercased.
    Uppercase,
}

impl Normalize {
    /// Apply the normalization to `value`.
    pub fn apply(self, value: &str) -> String {
        match self {
            Self::AsIs => value.to_owned(),
            Self::Lowercase => value.to_lowercase(),
            Self::Uppercase => value.to_uppercase(),
        }
    }
}

/// One searchable field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDef {
    /// Name used in queries; the wire kind for indicator fields.
    pub name: Cow<'static, str>,
    /// Value type.
    pub ty: FieldType,
    /// Holds several values per document.
    pub multi: bool,
    /// Can be used in facet requests.
    pub facetable: bool,
    /// Normalization of values.
    pub normalize: Normalize,
    /// Document path in the `OpenSearch` index.
    pub os_path: Cow<'static, str>,
    /// An indicator-kind (or `custom.*`) field.
    pub indicator: bool,
}

impl FieldDef {
    const fn new(name: &'static str, ty: FieldType) -> Self {
        Self {
            name: Cow::Borrowed(name),
            ty,
            multi: false,
            facetable: false,
            normalize: Normalize::AsIs,
            os_path: Cow::Borrowed(name),
            indicator: false,
        }
    }

    const fn multi(name: &'static str, os_path: &'static str, ty: FieldType) -> Self {
        Self {
            name: Cow::Borrowed(name),
            ty,
            multi: true,
            facetable: false,
            normalize: Normalize::AsIs,
            os_path: Cow::Borrowed(os_path),
            indicator: false,
        }
    }

    const fn facet(mut self) -> Self {
        self.facetable = true;
        self
    }

    const fn norm(mut self, normalize: Normalize) -> Self {
        self.normalize = normalize;
        self
    }
}

/// Sample / task / report verdict classifications.
pub const VERDICTS: &[&str] = &["clean", "unknown", "suspicious", "malicious"];
/// Task states.
pub const TASK_STATUSES: &[&str] = &["pending", "running", "completed", "failed", "canceled"];
/// Detonation platforms.
pub const PLATFORMS: &[&str] = &["windows", "linux"];
/// Report confidences.
pub const CONFIDENCES: &[&str] = &["low", "medium", "high"];
/// Report sources: host plugin (`static`) or detonation (`dynamic`).
pub const SOURCES: &[&str] = &["static", "dynamic"];

/// Pseudo default field meaning "any indicator value" (the `search_indicators`
/// table in `PostgreSQL`, the `indicator_values` field in `OpenSearch`).
pub const ANY_INDICATOR: &str = "indicator_values";

/// Document key holding the audience tokens of the document's tasks (the SQL
/// function `task_acl`). Deliberately not a registered field: queries cannot
/// name it, and only `TypedQuery::Visible` filters on it.
pub(crate) const ACL: &str = "acl";

/// `OpenSearch` field holding every custom indicator as one keyword term per
/// value, built by [`custom_indicator_term`]: a single fixed field keeps the
/// mapping bounded however many custom kinds plugins report.
pub const CUSTOM_INDICATORS: &str = "custom_indicators";

/// Separates the kind name from the value in [`CUSTOM_INDICATORS`] terms; it
/// is never part of a custom name.
pub const CUSTOM_SEPARATOR: char = '\u{1f}';

/// The [`CUSTOM_INDICATORS`] term of `value` under custom kind `name` (the
/// part after `custom.`); an empty `value` gives the prefix of every term of `name`.
pub fn custom_indicator_term(name: &str, value: &str) -> String {
    format!("{name}{CUSTOM_SEPARATOR}{value}")
}

use FieldType::{Boolean, Date, Enum, Integer, Keyword, Text};
use Normalize::{Lowercase, Uppercase};

static SAMPLE_FIELDS: [FieldDef; 16] = [
    FieldDef::new("id", Integer),
    FieldDef::new("sha256", Keyword).norm(Lowercase),
    FieldDef::new("sha1", Keyword).norm(Lowercase),
    FieldDef::new("md5", Keyword).norm(Lowercase),
    FieldDef::new("sha512", Keyword).norm(Lowercase),
    FieldDef::new("ssdeep", Keyword),
    FieldDef::new("size", Integer),
    FieldDef::new("magic", Text),
    FieldDef::new("type", Keyword).facet(),
    FieldDef::new("created", Date),
    FieldDef::new("verdict", Enum(VERDICTS)).facet(),
    FieldDef::new("score", Integer),
    FieldDef::new("task_count", Integer),
    FieldDef::multi("plugin", "plugins", Keyword).facet(),
    FieldDef::multi("label", "labels", Keyword),
    FieldDef::multi("ttp", "ttps", Keyword).norm(Uppercase),
];

static TASK_FIELDS: [FieldDef; 14] = [
    FieldDef::new("id", Integer),
    FieldDef::new("status", Enum(TASK_STATUSES)).facet(),
    FieldDef::new("target", Keyword),
    FieldDef::new("platform", Enum(PLATFORMS)).facet(),
    FieldDef::new("owner", Keyword).facet(),
    FieldDef::multi("tag", "tags", Keyword).facet(),
    FieldDef::new("created", Date),
    FieldDef::new("completed", Date),
    FieldDef::new("verdict", Enum(VERDICTS)).facet(),
    FieldDef::new("score", Integer),
    FieldDef::new("error_count", Integer),
    FieldDef::new("artifact_count", Integer),
    FieldDef::new("sha256", Keyword).norm(Lowercase),
    FieldDef::new("partial", Boolean),
];

static RESULT_FIELDS: [FieldDef; 15] = [
    FieldDef::new("id", Integer),
    FieldDef::new("task_id", Integer),
    FieldDef::new("artifact_id", Integer),
    FieldDef::new("sha256", Keyword).norm(Lowercase),
    FieldDef::new("type", Keyword).facet(),
    FieldDef::new("plugin", Keyword).facet(),
    FieldDef::new("plugin_version", Keyword),
    FieldDef::new("verdict", Enum(VERDICTS)).facet(),
    FieldDef::new("confidence", Enum(CONFIDENCES)).facet(),
    FieldDef::new("score", Integer),
    FieldDef::multi("label", "labels", Keyword).facet(),
    FieldDef::new("summary", Text),
    FieldDef::multi("ttp", "ttps", Keyword).norm(Uppercase),
    FieldDef::new("source", Enum(SOURCES)).facet(),
    FieldDef::new("created", Date),
];

// `label` and `connector` come from correlated subqueries in PostgreSQL,
// which cannot be faceted there.
static INDICATOR_FIELDS: [FieldDef; 11] = [
    FieldDef::new("id", Integer),
    FieldDef::new("kind", Keyword).facet(),
    FieldDef::new("value", Keyword),
    FieldDef::new("verdict", Enum(VERDICTS)).facet(),
    FieldDef::new("score", Integer),
    FieldDef::multi("label", "labels", Keyword),
    FieldDef::multi("connector", "connectors", Keyword),
    FieldDef::new("sightings", Integer),
    FieldDef::new("first_seen", Date),
    FieldDef::new("last_seen", Date),
    FieldDef::new("created", Date),
];

/// The fixed (non-indicator) fields of `index`.
pub fn static_fields(index: SearchIndex) -> &'static [FieldDef] {
    match index {
        SearchIndex::Samples => &SAMPLE_FIELDS,
        SearchIndex::Tasks => &TASK_FIELDS,
        SearchIndex::Results => &RESULT_FIELDS,
        SearchIndex::Indicators => &INDICATOR_FIELDS,
    }
}

/// Whether `index` carries indicator fields.
pub fn has_indicators(index: SearchIndex) -> bool {
    matches!(index, SearchIndex::Samples | SearchIndex::Results)
}

/// Normalization of values of indicator `kind`.
pub fn indicator_normalize(kind: &IndicatorKind) -> Normalize {
    if kind.folds_case() {
        Lowercase
    } else {
        Normalize::AsIs
    }
}

/// Wire names of the indicator kinds whose values are lowercased.
pub fn lowercase_kinds() -> Vec<String> {
    IndicatorKind::ALL
        .iter()
        .filter(|k| indicator_normalize(k) == Lowercase)
        .map(|k| k.as_str().to_owned())
        .collect()
}

/// Document path of indicator `kind` in `OpenSearch`: the wire name, except
/// that every custom kind shares [`CUSTOM_INDICATORS`].
pub fn indicator_os_path(kind: &IndicatorKind) -> Cow<'static, str> {
    match kind {
        IndicatorKind::Custom(_) => Cow::Borrowed(CUSTOM_INDICATORS),
        _ => Cow::Owned(kind.as_str().to_owned()),
    }
}

/// The field definition of indicator `kind`.
pub fn indicator_field(kind: &IndicatorKind) -> FieldDef {
    let name = Cow::Owned(kind.as_str().to_owned());
    let custom = matches!(kind, IndicatorKind::Custom(_));
    FieldDef {
        os_path: indicator_os_path(kind),
        name,
        ty: Keyword,
        multi: true,
        facetable: !custom,
        normalize: indicator_normalize(kind),
        indicator: true,
    }
}

/// Look up field `name` on `index`: static fields first, then indicator kinds.
pub fn resolve(index: SearchIndex, name: &str) -> Option<FieldDef> {
    if let Some(f) = static_fields(index).iter().find(|f| f.name == name) {
        return Some(f.clone());
    }
    if !has_indicators(index) {
        return None;
    }
    IndicatorKind::from_str(name)
        .ok()
        .map(|k| indicator_field(&k))
}

/// Whether `viewer` may search report content (indicators, labels, TTPs) on
/// `index`. A sample document merges the reports of every task on the
/// sample, so only a viewer who sees every task may search them there; on
/// the results index the access filter applies to each report itself.
pub fn searches_reports(index: SearchIndex, viewer: &Viewer) -> bool {
    index != SearchIndex::Samples || matches!(viewer, Viewer::All)
}

/// Why `viewer` may not name `field` on `index`, if [`searches_reports`]
/// denies them its report content.
pub(crate) fn withheld(index: SearchIndex, viewer: &Viewer, field: &FieldDef) -> Option<String> {
    let report_content = field.indicator || matches!(field.name.as_ref(), "label" | "ttp");
    (report_content && !searches_reports(index, viewer)).then(|| {
        format!(
            "`{}` searches report content; search it on the results index",
            field.name
        )
    })
}

const SAMPLE_DEFAULTS: [&str; 5] = ["sha256", "sha1", "md5", "sha512", ANY_INDICATOR];

/// Fields searched by a bare term for `viewer`; [`ANY_INDICATOR`] stands for
/// every indicator value, and is left out where [`searches_reports`] denies it.
pub fn default_fields(index: SearchIndex, viewer: &Viewer) -> &'static [&'static str] {
    match index {
        SearchIndex::Samples if searches_reports(index, viewer) => &SAMPLE_DEFAULTS,
        SearchIndex::Samples => &SAMPLE_DEFAULTS[..SAMPLE_DEFAULTS.len() - 1],
        SearchIndex::Tasks => &["target", "tag", "owner", "sha256"],
        SearchIndex::Results => &["summary", "label", ANY_INDICATOR],
        SearchIndex::Indicators => &["value", "label"],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_static_and_indicator_fields() {
        let f = resolve(SearchIndex::Samples, "plugin").expect("plugin");
        assert_eq!(f.os_path, "plugins");
        let d = resolve(SearchIndex::Results, "network.domain").expect("domain");
        assert!(d.indicator && d.facetable);
        assert_eq!(d.normalize, Lowercase);
        let c = resolve(SearchIndex::Samples, "custom.my_tag").expect("custom");
        assert!(c.indicator && !c.facetable);
        assert_eq!(c.normalize, Normalize::AsIs);
        assert_eq!(c.os_path, CUSTOM_INDICATORS);
        let dotted = resolve(SearchIndex::Results, "custom.my_tag.sub").expect("dotted");
        assert_eq!(
            (dotted.name.as_ref(), dotted.os_path.as_ref()),
            ("custom.my_tag.sub", CUSTOM_INDICATORS)
        );
        assert!(resolve(SearchIndex::Tasks, "network.domain").is_none());
        assert!(resolve(SearchIndex::Samples, "nope").is_none());
    }

    #[test]
    fn sample_report_content_is_withheld_from_users() {
        let user = Viewer::User(uuid::Uuid::nil());
        for name in ["network.domain", "custom.my_tag", "label", "ttp"] {
            let f = resolve(SearchIndex::Samples, name).expect(name);
            assert_eq!(
                withheld(SearchIndex::Samples, &user, &f),
                Some(format!(
                    "`{name}` searches report content; search it on the results index"
                ))
            );
            assert_eq!(withheld(SearchIndex::Samples, &Viewer::All, &f), None);
        }
        let plugin = resolve(SearchIndex::Samples, "plugin").expect("plugin");
        assert_eq!(withheld(SearchIndex::Samples, &user, &plugin), None);
        let label = resolve(SearchIndex::Results, "label").expect("label");
        assert_eq!(withheld(SearchIndex::Results, &user, &label), None);
        assert!(!default_fields(SearchIndex::Samples, &user).contains(&ANY_INDICATOR));
        assert!(default_fields(SearchIndex::Samples, &Viewer::All).contains(&ANY_INDICATOR));
    }

    #[test]
    fn field_names_unique_per_index() {
        for index in SearchIndex::ALL {
            let fields = static_fields(index);
            for (i, f) in fields.iter().enumerate() {
                assert!(
                    fields[i + 1..].iter().all(|g| g.name != f.name),
                    "duplicate {} in {index}",
                    f.name
                );
            }
        }
    }
}
