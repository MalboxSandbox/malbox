//! `identify.toml`: user mapping rows, label maps, types and disabled stock
//! rules; plus the stock Magika and untrusted MIME tables.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::mapping::MappingRow;
use crate::stock;

/// Contents of `identify.toml`. Every field is optional; a missing file is
/// an empty configuration. Unknown fields are rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    /// Names of stock YARA rules that never assign a type.
    #[serde(default)]
    pub disabled_stock_rules: Vec<String>,
    /// Mapping rows (`[[mapping]]`), evaluated in order before the stock rows.
    #[serde(default)]
    pub mapping: Vec<MappingRow>,
    /// Magika label to artifact type, consulted before the stock labels.
    /// Labels must be Magika labels; types must be non-empty without
    /// whitespace.
    #[serde(default)]
    pub magika_labels: BTreeMap<String, String>,
    /// MIME type to fallback artifact type for untrusted MIME types,
    /// consulted before the stock entries.
    #[serde(default)]
    pub untrusted_mimes: BTreeMap<String, String>,
    /// Settings by artifact type, overriding the stock ones.
    #[serde(default)]
    pub types: BTreeMap<String, TypeConfig>,
}

/// Settings of one artifact type.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeConfig {
    /// Canonical file extension, with the leading dot (e.g. `.foo`), used to
    /// name samples inside guests. No whitespace or slashes; omitted when
    /// unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    /// Human-readable description; omitted when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl UserConfig {
    /// Parses `identify.toml` text.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }

    /// Problems other than mapping rows (compiled separately) and disabled
    /// rule names (checked against the stock rules).
    pub(crate) fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for (label, t) in &self.magika_labels {
            if magika::ContentType::from_label(label).is_none() {
                errors.push(format!("magika_labels: `{label}` is not a Magika label"));
            }
            if !crate::valid_type(t) {
                errors.push(format!(
                    "magika_labels.{label}: type must be a non-empty string without whitespace"
                ));
            }
        }
        for (mime, t) in &self.untrusted_mimes {
            if mime.trim().is_empty() {
                errors.push("untrusted_mimes: MIME type must not be empty".to_string());
            }
            if !crate::valid_type(t) {
                errors.push(format!(
                    "untrusted_mimes.\"{mime}\": type must be a non-empty string without whitespace"
                ));
            }
        }
        for (t, cfg) in &self.types {
            if !crate::valid_type(t) {
                errors.push(format!(
                    "types: `{t}` must be a non-empty string without whitespace"
                ));
            }
            if let Some(ext) = &cfg.extension
                && (ext.len() < 2
                    || !ext.starts_with('.')
                    || ext.contains(['/', '\\'])
                    || ext.contains(char::is_whitespace))
            {
                errors.push(format!(
                    "types.\"{t}\".extension: `{ext}` must start with `.` and contain no whitespace or slashes"
                ));
            }
        }
        errors
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StockMagika {
    magika_labels: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StockUntrusted {
    untrusted_mimes: BTreeMap<String, String>,
}

static STOCK_MAGIKA: LazyLock<BTreeMap<String, String>> = LazyLock::new(|| {
    toml::from_str::<StockMagika>(stock::MAGIKA)
        .expect("stock magika.toml is valid (unit-tested)")
        .magika_labels
});

static STOCK_UNTRUSTED: LazyLock<BTreeMap<String, String>> = LazyLock::new(|| {
    toml::from_str::<StockUntrusted>(stock::UNTRUSTED)
        .expect("stock untrusted.toml is valid (unit-tested)")
        .untrusted_mimes
});

/// Stock Magika label map.
pub(crate) fn stock_magika_labels() -> &'static BTreeMap<String, String> {
    &STOCK_MAGIKA
}

/// Stock untrusted MIME map.
pub(crate) fn stock_untrusted_mimes() -> &'static BTreeMap<String, String> {
    &STOCK_UNTRUSTED
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stock_tables_parse_and_labels_exist() {
        for label in stock_magika_labels().keys() {
            assert!(
                magika::ContentType::from_label(label).is_some(),
                "stock label `{label}` is not a Magika label"
            );
        }
        assert_eq!(stock_untrusted_mimes().len(), 6);
        assert!(!crate::types::stock_types().is_empty());
    }

    #[test]
    fn config_round_trips_through_toml() {
        let cfg = UserConfig {
            disabled_stock_rules: vec!["code_javascript".into()],
            mapping: vec![MappingRow {
                artifact_type: "archive/foo".into(),
                mime: None,
                description: Some("^foo".into()),
                extension: vec!["foo".into()],
            }],
            magika_labels: BTreeMap::from([("kotlin".into(), "code/kt".into())]),
            untrusted_mimes: BTreeMap::from([("text/x-foo".into(), "code/foo".into())]),
            types: BTreeMap::from([(
                "archive/foo".into(),
                TypeConfig {
                    extension: Some(".foo".into()),
                    description: Some("Foo archive".into()),
                },
            )]),
        };
        let text = toml::to_string_pretty(&cfg).expect("serialises");
        assert_eq!(UserConfig::parse(&text).expect("parses"), cfg);
        assert_eq!(cfg.validate(), Vec::<String>::new());
    }

    #[test]
    fn invalid_entries_are_reported() {
        let cfg = UserConfig {
            magika_labels: BTreeMap::from([("not-a-label".into(), "code/x".into())]),
            types: BTreeMap::from([(
                "archive/foo".into(),
                TypeConfig {
                    extension: Some("foo".into()),
                    description: None,
                },
            )]),
            ..UserConfig::default()
        };
        assert_eq!(cfg.validate().len(), 2);
    }
}
