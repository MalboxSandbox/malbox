//! Index settings and mappings.

use malbox_config::OpenSearchConfig;
use malbox_plugin_core::report::IndicatorKind;
use serde_json::{Map, Value, json};

use crate::fields::{
    ACL, ANY_INDICATOR, CUSTOM_INDICATORS, FieldType, has_indicators, static_fields,
};
use crate::index::SearchIndex;

/// Longer keyword values are stored in `_source` but not indexed (Lucene
/// rejects terms over 32 KB, which would fail the whole document).
const IGNORE_ABOVE: u32 = 8191;

fn keyword() -> Value {
    json!({ "type": "keyword", "ignore_above": IGNORE_ABOVE })
}

fn field_mapping(ty: FieldType) -> Value {
    let ty = match ty {
        FieldType::Keyword | FieldType::Enum(_) => return keyword(),
        FieldType::Text => "text",
        FieldType::Integer => "long",
        FieldType::Date => "date_nanos",
        FieldType::Boolean => "boolean",
    };
    json!({ "type": ty })
}

/// Insert `leaf` at the dotted `path`, expanding the dots into object paths.
fn insert_path(props: &mut Map<String, Value>, path: &str, leaf: Value) {
    match path.split_once('.') {
        None => {
            props.insert(path.to_owned(), leaf);
        }
        Some((head, rest)) => {
            let entry = props
                .entry(head)
                .or_insert_with(|| json!({ "properties": {} }));
            if let Some(Value::Object(inner)) = entry.get_mut("properties") {
                insert_path(inner, rest, leaf);
            }
        }
    }
}

/// The create-index body (settings and strict mappings) of `index`.
pub(crate) fn index_body(index: SearchIndex, cfg: &OpenSearchConfig) -> Value {
    let mut props = Map::new();
    for f in static_fields(index) {
        insert_path(&mut props, &f.os_path, field_mapping(f.ty));
    }
    if has_indicators(index) {
        for kind in IndicatorKind::ALL {
            insert_path(&mut props, kind.as_str(), keyword());
        }
        props.insert(ANY_INDICATOR.into(), keyword());
        props.insert(CUSTOM_INDICATORS.into(), keyword());
        props.insert("indicator_count".into(), json!({ "type": "long" }));
    }
    if index == SearchIndex::Results {
        props.insert(
            "indicators".into(),
            json!({ "type": "object", "enabled": false }),
        );
    }
    props.insert(ACL.into(), keyword());
    json!({
        "settings": {
            "number_of_shards": cfg.shards,
            "number_of_replicas": cfg.replicas,
            "refresh_interval": "1s",
        },
        "mappings": {
            "dynamic": "strict",
            "properties": props,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> OpenSearchConfig {
        OpenSearchConfig {
            url: "http://127.0.0.1:9200".into(),
            username: None,
            password_file: None,
            ca_cert: None,
            index_prefix: "malbox".into(),
            shards: 2,
            replicas: 1,
        }
    }

    #[test]
    fn samples_mapping_expands_indicator_paths() {
        let body = index_body(SearchIndex::Samples, &cfg());
        assert_eq!(body["settings"]["number_of_shards"], 2);
        assert_eq!(body["settings"]["number_of_replicas"], 1);
        let props = &body["mappings"]["properties"];
        assert_eq!(props["network"]["properties"]["domain"]["type"], "keyword");
        assert_eq!(
            props["file"]["properties"]["pe"]["properties"]["imphash"]["type"],
            "keyword"
        );
        assert_eq!(props["plugins"]["type"], "keyword");
        assert_eq!(props["labels"]["type"], "keyword");
        assert_eq!(props["ttps"]["type"], "keyword");
        assert_eq!(props["created"]["type"], "date_nanos");
        assert_eq!(props["magic"]["type"], "text");
        assert_eq!(props["indicator_values"]["type"], "keyword");
        assert_eq!(props["indicator_values"]["ignore_above"], IGNORE_ABOVE);
        assert_eq!(props["sha256"]["ignore_above"], IGNORE_ABOVE);
        assert_eq!(props["custom_indicators"]["type"], "keyword");
        assert_eq!(props["custom_indicators"]["ignore_above"], IGNORE_ABOVE);
        assert!(props.get("custom").is_none());
        assert!(body["mappings"].get("dynamic_templates").is_none());
        assert!(props.get("indicators").is_none());
    }

    #[test]
    fn every_index_maps_the_audience_field() {
        for index in SearchIndex::ALL {
            let body = index_body(index, &cfg());
            assert_eq!(
                body["mappings"]["properties"]["acl"]["type"], "keyword",
                "{index}"
            );
        }
    }

    #[test]
    fn tasks_have_no_indicator_fields() {
        let body = index_body(SearchIndex::Tasks, &cfg());
        let props = &body["mappings"]["properties"];
        assert_eq!(props["tags"]["type"], "keyword");
        assert_eq!(props["partial"]["type"], "boolean");
        assert!(props.get("network").is_none());
        assert!(props.get("indicator_values").is_none());
    }

    #[test]
    fn results_keep_raw_indicators_unindexed() {
        let body = index_body(SearchIndex::Results, &cfg());
        let props = &body["mappings"]["properties"];
        assert_eq!(props["indicators"]["enabled"], false);
        assert_eq!(props["summary"]["type"], "text");
    }
}
