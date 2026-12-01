//! `set_custom_rules` swaps the process-wide rule set `identify` uses. This
//! test binary is its own process, so setting the global cannot leak into
//! the crate's unit tests.

use malbox_utils::identify::{CustomRules, identify, set_custom_rules};

fn rules(artifact_type: &str) -> CustomRules {
    let source = format!(
        r#"rule marker {{ meta: type = "{artifact_type}" strings: $m = "MBXRULE" condition: $m at 0 }}"#
    );
    CustomRules::compile([("test.yar", source.as_str())]).expect("test rules compile")
}

#[test]
fn identify_uses_the_rules_set_last() {
    // Binary noise after the marker keeps libmagic at `unknown`.
    let sample = b"MBXRULE\x00\x01\x02\x03\xfe\xff";
    let builtin = identify(sample, Some("sample.bin")).artifact_type;
    assert!(
        builtin == "unknown" || builtin == "text/plain",
        "fixture must be refinable, got {builtin}"
    );

    set_custom_rules(Some(rules("archive/first")));
    assert_eq!(
        identify(sample, Some("sample.bin")).artifact_type,
        "archive/first"
    );

    set_custom_rules(Some(rules("archive/second")));
    assert_eq!(
        identify(sample, Some("sample.bin")).artifact_type,
        "archive/second"
    );

    set_custom_rules(None);
    assert_eq!(identify(sample, Some("sample.bin")).artifact_type, builtin);
}
