//! End-to-end identification through [`Identifier`] with real libmagic,
//! YARA and Magika.

use malbox_file_identification::{Identifier, Identify, SourceKind, Stage};

fn open() -> (tempfile::TempDir, Identifier) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let id = Identifier::open(&tmp.path().join("src"), &tmp.path().join("cache")).expect("open");
    (tmp, id)
}

#[test]
fn empty_input() {
    let (_tmp, id) = open();
    let got = id.identify(&[], Some("a.txt"));
    assert_eq!(got.artifact_type, "empty");
    assert_eq!(got.trace.decided_by, Stage::Empty);
}

#[test]
fn stock_yara_rule_identifies_javascript() {
    let (_tmp, id) = open();
    let js = b"var a = 1; document.write(a);".repeat(10);
    let got = id.identify(&js, None);
    assert_eq!(got.artifact_type, "code/javascript", "{:#?}", got.trace);
    assert_eq!(got.trace.decided_by, Stage::Yara);
    assert!(
        got.trace.detail.starts_with("stock:code_javascript"),
        "{}",
        got.trace.detail
    );
}

#[test]
fn user_magic_decides_before_the_mapping_table() {
    let (_tmp, id) = open();
    id.put_source(
        SourceKind::Magic,
        "t.magic",
        "0 string MBXTEST custom: archive/test\n",
        None,
    )
    .expect("magic file compiles");
    let got = id.identify(b"MBXTEST some payload", None);
    assert_eq!(got.artifact_type, "archive/test", "{:#?}", got.trace);
    assert_eq!(got.trace.decided_by, Stage::CustomMagic);
    assert!(
        !got.trace.steps.iter().any(|s| s.stage == Stage::Mapping),
        "mapping skipped"
    );
}

#[test]
fn stock_magic_types_detonation_bundles() {
    let (_tmp, id) = open();
    let got = id.identify(
        b"MBXRSTL\x01\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03payload",
        None,
    );
    assert_eq!(
        got.artifact_type, "metadata/sandbox/rustinel-recording",
        "{:#?}",
        got.trace
    );
    assert_eq!(got.trace.decided_by, Stage::CustomMagic);
    let got = id.identify(
        b"MBXCAPE\x01\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03payload",
        None,
    );
    assert_eq!(
        got.artifact_type, "metadata/sandbox/cape-logs",
        "{:#?}",
        got.trace
    );
    assert_eq!(got.trace.decided_by, Stage::CustomMagic);
}

#[test]
fn applies_to_rules_refine_pe_files() {
    let (_tmp, id) = open();
    // A minimal PE32 GUI header (libmagic: "PE32 executable (GUI) ...").
    let mut pe = vec![0u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0x00E0u16.to_le_bytes()); // SizeOfOptionalHeader
    pe[0x96..0x98].copy_from_slice(&0x0102u16.to_le_bytes()); // EXECUTABLE_IMAGE | 32BIT
    pe[0x98..0x9A].copy_from_slice(&0x010Bu16.to_le_bytes()); // PE32 optional header
    pe[0xDC..0xDE].copy_from_slice(&2u16.to_le_bytes()); // subsystem: GUI
    pe[0x300..0x308].copy_from_slice(b"MBXPEFOO");
    let base = id.identify(&pe, None);
    assert!(
        base.artifact_type.starts_with("executable/windows/"),
        "{base:#?}"
    );
    id.put_source(
        SourceKind::Rules,
        "pe.yar",
        &format!(
            r#"rule pe_foo {{ meta: type = "executable/windows/foo" applies_to = "{}"
               strings: $m = "MBXPEFOO" condition: $m }}"#,
            base.artifact_type
        ),
        None,
    )
    .expect("rule compiles");
    let got = id.identify(&pe, None);
    assert_eq!(
        got.artifact_type, "executable/windows/foo",
        "{:#?}",
        got.trace
    );
    assert_eq!(got.trace.detail, "default:pe_foo score 0");
}

#[test]
fn magika_identifies_kotlin() {
    let (_tmp, id) = open();
    let kotlin = br#"package org.example.inventory

data class Item(val name: String, val quantity: Int)

fun main(args: Array<String>) {
    val items = listOf(Item("bolt", 10), Item("nut", 25), Item("washer", 7))
    val total = items.sumOf { it.quantity }
    items.filter { it.quantity > 8 }.forEach { item ->
        println("${item.name}: ${item.quantity}")
    }
    println("total = $total")
}
"#;
    let got = id.identify(kotlin, None);
    assert_eq!(got.artifact_type, "code/kotlin", "{:#?}", got.trace);
    assert_eq!(got.trace.decided_by, Stage::Magika);
}

#[test]
fn short_inputs_skip_magika() {
    let (_tmp, id) = open();
    let got = id.identify(&[b'z'; 100], None);
    let step = got
        .trace
        .steps
        .iter()
        .find(|s| s.stage == Stage::Magika)
        .expect("magika step");
    assert_eq!(step.outcome, "skipped: below 200 bytes");
}

#[test]
fn refiners_type_generated_documents() {
    let (_tmp, id) = open();
    let pdf = b"%PDF-1.7\n1 0 obj << /Type/Catalog/Collection >> endobj\n%%EOF\n";
    let got = id.identify(pdf, None);
    assert_eq!(
        got.artifact_type, "document/pdf/portfolio",
        "{:#?}",
        got.trace
    );
    let json = br#"{"name": "malbox", "values": [1, 2, 3]}"#;
    assert_eq!(id.identify(json, None).artifact_type, "text/json");
    let uri = b"# Assemblyline URI file\nuri: https://x.test/a\n";
    assert_eq!(id.identify(uri, None).artifact_type, "uri/https");
}

#[test]
fn canonical_extension_uses_stock_types() {
    let (_tmp, id) = open();
    assert_eq!(
        id.canonical_extension("executable/windows/pe32", "")
            .as_deref(),
        Some(".exe")
    );
}
